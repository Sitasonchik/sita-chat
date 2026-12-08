#include "crypto_io.hpp"

#include <array>
#include <cerrno>
#include <climits>
#include <cstring>
#include <memory>
#include <stdexcept>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {
using Bytes = std::vector<unsigned char>;
using Cipher = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;
using Key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using KeyContext = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
constexpr size_t max_history = 100 * 1024 * 1024;

void check(bool ok) { if (!ok) throw std::runtime_error("Cryptographic or file operation failed"); }
struct Secret {
    Bytes bytes;
    explicit Secret(size_t n) : bytes(n) {}
    ~Secret() { if (!bytes.empty()) OPENSSL_cleanse(bytes.data(), bytes.size()); }
};
struct Descriptor {
    int fd = -1;
    explicit Descriptor(int value) : fd(value) {}
    ~Descriptor() { if (fd >= 0) ::close(fd); }
    Descriptor(const Descriptor&) = delete;
    Descriptor& operator=(const Descriptor&) = delete;
};

// Do not follow symlinks in application data paths, including parent directories.
void validate_path(const std::filesystem::path& path, bool create_parent = false) {
    check(!path.empty() && path.string().find('\0') == std::string::npos);
    std::filesystem::path current;
    for (const auto& part : path) {
        check(part != "..");
        current /= part;
        std::error_code ec;
        auto status = std::filesystem::symlink_status(current, ec);
        check(!ec || ec == std::errc::no_such_file_or_directory);
        check(!std::filesystem::is_symlink(status));
    }
    if (create_parent && path.has_parent_path())
        std::filesystem::create_directories(path.parent_path());
}
int open_input(const std::string& path) {
    validate_path(path);
    int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) throw std::runtime_error("Cannot open input file");
    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        ::close(fd);
        throw std::runtime_error("Input is not a regular file");
    }
    return fd;
}
void read_exact(int fd, unsigned char* data, size_t size) {
    while (size) {
        ssize_t n = ::read(fd, data, size);
        if (n < 0 && errno == EINTR) continue;
        check(n > 0);
        data += n;
        size -= static_cast<size_t>(n);
    }
}
void write_exact(int fd, const unsigned char* data, size_t size) {
    while (size) {
        ssize_t n = ::write(fd, data, size);
        if (n < 0 && errno == EINTR) continue;
        check(n > 0);
        data += n;
        size -= static_cast<size_t>(n);
    }
}
void require_eof(int fd) {
    unsigned char byte;
    ssize_t n;
    do { n = ::read(fd, &byte, 1); } while (n < 0 && errno == EINTR);
    check(n == 0);
}
Bytes read_all(const std::string& path, size_t limit) {
    Descriptor in(open_input(path));
    struct stat st{};
    check(::fstat(in.fd, &st) == 0 && st.st_size >= 0 && static_cast<uintmax_t>(st.st_size) <= limit);
    Bytes result(static_cast<size_t>(st.st_size));
    read_exact(in.fd, result.data(), result.size());
    require_eof(in.fd);
    return result;
}

// A failed write/authentication never truncates the previous destination.
class AtomicOutput {
    std::string destination_, temporary_;
    Descriptor file_;
public:
    explicit AtomicOutput(const std::string& destination) : destination_(destination), file_(-1) {
        validate_path(destination, true);
        temporary_ = destination + ".tmp.XXXXXX";
        std::vector<char> name(temporary_.begin(), temporary_.end());
        name.push_back('\0');
        file_.fd = ::mkstemp(name.data());
        check(file_.fd >= 0);
        temporary_ = name.data();
    }
    ~AtomicOutput() { if (!temporary_.empty()) ::unlink(temporary_.c_str()); }
    void write(const unsigned char* data, size_t size) { write_exact(file_.fd, data, size); }
    void commit() {
        check(::fsync(file_.fd) == 0);
        int fd = file_.fd;
        file_.fd = -1;
        check(::close(fd) == 0);
        validate_path(destination_);
        check(::rename(temporary_.c_str(), destination_.c_str()) == 0);
        temporary_.clear();
    }
};

void derive_password(const std::string& password, const unsigned char* salt, Secret& key) {
    check(password.size() <= INT_MAX);
    check(PKCS5_PBKDF2_HMAC(password.data(), static_cast<int>(password.size()), salt, 16,
                            600000, EVP_sha256(), 32, key.bytes.data()) == 1);
}
Cipher cipher_context(bool encrypt, const unsigned char* key, const unsigned char* iv) {
    Cipher ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    check(bool(ctx));
    check(EVP_CipherInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr, encrypt) == 1);
    check(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1);
    check(EVP_CipherInit_ex(ctx.get(), nullptr, nullptr, key, iv, encrypt) == 1);
    return ctx;
}
Bytes seal(const unsigned char* input, size_t size, const unsigned char* key,
           const unsigned char* iv, unsigned char* tag) {
    check(size <= INT_MAX);
    auto ctx = cipher_context(true, key, iv);
    Bytes out(size + EVP_MAX_BLOCK_LENGTH);
    int n = 0, final = 0;
    check(EVP_EncryptUpdate(ctx.get(), out.data(), &n, input, static_cast<int>(size)) == 1);
    check(EVP_EncryptFinal_ex(ctx.get(), out.data() + n, &final) == 1);
    check(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, 16, tag) == 1);
    out.resize(n + final);
    return out;
}
Bytes unseal(const unsigned char* input, size_t size, const unsigned char* key,
             const unsigned char* iv, const unsigned char* tag) {
    check(size <= INT_MAX);
    auto ctx = cipher_context(false, key, iv);
    Secret out(size + EVP_MAX_BLOCK_LENGTH);
    int n = 0, final = 0;
    check(EVP_DecryptUpdate(ctx.get(), out.bytes.data(), &n, input, static_cast<int>(size)) == 1);
    check(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, 16, const_cast<unsigned char*>(tag)) == 1);
    check(EVP_DecryptFinal_ex(ctx.get(), out.bytes.data() + n, &final) == 1);
    return Bytes(out.bytes.begin(), out.bytes.begin() + n + final);
}
void message_key(EVP_PKEY* own, EVP_PKEY* peer, Secret& key) {
    check(own && peer);
    KeyContext derive(EVP_PKEY_CTX_new(own, nullptr), EVP_PKEY_CTX_free);
    check(bool(derive));
    check(EVP_PKEY_derive_init(derive.get()) == 1);
    check(EVP_PKEY_derive_set_peer(derive.get(), peer) == 1);
    Secret shared(32); size_t size = shared.bytes.size();
    check(EVP_PKEY_derive(derive.get(), shared.bytes.data(), &size) == 1 && size == 32);
    KeyContext kdf(EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr), EVP_PKEY_CTX_free);
    check(bool(kdf));
    check(EVP_PKEY_derive_init(kdf.get()) == 1);
    check(EVP_PKEY_CTX_set_hkdf_md(kdf.get(), EVP_sha256()) == 1);
    check(EVP_PKEY_CTX_set1_hkdf_key(kdf.get(), shared.bytes.data(), 32) == 1);
    size = 32;
    check(EVP_PKEY_derive(kdf.get(), key.bytes.data(), &size) == 1 && size == 32);
}
bool valid_peer_id(const std::string& id) {
    return id.size() == 32 && id.find_first_not_of("0123456789abcdef") == std::string::npos;
}
}

std::string PeerIdentity::generate_peer_id(EVP_PKEY* pub_key) {
    unsigned char raw[32], hash[SHA256_DIGEST_LENGTH]; size_t size = sizeof(raw);
    check(pub_key && EVP_PKEY_get_raw_public_key(pub_key, raw, &size) == 1 && size == 32);
    check(SHA256(raw, size, hash) != nullptr);
    std::ostringstream out;
    for (int i = 0; i < 16; ++i) out << std::hex << std::setw(2) << std::setfill('0') << int(hash[i]);
    return out.str();
}
std::string PeerIdentity::get_chat_filepath(const std::string& peer_id) {
    if (!valid_peer_id(peer_id)) throw std::invalid_argument("Invalid peer ID");
    return "data/chats/chat_" + peer_id + ".json";
}
json EncryptedPacket::to_json() const {
    return {{"pub", ephemeral_pubkey_hex}, {"iv", iv_hex}, {"tag", tag_hex}, {"data", ciphertext_hex}};
}
EncryptedPacket EncryptedPacket::from_json(const json& j) {
    return {j.at("pub").get<std::string>(), j.at("iv").get<std::string>(),
            j.at("tag").get<std::string>(), j.at("data").get<std::string>()};
}
void msg::to_json() {
    jformat = {{"text", text}, {"time", time}, {"is_file", is_file}, {"filename", filename}, {"is_mine", is_mine}};
}
void msg::from_json(const json& in) {
    check(in.is_object());
    msg parsed;
    parsed.text = in.value("text", std::string{});
    parsed.time = in.value("time", 0UL);
    parsed.is_file = in.value("is_file", false);
    parsed.filename = in.value("filename", std::string{});
    parsed.is_mine = in.value("is_mine", false);
    *this = std::move(parsed);
}
std::string MessageCipher::bytes_to_hex(const unsigned char* data, size_t len) {
    std::string hex; hex.reserve(len * 2);
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < len; ++i) { hex += digits[data[i] >> 4]; hex += digits[data[i] & 15]; }
    return hex;
}
std::vector<unsigned char> MessageCipher::hex_to_bytes(const std::string& hex) {
    if (hex.size() % 2) throw std::invalid_argument("Odd hexadecimal length");
    auto digit = [](char c) -> unsigned char {
        if (c >= '0' && c <= '9') return static_cast<unsigned char>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<unsigned char>(c - 'a' + 10);
        if (c >= 'A' && c <= 'F') return static_cast<unsigned char>(c - 'A' + 10);
        throw std::invalid_argument("Invalid hexadecimal digit");
    };
    Bytes bytes; bytes.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) bytes.push_back((digit(hex[i]) << 4) | digit(hex[i + 1]));
    return bytes;
}
std::string MessageCipher::pubkey_to_hex(EVP_PKEY* pkey) {
    unsigned char raw[32]; size_t size = sizeof(raw);
    check(pkey && EVP_PKEY_get_raw_public_key(pkey, raw, &size) == 1 && size == 32);
    return bytes_to_hex(raw, size);
}
EVP_PKEY* MessageCipher::pubkey_from_hex(const std::string& hex) {
    if (hex.size() != 64) throw std::invalid_argument("Invalid X25519 public key length");
    auto bytes = hex_to_bytes(hex);
    EVP_PKEY* key = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, bytes.data(), bytes.size());
    check(key != nullptr);
    return key;
}
bool MessageCipher::save_identity_key(EVP_PKEY* key, const std::string& path, const std::string& password) {
    try {
        Secret raw(32), derived(32); size_t size = 32;
        check(key && EVP_PKEY_get_raw_private_key(key, raw.bytes.data(), &size) == 1 && size == 32);
        unsigned char salt[16], iv[12], tag[16];
        check(RAND_bytes(salt, 16) == 1 && RAND_bytes(iv, 12) == 1);
        derive_password(password, salt, derived);
        auto encrypted = seal(raw.bytes.data(), 32, derived.bytes.data(), iv, tag);
        AtomicOutput out(path);
        out.write(salt, 16); out.write(iv, 12); out.write(tag, 16); out.write(encrypted.data(), encrypted.size());
        out.commit(); return true;
    } catch (...) { return false; }
}
EVP_PKEY* MessageCipher::load_identity_key(const std::string& path, const std::string& password) {
    try {
        auto file = read_all(path, 76); check(file.size() == 76);
        Secret key(32), raw(0); derive_password(password, file.data(), key);
        raw.bytes = unseal(file.data() + 44, 32, key.bytes.data(), file.data() + 16, file.data() + 28);
        return EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, raw.bytes.data(), raw.bytes.size());
    } catch (...) { return nullptr; }
}
EncryptedPacket MessageCipher::encrypt_message(const std::string& text, const std::string& peer) {
    return encrypt_binary(Bytes(text.begin(), text.end()), peer);
}
std::string MessageCipher::decrypt_message(const EncryptedPacket& packet, EVP_PKEY* key) {
    Secret plain(0); plain.bytes = decrypt_binary(packet, key);
    return std::string(plain.bytes.begin(), plain.bytes.end());
}
EncryptedPacket MessageCipher::encrypt_binary(const std::vector<uint8_t>& plain, const std::string& peer) {
    Key peer_key(pubkey_from_hex(peer), EVP_PKEY_free);
    KeyContext gen(EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr), EVP_PKEY_CTX_free);
    check(bool(gen)); check(EVP_PKEY_keygen_init(gen.get()) == 1);
    EVP_PKEY* raw = nullptr;
    int generated = EVP_PKEY_keygen(gen.get(), &raw);
    Key ephemeral(raw, EVP_PKEY_free); check(generated == 1 && bool(ephemeral));
    Secret key(32); message_key(ephemeral.get(), peer_key.get(), key);
    unsigned char iv[12], tag[16]; check(RAND_bytes(iv, 12) == 1);
    auto encrypted = seal(plain.data(), plain.size(), key.bytes.data(), iv, tag);
    return {pubkey_to_hex(ephemeral.get()), bytes_to_hex(iv, 12), bytes_to_hex(tag, 16),
            bytes_to_hex(encrypted.data(), encrypted.size())};
}
std::vector<uint8_t> MessageCipher::decrypt_binary(const EncryptedPacket& packet, EVP_PKEY* own) {
    check(packet.iv_hex.size() == 24 && packet.tag_hex.size() == 32 && packet.ciphertext_hex.size() / 2 <= INT_MAX);
    Key peer(pubkey_from_hex(packet.ephemeral_pubkey_hex), EVP_PKEY_free);
    auto iv = hex_to_bytes(packet.iv_hex), tag = hex_to_bytes(packet.tag_hex), data = hex_to_bytes(packet.ciphertext_hex);
    Secret key(32); message_key(own, peer.get(), key);
    return unseal(data.data(), data.size(), key.bytes.data(), iv.data(), tag.data());
}

bool MessageCipher::encrypt_file_to_disk(const std::string& input, const std::string& output, const std::string& password) {
    try {
        Descriptor in(open_input(input));
        unsigned char salt[16], iv[12], tag[16]; Secret key(32);
        check(RAND_bytes(salt, 16) == 1 && RAND_bytes(iv, 12) == 1);
        derive_password(password, salt, key);
        auto ctx = cipher_context(true, key.bytes.data(), iv);
        AtomicOutput out(output); out.write(salt, 16); out.write(iv, 12);
        Secret buffer(65536); Bytes encrypted(65536 + EVP_MAX_BLOCK_LENGTH);
        for (;;) {
            ssize_t n = ::read(in.fd, buffer.bytes.data(), buffer.bytes.size());
            if (n < 0 && errno == EINTR) continue;
            check(n >= 0); if (n == 0) break;
            int size = 0; check(EVP_EncryptUpdate(ctx.get(), encrypted.data(), &size, buffer.bytes.data(), static_cast<int>(n)) == 1);
            out.write(encrypted.data(), size);
        }
        int size = 0; check(EVP_EncryptFinal_ex(ctx.get(), encrypted.data(), &size) == 1);
        out.write(encrypted.data(), size);
        check(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, 16, tag) == 1);
        out.write(tag, 16); out.commit(); return true;
    } catch (...) { return false; }
}
bool MessageCipher::decrypt_file_from_disk(const std::string& input, const std::string& output, const std::string& password) {
    try {
        Descriptor in(open_input(input)); struct stat st{};
        check(::fstat(in.fd, &st) == 0 && st.st_size >= 44);
        unsigned char salt[16], iv[12], tag[16];
        read_exact(in.fd, salt, 16); read_exact(in.fd, iv, 12);
        Secret key(32); derive_password(password, salt, key);
        auto ctx = cipher_context(false, key.bytes.data(), iv);
        AtomicOutput out(output);
        Bytes buffer(65536); Secret plain(65536 + EVP_MAX_BLOCK_LENGTH);
        off_t remaining = st.st_size - 44;
        while (remaining > 0) {
            size_t count = static_cast<size_t>(std::min<off_t>(remaining, buffer.size()));
            read_exact(in.fd, buffer.data(), count);
            int size = 0; check(EVP_DecryptUpdate(ctx.get(), plain.bytes.data(), &size, buffer.data(), static_cast<int>(count)) == 1);
            out.write(plain.bytes.data(), size); remaining -= count;
        }
        read_exact(in.fd, tag, 16); require_eof(in.fd);
        check(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, 16, tag) == 1);
        int size = 0; check(EVP_DecryptFinal_ex(ctx.get(), plain.bytes.data(), &size) == 1);
        out.write(plain.bytes.data(), size); out.commit(); return true;
    } catch (...) { return false; }
}
void chat_file_json::change_name(const std::string& new_name) { name = new_name; }
bool chat_file_json::read(const std::string& password) {
    try {
        check(!name.empty());
        auto file = read_all(name, max_history + 48);
        check(file.size() >= 48);
        int size = 0; std::memcpy(&size, file.data() + 44, sizeof(size));
        check(size > 0 && static_cast<size_t>(size) <= max_history && file.size() == 48 + static_cast<size_t>(size));
        Secret key(32), plain(0); derive_password(password, file.data(), key);
        plain.bytes = unseal(file.data() + 48, size, key.bytes.data(), file.data() + 16, file.data() + 28);
        json root = json::parse(plain.bytes.begin(), plain.bytes.end());
        check(root.is_object() || root.is_array());
        std::string nickname = root.is_object() ? root.value("peer_nickname", std::string("Peer")) : "Peer";
        const json& messages = root.is_array() ? root : root.at("messages");
        check(messages.is_array());
        std::vector<msg> loaded; loaded.reserve(messages.size());
        for (const auto& item : messages) {
            msg m;
            m.from_json(item);
            loaded.push_back(std::move(m));
        }
        peer_nickname.swap(nickname);
        msgs.swap(loaded);
        failed_read_name_.clear();
        return true;
    } catch (...) { failed_read_name_ = name; return false; }
}
bool chat_file_json::write(const std::string& password) {
    try {
        check(failed_read_name_.empty() || failed_read_name_ != name);
        json messages = json::array();
        for (const auto& m : msgs) {
            msg copy = m;
            copy.to_json();
            messages.push_back(std::move(copy.jformat));
        }
        std::string serialized = json{{"peer_nickname", peer_nickname}, {"messages", messages}}.dump();
        struct Wipe { std::string& value; ~Wipe() { OPENSSL_cleanse(value.data(), value.size()); } } wipe{serialized};
        return save_encrypted_string(serialized, password);
    } catch (...) { return false; }
}
bool chat_file_json::save_encrypted_string(const std::string& text, const std::string& password) {
    try {
        check(!name.empty() && text.size() <= max_history);
        unsigned char salt[16], iv[12], tag[16]; Secret key(32);
        check(RAND_bytes(salt, 16) == 1 && RAND_bytes(iv, 12) == 1);
        derive_password(password, salt, key);
        auto encrypted = seal(reinterpret_cast<const unsigned char*>(text.data()), text.size(), key.bytes.data(), iv, tag);
        int size = static_cast<int>(encrypted.size());
        AtomicOutput out(name); out.write(salt, 16); out.write(iv, 12); out.write(tag, 16);
        out.write(reinterpret_cast<const unsigned char*>(&size), sizeof(size)); out.write(encrypted.data(), encrypted.size());
        out.commit(); return true;
    } catch (...) { return false; }
}
