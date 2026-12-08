#include "avatar_io.hpp"
#include "crypto_io.hpp"
#include "stb_image.h"
#include <array>
#include <cerrno>
#include <climits>
#include <cstring>
#include <filesystem>
#include <memory>
#include <stdexcept>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace avatar {
namespace {
void require(bool ok) { if (!ok) throw std::runtime_error("Avatar operation failed (PNG/JPEG, <=128 KiB, <=512x512 required)"); }
struct File {
    int fd;
    explicit File(int f) : fd(f) { require(fd >= 0); }
    ~File() { close(fd); }
};
struct Secret {
    std::array<unsigned char, 32> key{};
    ~Secret() { OPENSSL_cleanse(key.data(), key.size()); }
};
void directory() {
    for (const auto* path : {"data", "data/avatars"}) {
        require(!std::filesystem::is_symlink(path));
        std::filesystem::create_directory(path);
        require(chmod(path, 0700) == 0);
    }
}
std::vector<uint8_t> read(const std::string& path, size_t limit) {
    File in(open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK));
    struct stat st{};
    require(fstat(in.fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size >= 0 &&
            static_cast<uint64_t>(st.st_size) <= limit);
    std::vector<uint8_t> bytes(static_cast<size_t>(st.st_size));
    size_t offset = 0;
    while (offset < bytes.size()) {
        const auto n = ::read(in.fd, bytes.data() + offset, bytes.size() - offset);
        if (n < 0 && errno == EINTR) continue;
        require(n > 0); offset += static_cast<size_t>(n);
    }
    unsigned char extra;
    require(::read(in.fd, &extra, 1) == 0);
    return bytes;
}
bool valid_id(const std::string& id) {
    return id.size() == 32 && id.find_first_not_of("0123456789abcdef") == std::string::npos;
}
}
void validate(const std::vector<uint8_t>& bytes) {
    if (bytes.empty()) return;
    require(bytes.size() <= MaxBytes);
    const unsigned char png[] = {137,80,78,71,13,10,26,10};
    require((bytes.size() >= 8 && std::memcmp(bytes.data(), png, 8) == 0) ||
            (bytes.size() >= 3 && bytes[0] == 255 && bytes[1] == 216 && bytes[2] == 255));
    int w = 0, h = 0, channels = 0;
    require(stbi_info_from_memory(bytes.data(), static_cast<int>(bytes.size()), &w, &h, &channels) != 0);
    require(w > 0 && h > 0 && w <= MaxDimension && h <= MaxDimension);
    std::unique_ptr<unsigned char, decltype(&stbi_image_free)> pixels(
        stbi_load_from_memory(bytes.data(), static_cast<int>(bytes.size()), &w, &h, &channels, 4), stbi_image_free);
    require(bool(pixels) && w > 0 && h > 0 && w <= MaxDimension && h <= MaxDimension);
}
std::vector<uint8_t> read_image(const std::string& path) {
    auto bytes = read(path, MaxBytes);
    require(!bytes.empty()); validate(bytes); return bytes;
}
std::string storage_path(const std::string& id) {
    require(id.empty() || valid_id(id));
    return "data/avatars/" + (id.empty() ? std::string("local") : "peer_" + id) + ".enc";
}
std::string peer_id_from_chat(const std::string& path) {
    const std::string prefix = "data/chats/chat_", suffix = ".json";
    if (path.size() != prefix.size() + 32 + suffix.size() || path.compare(0, prefix.size(), prefix) != 0 ||
        path.compare(path.size() - suffix.size(), suffix.size(), suffix) != 0) return {};
    const auto id = path.substr(prefix.size(), 32);
    return valid_id(id) ? id : std::string{};
}
void save(const std::string& id, const std::vector<uint8_t>& bytes, const std::string& password) {
    validate(bytes);
    const auto path = storage_path(id);
    directory();
    require(!std::filesystem::is_symlink(path));
    if (bytes.empty()) { std::filesystem::remove(path); return; }
    // Same password KDF and salt/IV/tag envelope as encrypted attachments, without plaintext temporary files.
    std::vector<uint8_t> out(44 + bytes.size() + EVP_MAX_BLOCK_LENGTH);
    Secret secret;
    require(RAND_bytes(out.data(), 28) == 1);
    require(password.size() <= INT_MAX && PKCS5_PBKDF2_HMAC(password.data(), static_cast<int>(password.size()),
        out.data(), 16, 600000, EVP_sha256(), 32, secret.key.data()) == 1);
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    int n = 0, final = 0;
    require(ctx && EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, secret.key.data(), out.data() + 16) == 1);
    require(EVP_EncryptUpdate(ctx.get(), out.data() + 44, &n, bytes.data(), static_cast<int>(bytes.size())) == 1);
    require(EVP_EncryptFinal_ex(ctx.get(), out.data() + 44 + n, &final) == 1);
    require(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, 16, out.data() + 28) == 1);
    out.resize(44 + n + final);
    std::string pattern = path + ".tmp.XXXXXX";
    std::vector<char> name(pattern.begin(), pattern.end()); name.push_back(0);
    File file(mkstemp(name.data()));
    try {
        require(fchmod(file.fd, 0600) == 0);
        size_t offset = 0;
        while (offset < out.size()) {
            const auto written = ::write(file.fd, out.data() + offset, out.size() - offset);
            if (written < 0 && errno == EINTR) continue;
            require(written > 0); offset += static_cast<size_t>(written);
        }
        require(fsync(file.fd) == 0 && rename(name.data(), path.c_str()) == 0);
    } catch (...) { unlink(name.data()); throw; }
}
std::vector<uint8_t> load(const std::string& id, const std::string& password) {
    const auto path = storage_path(id);
    directory();
    require(!std::filesystem::is_symlink(path));
    if (!std::filesystem::exists(path)) return {};
    auto in = read(path, MaxBytes + 44);
    require(in.size() > 44);
    Secret secret;
    require(password.size() <= INT_MAX && PKCS5_PBKDF2_HMAC(password.data(), static_cast<int>(password.size()),
        in.data(), 16, 600000, EVP_sha256(), 32, secret.key.data()) == 1);
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    std::vector<uint8_t> bytes(in.size() - 44 + EVP_MAX_BLOCK_LENGTH);
    int n = 0, final = 0;
    try {
        require(ctx && EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, secret.key.data(), in.data() + 16) == 1);
        require(EVP_DecryptUpdate(ctx.get(), bytes.data(), &n, in.data() + 44, static_cast<int>(in.size() - 44)) == 1);
        require(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, 16, in.data() + 28) == 1);
        require(EVP_DecryptFinal_ex(ctx.get(), bytes.data() + n, &final) == 1);
        bytes.resize(n + final); validate(bytes); return bytes;
    } catch (...) { OPENSSL_cleanse(bytes.data(), bytes.size()); throw; }
}
}
