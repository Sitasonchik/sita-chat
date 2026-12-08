#include "app.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <functional>
#include <stdexcept>
#include <utility>

#include <sys/stat.h>
#include <unistd.h>

#include "imgui.h"
#include "imgui_impl_glfw.h"
#include "imgui_impl_opengl3.h"
#include <GLFW/glfw3.h>

namespace sita {

App app;

namespace {

void Notify(const std::string& message) {
    std::lock_guard<std::mutex> lock(app.mutex);
    app.notice = message;
}

void SaveLocked() {
    if (!app.chat.name.empty() && !app.chat.write(app.database.password))
        app.notice = "Could not save history. Check disk space and permissions.";
}

void AddMessage(msg message) {
    std::lock_guard<std::mutex> lock(app.mutex);
    if (app.chat.msgs.size() >= MaxHistoryMessages)
        throw std::runtime_error("Conversation limit reached (10000 messages). Archive history before continuing.");
    app.chat.msgs.push_back(std::move(message));
    SaveLocked();
}

std::string SafeName(const std::string& name) {
    if (name.empty() || name.size() > 200 || name == "." || name == ".." ||
        name.find_first_of("/\\") != std::string::npos ||
        std::any_of(name.begin(), name.end(), [](unsigned char c) { return c < 32; }))
        throw std::runtime_error("Invalid attachment filename");
    return name;
}

std::string UniqueName(const std::string& original) {
    SafeName(original);
    unsigned char random[16];
    if (RAND_bytes(random, sizeof(random)) != 1)
        throw std::runtime_error("Random generator failed");
    static const char hex[] = "0123456789abcdef";
    std::string name;
    for (auto byte : random) {
        name += hex[byte >> 4];
        name += hex[byte & 15];
    }
    return name + "_" + original;
}

void CheckStorage(uint64_t incoming) {
    uint64_t used = 0;
    for (const auto& item : std::filesystem::directory_iterator("data/downloads")) {
        if (item.is_symlink()) continue;
        if (item.is_regular_file()) {
            const auto size = item.file_size();
            if (size > MaxDownloadStorage - std::min(used, MaxDownloadStorage))
                throw std::runtime_error("Attachment storage quota reached (512 MiB)");
            used += size;
        }
    }
    if (incoming + 1024 > MaxDownloadStorage - used)
        throw std::runtime_error("Attachment storage quota reached (512 MiB)");
}

std::vector<uint8_t> ReadFile(const std::string& path) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in) throw std::runtime_error("Could not open file");
    const auto size = in.tellg();
    if (size < 0 || static_cast<uint64_t>(size) > MaxFileSize)
        throw std::runtime_error("Attachment limit is 64 MiB");
    std::vector<uint8_t> bytes(static_cast<size_t>(size));
    in.seekg(0);
    if (!bytes.empty() && !in.read(reinterpret_cast<char*>(bytes.data()), bytes.size()))
        throw std::runtime_error("Could not read the complete file");
    return bytes;
}

struct Download {
    std::string name;
    std::string temporary;
    FILE* out = nullptr;
    uint64_t size = 0;
    uint64_t received = 0;
    uint32_t chunks = 0;
    uint32_t next = 0;

    ~Download() {
        if (out) std::fclose(out);
        if (!temporary.empty()) {
            std::error_code error;
            std::filesystem::remove(temporary, error);
        }
    }
};

void FinishDownload(Download& d) {
    const int closed = std::fclose(d.out);
    d.out = nullptr;
    if (closed != 0) throw std::runtime_error("Could not flush attachment");
    if (d.received != d.size || !MessageCipher::encrypt_file_to_disk(
            d.temporary, "data/downloads/" + d.name + ".enc", app.database.password))
        throw std::runtime_error("Could not save received attachment");
    msg m;
    m.is_file = true;
    m.filename = d.name;
    m.time = std::time(nullptr);
    AddMessage(std::move(m));
    Notify("Attachment received and encrypted on disk.");
}

void ReceiveLoop() {
    std::unique_ptr<Download> download;
    auto window = std::chrono::steady_clock::now();
    unsigned messages = 0;
    unsigned files = 0;
    while (app.connected) {
        auto raw = download ? app.network.Receive(30) : app.network.Receive();
        if (raw.empty()) break;
        const auto packet = json::parse(raw);
        const auto type = packet.value("type", "text");
        if (type == "disconnect") break;
        if (std::chrono::steady_clock::now() - window >= std::chrono::minutes(1)) {
            window = std::chrono::steady_clock::now();
            messages = 0;
            files = 0;
        }
        if (type == "text") {
            if (++messages > 30)
                throw std::runtime_error("Message rate limit exceeded (30/minute)");
            msg m;
            m.text = MessageCipher::decrypt_message(
                EncryptedPacket::from_json(packet.at("packet")), app.identity.get());
            if (m.text.size() > MaxTextSize) throw std::runtime_error("Message too long");
            m.time = std::time(nullptr);
            AddMessage(std::move(m));
        } else if (type == "file_start") {
            if (!app.accept_files)
                throw std::runtime_error("Incoming attachments are disabled by recipient");
            if (++files > 4) throw std::runtime_error("Attachment rate limit exceeded (4/minute)");
            if (download) throw std::runtime_error("Another attachment is already being received");
            auto d = std::make_unique<Download>();
            d->size = packet.at("file_size").get<uint64_t>();
            d->chunks = packet.at("total_chunks").get<uint32_t>();
            if (d->size > MaxFileSize || d->chunks != (d->size + ChunkSize - 1) / ChunkSize)
                throw std::runtime_error("Invalid attachment size");
            d->name = UniqueName(packet.at("filename").get<std::string>());
            CheckStorage(d->size * 2);
            std::string pattern = "data/downloads/.incoming-XXXXXX";
            std::vector<char> path(pattern.begin(), pattern.end());
            path.push_back(0);
            const int fd = mkstemp(path.data());
            if (fd < 0) throw std::runtime_error("Could not create private download");
            d->temporary = path.data();
            d->out = fdopen(fd, "wb");
            if (!d->out) {
                close(fd);
                throw std::runtime_error("Could not open download stream");
            }
            if (d->size == 0) FinishDownload(*d);
            else download = std::move(d);
        } else if (type == "file_chunk") {
            if (!download || packet.at("chunk_idx").get<uint32_t>() != download->next)
                throw std::runtime_error("Unexpected attachment chunk");
            auto bytes = MessageCipher::decrypt_binary(
                EncryptedPacket::from_json(packet.at("packet")), app.identity.get());
            auto& d = *download;
            if (bytes.size() != std::min<uint64_t>(ChunkSize, d.size - d.received))
                throw std::runtime_error("Invalid attachment chunk size");
            if (std::fwrite(bytes.data(), 1, bytes.size(), d.out) != bytes.size())
                throw std::runtime_error("Could not write attachment");
            d.received += bytes.size();
            if (++d.next == d.chunks) {
                FinishDownload(d);
                download.reset();
            }
        } else {
            throw std::runtime_error("Unknown message type");
        }
    }
}

void RunTransfer(std::function<void()> action) {
    if (app.busy.exchange(true)) return;
    if (app.transfer.joinable()) app.transfer.join();
    app.transfer = std::thread([action = std::move(action)] {
        try {
            action();
        } catch (const std::exception& e) {
            Notify(std::string("Send failed: ") + e.what());
        }
        app.busy = false;
    });
}

void SendFile(const std::string& path) {
    auto bytes = ReadFile(path);
    CheckStorage(bytes.size());
    const std::string original = SafeName(std::filesystem::path(path).filename().string());
    const std::string stored = UniqueName(original);
    // Encrypt directly from the source: never leave a plaintext sending copy behind.
    if (!MessageCipher::encrypt_file_to_disk(path, "data/downloads/" + stored + ".enc", app.database.password))
        throw std::runtime_error("Could not save encrypted attachment");
    const auto chunks = (bytes.size() + ChunkSize - 1) / ChunkSize;
    app.network.Send(json{{"type", "file_start"}, {"filename", original},
                          {"file_size", bytes.size()}, {"total_chunks", chunks}}.dump());
    for (size_t offset = 0, index = 0; offset < bytes.size(); offset += ChunkSize, ++index) {
        if (!app.connected) throw std::runtime_error("Disconnected during file transfer");
        const auto end = std::min(offset + ChunkSize, bytes.size());
        std::vector<uint8_t> chunk(bytes.begin() + offset, bytes.begin() + end);
        app.network.Send(json{{"type", "file_chunk"}, {"chunk_idx", index},
            {"packet", MessageCipher::encrypt_binary(chunk, app.peer_key).to_json()}}.dump());
    }
    msg m;
    m.is_file = true;
    m.is_mine = true;
    m.filename = stored;
    m.time = std::time(nullptr);
    AddMessage(std::move(m));
    Notify("Attachment sent. Delivery is not acknowledged by the peer.");
}

void Shutdown() {
    Disconnect();
    if (app.dialog.joinable()) app.dialog.join();
    if (app.unlocked) {
        std::lock_guard<std::mutex> lock(app.mutex);
        SaveLocked();
    }
    // GPU resources must be released while the OpenGL context is still current.
    app.media.clear_and_destroy_textures();
    for (auto& file : app.files) {
        if (!file.second.empty()) OPENSSL_cleanse(file.second.data(), file.second.size());
    }
    OPENSSL_cleanse(app.password, sizeof(app.password));
    if (!app.database.password.empty())
        OPENSSL_cleanse(app.database.password.data(), app.database.password.size());
}

} // namespace

void CacheFile(const std::string& name) {
    const std::string encrypted = "data/downloads/" + SafeName(name) + ".enc";
    const std::string temporary = encrypted + ".preview";
    if (!MessageCipher::decrypt_file_from_disk(encrypted, temporary, app.database.password))
        throw std::runtime_error("Could not decrypt attachment");
    try {
        auto bytes = ReadFile(temporary);
        std::filesystem::remove(temporary);
        uint64_t cached = bytes.size();
        for (const auto& item : app.files) cached += item.second.size();
        if (cached > 128 * 1024 * 1024) {
            for (auto& item : app.files) {
                if (!item.second.empty()) OPENSSL_cleanse(item.second.data(), item.second.size());
            }
            app.files.clear();
            app.media.clear_and_destroy_textures();
        }
        app.files[name] = std::move(bytes);
    } catch (...) {
        std::filesystem::remove(temporary);
        throw;
    }
}

void ExportFile(const std::string& name) {
    const auto found = app.files.find(name);
    if (found == app.files.end()) return;
    std::filesystem::create_directories("data/exports");
    const std::string path = "data/exports/" + SafeName(name);
    if (std::filesystem::exists(path))
        throw std::runtime_error("Export already exists; rename or remove it first.");
    std::ofstream out(path, std::ios::binary);
    out.write(reinterpret_cast<const char*>(found->second.data()), found->second.size());
    out.close();
    app.notice = out ? "Unencrypted copy saved: " + path : "Could not export file.";
}

void OpenChatLocked(const std::string& path) {
    chat_file_json next;
    next.change_name(path);
    if (next.read(app.database.password)) {
        SaveLocked();
        app.chat = std::move(next);
        app.peer_name = app.chat.peer_nickname;
    } else {
        app.notice = "Could not open conversation.";
    }
}

void Disconnect() {
    app.cancel_connection = true;
    app.connected = false;
    // Close repeatedly while setup is publishing its session, so Cancel cannot
    // miss a Listen/Connect that has not reached the Asio thread yet.
    do {
        app.network.Close();
        if (!app.connecting) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    } while (true);
    app.connected = false;
    app.network.Close();
    if (app.connection.joinable()) app.connection.join();
    if (app.transfer.joinable()) app.transfer.join();
    app.connecting = false;
}

void StartConnection() {
    if (app.connected || app.connecting) return;
    if (app.port < 1 || app.port > 65535) {
        Notify("Port must be between 1 and 65535.");
        return;
    }
    Disconnect();
    const int role = app.role;
    const int port = app.port;
    const std::string address = app.address;
    const std::string nickname = app.nickname;
    const bool upnp = app.use_upnp && role == 0;
    if (!app.fingerprint[0]) {
        Notify("A trusted peer TLS fingerprint is required before connecting.");
        return;
    }
    try {
        app.network.set_expected_peer_fingerprint(app.fingerprint);
    } catch (const std::exception& e) {
        Notify(e.what());
        return;
    }
    app.network.set_socket_timeout(10);
    app.cancel_connection = false;
    app.connecting = true;
    app.connection = std::thread([role, port, address, nickname, upnp] {
        try {
            if (upnp) {
                const bool mapped = app.network.EnableUPnP(static_cast<uint16_t>(port), "Sita Messenger");
                std::lock_guard<std::mutex> lock(app.mutex);
                app.internet_endpoint = mapped
                    ? app.network.get_external_ip() + ":" + std::to_string(port)
                    : "UPnP failed: use manual TCP forwarding or a VPN";
                app.notice = app.internet_endpoint;
            }
            if (app.cancel_connection) throw std::runtime_error("Connection cancelled");
            if (role == 0) app.network.Listen(static_cast<uint16_t>(port));
            else app.network.Connect(address, static_cast<uint16_t>(port));
            app.network.Send(json{{"version", 2}, {"type", "handshake"},
                {"pub_key", MessageCipher::pubkey_to_hex(app.identity.get())},
                {"nickname", nickname}}.dump());
            const auto hs = json::parse(app.network.Receive());
            if (hs.at("type") != "handshake" || hs.value("version", 0) != 2)
                throw std::runtime_error("Peer must use protocol version 2");
            const auto peer_key = hs.at("pub_key").get<std::string>();
            Key key(MessageCipher::pubkey_from_hex(peer_key), EVP_PKEY_free);
            const auto id = PeerIdentity::generate_peer_id(key.get());
            const auto name = hs.value("nickname", "Peer");
            SafeName(name);
            if (name.size() > 128) throw std::runtime_error("Peer nickname is too long");
            // Prove possession of the advertised X25519 identity inside pinned TLS.
            unsigned char nonce[32];
            if (RAND_bytes(nonce, sizeof(nonce)) != 1)
                throw std::runtime_error("Random generator failed");
            static const char hex[] = "0123456789abcdef";
            std::string challenge;
            for (auto byte : nonce) {
                challenge += hex[byte >> 4];
                challenge += hex[byte & 15];
            }
            app.network.Send(json{{"type", "identity_challenge"},
                {"packet", MessageCipher::encrypt_message(challenge, peer_key).to_json()}}.dump());
            const auto request = json::parse(app.network.Receive());
            if (request.at("type") != "identity_challenge")
                throw std::runtime_error("Missing identity challenge");
            const auto response = MessageCipher::decrypt_message(
                EncryptedPacket::from_json(request.at("packet")), app.identity.get());
            if (response.size() != 64) throw std::runtime_error("Invalid identity challenge");
            app.network.Send(json{{"type", "identity_response"}, {"response", response}}.dump());
            const auto proof = json::parse(app.network.Receive());
            const auto answer = proof.at("response").get<std::string>();
            if (proof.at("type") != "identity_response" || answer.size() != challenge.size() ||
                CRYPTO_memcmp(answer.data(), challenge.data(), challenge.size()) != 0)
                throw std::runtime_error("Peer does not own its advertised identity");
            if (app.cancel_connection) throw std::runtime_error("Connection cancelled");
            {
                std::lock_guard<std::mutex> lock(app.mutex);
                chat_file_json chat;
                chat.change_name(PeerIdentity::get_chat_filepath(id));
                if (std::filesystem::exists(chat.name) && !chat.read(app.database.password))
                    throw std::runtime_error("Could not unlock peer history");
                if (chat.msgs.size() > MaxHistoryMessages)
                    throw std::runtime_error("History exceeds message limit");
                chat.peer_nickname = name;
                app.chat = std::move(chat);
                app.peer_key = peer_key;
                app.peer_name = name;
                app.notice = "Pinned TLS connected. Peer identity: " + id;
            }
            // A quiet chat must not be disconnected by the handshake timeout.
            app.network.set_socket_timeout(0);
            app.connected = true;
            app.connecting = false;
            ReceiveLoop();
            if (app.connected) Notify("Peer disconnected.");
        } catch (const std::exception& e) {
            Notify(std::string("Connection: ") + e.what());
        }
        app.connected = false;
        app.connecting = false;
        app.network.Close();
    });
}

void SendText(const std::string& text) {
    RunTransfer([text] {
        app.network.Send(json{{"type", "text"},
            {"packet", MessageCipher::encrypt_message(text, app.peer_key).to_json()}}.dump());
        msg m;
        m.text = text;
        m.is_mine = true;
        m.time = std::time(nullptr);
        AddMessage(std::move(m));
    });
    OPENSSL_cleanse(app.input, sizeof(app.input));
}

void ProcessPendingFile() {
    std::string pending;
    {
        std::lock_guard<std::mutex> lock(app.mutex);
        pending.swap(app.pending_file);
    }
    if (!pending.empty() && app.connected && !app.busy)
        RunTransfer([pending] { SendFile(pending); });
}

void SelectFile() {
    if (app.selecting.exchange(true)) return;
    if (app.dialog.joinable()) app.dialog.join();
    app.dialog = std::thread([] {
        std::string result;
        if (FILE* pipe = popen("zenity --file-selection --title='Attach a file (up to 64 MiB)'", "r")) {
            char buffer[1024];
            while (fgets(buffer, sizeof(buffer), pipe)) result += buffer;
            if (pclose(pipe) != 0) result.clear();
        }
        if (!result.empty() && result.back() == '\n') result.pop_back();
        {
            std::lock_guard<std::mutex> lock(app.mutex);
            app.pending_file = result;
            if (result.empty()) app.notice = "No file selected. File picker requires zenity.";
        }
        app.selecting = false;
    });
}

void Unlock() {
    try {
        if (!app.password[0] || !app.nickname[0])
            throw std::runtime_error("Enter a nickname and a non-empty password.");
        app.database.password = app.password;
        if (!app.database.read_db())
            throw std::runtime_error("Wrong password or damaged chat database.");
        const std::string path = "data/identity.enc";
        if (std::filesystem::exists(path)) {
            app.identity.reset(MessageCipher::load_identity_key(path, app.database.password));
        } else {
            std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> ctx(
                EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr), EVP_PKEY_CTX_free);
            EVP_PKEY* key = nullptr;
            if (!ctx || EVP_PKEY_keygen_init(ctx.get()) <= 0 || EVP_PKEY_keygen(ctx.get(), &key) <= 0)
                throw std::runtime_error("Could not generate identity");
            app.identity.reset(key);
            if (!MessageCipher::save_identity_key(key, path, app.database.password))
                throw std::runtime_error("Could not save identity");
        }
        if (!app.identity) throw std::runtime_error("Wrong password or damaged identity file.");
        app.peer_id = PeerIdentity::generate_peer_id(app.identity.get());
        OPENSSL_cleanse(app.password, sizeof(app.password));
        app.notice = "Ready. Connect to a peer or open an existing conversation.";
        app.unlocked = true;
    } catch (const std::exception& e) {
        OPENSSL_cleanse(app.password, sizeof(app.password));
        if (!app.database.password.empty())
            OPENSSL_cleanse(app.database.password.data(), app.database.password.size());
        app.database.password.clear();
        app.notice = e.what();
    }
}

int Run() {
    umask(0077);
    try {
        std::filesystem::create_directories("data/downloads");
        for (const auto* path : {"data", "data/downloads"}) {
            if (std::filesystem::is_symlink(path))
                throw std::runtime_error("Data directories must not be symlinks");
            if (chmod(path, 0700) != 0)
                throw std::runtime_error("Could not restrict data directory permissions");
        }
    } catch (const std::exception& e) {
        std::fprintf(stderr, "%s\n", e.what());
        return 1;
    }
    glfwSetErrorCallback([](int code, const char* message) {
        std::fprintf(stderr, "GLFW error %d: %s\n", code, message);
    });
    if (!glfwInit()) return 1;
    glfwWindowHint(GLFW_CONTEXT_VERSION_MAJOR, 3);
    glfwWindowHint(GLFW_CONTEXT_VERSION_MINOR, 0);
    auto* window = glfwCreateWindow(1120, 760, "Sita Messenger", nullptr, nullptr);
    if (!window) {
        glfwTerminate();
        return 1;
    }
    glfwSetWindowSizeLimits(window, 760, 560, GLFW_DONT_CARE, GLFW_DONT_CARE);
    glfwMakeContextCurrent(window);
    glfwSwapInterval(1);
    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ApplyTheme();
    auto& io = ImGui::GetIO();
    io.IniFilename = nullptr;
    const char* font = "assets/fonts/MesloLGS NF Regular.ttf";
    if (std::filesystem::exists(font))
        io.Fonts->AddFontFromFileTTF(font, 16, nullptr, io.Fonts->GetGlyphRangesCyrillic());
    else
        io.Fonts->AddFontDefault();
    if (!ImGui_ImplGlfw_InitForOpenGL(window, true) || !ImGui_ImplOpenGL3_Init("#version 130")) {
        ImGui::DestroyContext();
        glfwDestroyWindow(window);
        glfwTerminate();
        return 1;
    }
    while (!glfwWindowShouldClose(window)) {
        glfwPollEvents();
        ImGui_ImplOpenGL3_NewFrame();
        ImGui_ImplGlfw_NewFrame();
        ImGui::NewFrame();
        RenderFrame(window);
    }
    Shutdown();
    ImGui_ImplOpenGL3_Shutdown();
    ImGui_ImplGlfw_Shutdown();
    ImGui::DestroyContext();
    glfwDestroyWindow(window);
    glfwTerminate();
    return 0;
}

} // namespace sita
