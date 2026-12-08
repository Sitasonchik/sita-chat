#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include "include/chats_control.hpp"
#include "include/crypto_io.hpp"
#include "include/media_io.hpp"
#include "include/network_connection.hpp"

struct GLFWwindow;

namespace sita {

inline constexpr uint64_t MaxFileSize = 64 * 1024 * 1024;
inline constexpr size_t ChunkSize = 32768;
inline constexpr uint64_t MaxDownloadStorage = 512 * 1024 * 1024;
inline constexpr size_t MaxHistoryMessages = 10000;
inline constexpr size_t MaxTextSize = 4096;

using Key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;

struct App {
    Net_IO network;
    chats_base database;
    Key identity{nullptr, EVP_PKEY_free};
    chat_file_json chat;
    std::mutex mutex;
    std::unordered_map<std::string, std::vector<uint8_t>> files;
    media::MediaCache media;
    std::thread connection;
    std::thread transfer;
    std::thread dialog;
    std::atomic<bool> connected{false};
    std::atomic<bool> connecting{false};
    std::atomic<bool> busy{false};
    std::atomic<bool> selecting{false};
    bool unlocked = false;
    bool use_upnp = false;
    std::atomic<bool> accept_files{false};
    std::atomic<bool> cancel_connection{false};
    std::string internet_endpoint;
    char nickname[64] = "User";
    char password[128] = "";
    char address[256] = "127.0.0.1";
    char input[4096] = "";
    char fingerprint[96] = "";
    int role = 0;
    int port = 8080;
    std::string peer_id;
    std::string peer_key;
    std::string peer_name = "Peer";
    std::string notice;
    std::string pending_file;
};

extern App app;

int Run();
void Unlock();
void StartConnection();
void Disconnect();
void SendText(const std::string& text);
void SelectFile();
void ProcessPendingFile();

// The caller must hold app.mutex for history and attachment operations.
void OpenChatLocked(const std::string& path);
void CacheFile(const std::string& name);
void ExportFile(const std::string& name);

void ApplyTheme();
void RenderFrame(GLFWwindow* window);

} // namespace sita
