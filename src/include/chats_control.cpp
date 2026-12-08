#include "chats_control.hpp"
#include <algorithm>
#include <stdexcept>

namespace {
std::vector<ChatPreview> scan_chats() {
    const std::filesystem::path directory("data/chats");
    for (const auto& path : {std::filesystem::path("data"), directory}) {
        std::error_code ec;
        auto status = std::filesystem::symlink_status(path, ec);
        if (ec && ec != std::errc::no_such_file_or_directory)
            throw std::filesystem::filesystem_error("Cannot inspect chat directory", path, ec);
        if (std::filesystem::is_symlink(status)) throw std::runtime_error("Symlink chat directory");
    }
    if (!std::filesystem::exists(directory)) return {};
    std::vector<ChatPreview> result;
    for (const auto& entry : std::filesystem::directory_iterator(directory)) {
        auto status = entry.symlink_status();
        if (!std::filesystem::is_regular_file(status)) continue;
        std::string filename = entry.path().filename().string();
        if (filename.size() != 42 || filename.compare(0, 5, "chat_") != 0 ||
            filename.compare(37, 5, ".json") != 0) continue;
        std::string id = filename.substr(5, 32);
        if (id.find_first_not_of("0123456789abcdef") != std::string::npos) continue;
        result.push_back({id, entry.path().string(), id.substr(0, 8) + "..."});
    }
    std::sort(result.begin(), result.end(), [](const ChatPreview& a, const ChatPreview& b) {
        return a.peer_id < b.peer_id;
    });
    return result;
}
}
std::vector<ChatPreview> ChatManager::get_available_chats() {
    try { return scan_chats(); }
    catch (const std::exception&) { return {}; }
}

bool chats_base::read_db() {
    try {
        std::vector<chat_file_json> loaded;
        for (const auto& preview : scan_chats()) {
            chat_file_json chat;
            chat.change_name(preview.filepath);
            if (!chat.read(password)) return false;
            loaded.push_back(std::move(chat));
        }
        data_base.swap(loaded);
        return true;
    } catch (...) { return false; }
}
chat_file_json* chats_base::get_chat(const std::string& filepath) {
    for (auto& chat : data_base) if (chat.name == filepath) return &chat;
    return nullptr;
}
