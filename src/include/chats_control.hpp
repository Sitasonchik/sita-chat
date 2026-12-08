#pragma once
#include "crypto_io.hpp"
#include <filesystem>
#include <vector>
#include <string>

struct ChatPreview {
    std::string peer_id;
    std::string filepath;
    std::string display_name;
};

class ChatManager {
public:
    static std::vector<ChatPreview> get_available_chats();
};

class chats_base {
public:
    std::string password;
    std::vector<chat_file_json> data_base;

    bool read_db();
    chat_file_json* get_chat(const std::string& filepath);
};