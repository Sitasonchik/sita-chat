#pragma once
#include <fstream>
#include <iostream>
#include <vector>
#include <string>
#include <filesystem>
#include <sstream>
#include <iomanip>
#include <cstdint>
#include <nlohmann/json.hpp>

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/crypto.h>
#include <openssl/kdf.h>
#include <openssl/sha.h>

using json = nlohmann::json;

class PeerIdentity {
public:
    static std::string generate_peer_id(EVP_PKEY* pub_key);
    static std::string get_chat_filepath(const std::string& peer_id);
};

struct EncryptedPacket {
    std::string ephemeral_pubkey_hex;
    std::string iv_hex;
    std::string tag_hex;
    std::string ciphertext_hex;

    json to_json() const;
    static EncryptedPacket from_json(const json& j);
};

class MessageCipher {
private:
    static std::string bytes_to_hex(const unsigned char* data, size_t len);
    static std::vector<unsigned char> hex_to_bytes(const std::string& hex);

public:
    static std::string pubkey_to_hex(EVP_PKEY* pkey);
    static bool save_identity_key(EVP_PKEY* key, const std::string& filepath, const std::string& password);
    static EVP_PKEY* load_identity_key(const std::string& filepath, const std::string& password);
    
    static EncryptedPacket encrypt_message(const std::string& plaintext, const std::string& peer_pubkey_hex);
    static std::string decrypt_message(const EncryptedPacket& packet, EVP_PKEY* my_private_key);
    static EncryptedPacket encrypt_binary(const std::vector<uint8_t>& plaintext, const std::string& peer_pubkey_hex);
    static std::vector<uint8_t> decrypt_binary(const EncryptedPacket& packet, EVP_PKEY* my_private_key);
    static EVP_PKEY* pubkey_from_hex(const std::string& hex_str);

    static bool encrypt_file_to_disk(const std::string& input_path, const std::string& output_enc_path, const std::string& password);
    static bool decrypt_file_from_disk(const std::string& input_enc_path, const std::string& output_path, const std::string& password);
};

struct msg {
    std::string text;
    unsigned long time = 0;
    bool is_file = false;
    std::string filename;
    bool is_mine = false;
    json jformat;
    
    void to_json();
    void from_json(const json& in_data);
};

class chat_file_json {
public:
    std::string name;
    std::string peer_nickname = "Peer";
    std::vector<msg> msgs;

    void change_name(const std::string& new_name);
    bool read(const std::string& password);
    bool write(const std::string& password);

private:
    // main.cpp may ignore read() failure; do not overwrite the unreadable history.
    std::string failed_read_name_;
    bool save_encrypted_string(const std::string& json_str, const std::string& password);
};