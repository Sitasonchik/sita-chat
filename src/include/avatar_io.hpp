#pragma once
#include <cstdint>
#include <string>
#include <vector>

namespace avatar {
constexpr size_t MaxBytes = 128 * 1024;
constexpr int MaxDimension = 512;
// Empty bytes represent a reset, both on disk and on the wire.
void validate(const std::vector<uint8_t>& bytes);
std::vector<uint8_t> read_image(const std::string& path);
std::string peer_id_from_chat(const std::string& path);
std::string storage_path(const std::string& id); // empty ID is the local profile
void save(const std::string& id, const std::vector<uint8_t>& bytes, const std::string& password);
std::vector<uint8_t> load(const std::string& id, const std::string& password);
}
