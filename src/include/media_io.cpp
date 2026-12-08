#include "media_io.hpp"

#define STB_IMAGE_IMPLEMENTATION
#include "stb_image.h"
#include <GLFW/glfw3.h>
#include <openssl/crypto.h>
#include <algorithm>
#include <cctype>
#include <climits>
#include <filesystem>
#include <memory>
#include <utility>

namespace media {
namespace {
void wipe(std::vector<uint8_t>& data) {
    if (!data.empty()) OPENSSL_cleanse(data.data(), data.size());
}
bool dimensions_ok(int width, int height) {
    return width > 0 && height > 0 && width <= 8192 && height <= 8192 &&
           static_cast<uint64_t>(width) * height <= 16 * 1024 * 1024;
}
void upload(MediaAsset& asset, unsigned char* pixels, int width, int height) {
    std::unique_ptr<unsigned char, decltype(&stbi_image_free)> data(pixels, stbi_image_free);
    if (!data || !dimensions_ok(width, height) || !glfwGetCurrentContext()) return;
    GLint max_size = 0, previous = 0;
    glGetIntegerv(GL_MAX_TEXTURE_SIZE, &max_size);
    if (width > max_size || height > max_size) return;
    glGetIntegerv(GL_TEXTURE_BINDING_2D, &previous);
    GLuint texture = 0;
    glGenTextures(1, &texture);
    if (!texture) return;
    glBindTexture(GL_TEXTURE_2D, texture);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
    glTexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
    glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA, width, height, 0, GL_RGBA, GL_UNSIGNED_BYTE, data.get());
    GLenum error = glGetError();
    glBindTexture(GL_TEXTURE_2D, static_cast<GLuint>(previous));
    if (error != GL_NO_ERROR) { glDeleteTextures(1, &texture); return; }
    asset.texture_id = texture; asset.width = width; asset.height = height; asset.is_loaded = true;
}
}
namespace utils {
FileType get_file_type(std::string_view filepath) {
    size_t dot = filepath.find_last_of('.'), slash = filepath.find_last_of("/\\");
    if (dot == std::string_view::npos || (slash != std::string_view::npos && dot < slash)) return FileType::Unknown;
    std::string ext(filepath.substr(dot));
    std::transform(ext.begin(), ext.end(), ext.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (ext == ".png" || ext == ".jpg" || ext == ".jpeg" || ext == ".bmp" || ext == ".gif" || ext == ".webp") return FileType::Image;
    if (ext == ".exe" || ext == ".msi" || ext == ".bat" || ext == ".cmd" || ext == ".sh" || ext == ".bin" || ext == ".app" || ext == ".run") return FileType::Executable;
    if (ext == ".zip" || ext == ".rar" || ext == ".7z" || ext == ".tar" || ext == ".gz" || ext == ".iso") return FileType::Archive;
    if (ext == ".pdf" || ext == ".txt" || ext == ".doc" || ext == ".docx" || ext == ".md" || ext == ".rtf") return FileType::Document;
    return FileType::Unknown;
}
std::string_view get_file_icon(FileType type) {
    switch (type) {
        case FileType::Image: return "[IMG]";
        case FileType::Executable: return "[EXE]";
        case FileType::Archive: return "[ARC]";
        case FileType::Document: return "[DOC]";
        default: return "[FILE]";
    }
}
std::string_view get_file_warning(FileType type) {
    switch (type) {
        case FileType::Executable: return "WARNING: This is an executable file. Do not run it unless you trust the sender!";
        case FileType::Archive: return "This is an archive. Scan it with antivirus before extracting.";
        default: return "";
    }
}
}
MediaCache::~MediaCache() { clear_and_destroy_textures(); }
MediaCache::MediaCache(MediaCache&& other) noexcept {
    texture_cache_.swap(other.texture_cache_);
    decrypted_cache_.swap(other.decrypted_cache_);
}
MediaCache& MediaCache::operator=(MediaCache&& other) noexcept {
    if (this != &other) {
        clear_and_destroy_textures();
        texture_cache_.swap(other.texture_cache_);
        decrypted_cache_.swap(other.decrypted_cache_);
    }
    return *this;
}
void MediaCache::clear_and_destroy_textures() {
    // OpenGL resources must be released explicitly while their context is alive.
    if (glfwGetCurrentContext()) {
        for (auto& pair : texture_cache_)
            if (pair.second.texture_id) glDeleteTextures(1, &pair.second.texture_id);
    }
    texture_cache_.clear();
    for (auto& pair : decrypted_cache_) wipe(pair.second);
    decrypted_cache_.clear();
}
const MediaAsset& MediaCache::get_or_load_image(const std::string& filepath) {
    MediaAsset& asset = texture_cache_["disk:" + filepath];
    if (asset.is_loaded) return asset;
    asset.type = utils::get_file_type(filepath);
    if (!glfwGetCurrentContext() || filepath.find('\0') != std::string::npos) return asset;
    int width = 0, height = 0, channels = 0;
    if (!stbi_info(filepath.c_str(), &width, &height, &channels) || !dimensions_ok(width, height)) return asset;
    unsigned char* pixels = stbi_load(filepath.c_str(), &width, &height, &channels, 4);
    upload(asset, pixels, width, height);
    return asset;
}
const MediaAsset& MediaCache::get_or_load_image_from_memory(const std::string& id, const std::vector<uint8_t>& data) {
    MediaAsset& asset = texture_cache_["memory:" + id];
    if (asset.is_loaded) return asset;
    asset.type = FileType::Image;
    if (!glfwGetCurrentContext() || data.empty() || data.size() > INT_MAX) return asset;
    int width = 0, height = 0, channels = 0;
    int size = static_cast<int>(data.size());
    if (!stbi_info_from_memory(data.data(), size, &width, &height, &channels) || !dimensions_ok(width, height)) return asset;
    unsigned char* pixels = stbi_load_from_memory(data.data(), size, &width, &height, &channels, 4);
    upload(asset, pixels, width, height);
    return asset;
}
void MediaCache::cache_decrypted_file(const std::string& filename, std::vector<uint8_t> data) {
    auto it = decrypted_cache_.find(filename);
    if (it != decrypted_cache_.end()) { wipe(it->second); it->second.swap(data); }
    else decrypted_cache_.emplace(filename, std::move(data));
    auto image = texture_cache_.find("memory:" + filename);
    if (image != texture_cache_.end()) {
        if (image->second.texture_id && glfwGetCurrentContext()) glDeleteTextures(1, &image->second.texture_id);
        texture_cache_.erase(image);
    }
}
const std::vector<uint8_t>* MediaCache::get_decrypted_file(const std::string& filename) const {
    auto it = decrypted_cache_.find(filename);
    return it == decrypted_cache_.end() ? nullptr : &it->second;
}
} // namespace media
