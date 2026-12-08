#pragma once

#include <string>
#include <string_view>
#include <vector>
#include <unordered_map>
#include <cstdint>

// Keep OpenGL headers out of this header; the implementation includes GLFW.
typedef unsigned int GLuint;

namespace media {

enum class FileType {
    Image,
    Executable,
    Archive,
    Document,
    Unknown
};

struct MediaAsset {
    FileType type = FileType::Unknown;
    GLuint texture_id = 0;
    int width = 0;
    int height = 0;
    bool is_loaded = false;
};

namespace utils {
    [[nodiscard]] FileType get_file_type(std::string_view filepath);
    [[nodiscard]] std::string_view get_file_icon(FileType type);
    [[nodiscard]] std::string_view get_file_warning(FileType type);
}

class MediaCache {
public:
    MediaCache() = default;
    ~MediaCache();

    MediaCache(const MediaCache&) = delete;
    MediaCache& operator=(const MediaCache&) = delete;

    MediaCache(MediaCache&& other) noexcept;
    MediaCache& operator=(MediaCache&& other) noexcept;

    const MediaAsset& get_or_load_image(const std::string& filepath);
    const MediaAsset& get_or_load_image_from_memory(const std::string& asset_id, const std::vector<uint8_t>& data);

    void cache_decrypted_file(const std::string& filename, std::vector<uint8_t> data);
    const std::vector<uint8_t>* get_decrypted_file(const std::string& filename) const;

    // Call before destroying the OpenGL context (glfwTerminate); the destructor
    // cannot release GPU textures once the context is gone.
    void clear_and_destroy_textures();

private:
    std::unordered_map<std::string, MediaAsset> texture_cache_;
    std::unordered_map<std::string, std::vector<uint8_t>> decrypted_cache_;
};

} // namespace media