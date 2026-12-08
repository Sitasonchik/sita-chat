cmake_minimum_required(VERSION 3.16)
project(sita_chat VERSION 0.2.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
find_package(nlohmann_json 3.11 REQUIRED)
find_package(OpenSSL REQUIRED)
find_package(Threads REQUIRED)
find_package(OpenGL REQUIRED)
find_package(glfw3 REQUIRED)
find_package(PkgConfig REQUIRED)
pkg_check_modules(MINIUPNPC REQUIRED IMPORTED_TARGET miniupnpc)

set(IMGUI_DIR "${CMAKE_CURRENT_SOURCE_DIR}/imgui")
add_library(imgui STATIC
    ${IMGUI_DIR}/imgui.cpp
    ${IMGUI_DIR}/imgui_draw.cpp
    ${IMGUI_DIR}/imgui_widgets.cpp
    ${IMGUI_DIR}/imgui_tables.cpp
    ${IMGUI_DIR}/backends/imgui_impl_glfw.cpp
    ${IMGUI_DIR}/backends/imgui_impl_opengl3.cpp
)
target_include_directories(imgui PUBLIC ${IMGUI_DIR} ${IMGUI_DIR}/backends)
target_link_libraries(imgui PUBLIC glfw OpenGL::GL)

add_library(sita_core STATIC
    src/include/crypro_io.cpp
    src/include/chats_control.cpp
    src/include/media_io.cpp
)
target_include_directories(sita_core PUBLIC src/include)
target_link_libraries(sita_core PUBLIC nlohmann_json::nlohmann_json OpenSSL::Crypto glfw OpenGL::GL)

add_executable(sita_chat
    src/main.cpp
    src/app.cpp
    src/ui.cpp
    src/include/network_connection.cpp
)
target_compile_definitions(sita_chat PRIVATE ASIO_STANDALONE)
target_link_libraries(sita_chat PRIVATE sita_core imgui OpenSSL::SSL Threads::Threads PkgConfig::MINIUPNPC)
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(sita_core PRIVATE -Wall -Wextra -Wpedantic)
    target_compile_options(sita_chat PRIVATE -Wall -Wextra -Wpedantic)
endif()
add_custom_command(TARGET sita_chat POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_directory "${CMAKE_CURRENT_SOURCE_DIR}/assets" "$<TARGET_FILE_DIR:sita_chat>/assets"
)
option(BUILD_TESTING "Build local regression tests (not distributed)" OFF)
include(CTest)
if(BUILD_TESTING)
    if(NOT EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/crypto_io_regression.cpp"
       OR NOT EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/network_regression.cpp")
        message(FATAL_ERROR "Local tests are not included in the public repository. Configure with -DBUILD_TESTING=OFF.")
    endif()
    add_executable(crypto_io_regression tests/crypto_io_regression.cpp)
    target_link_libraries(crypto_io_regression PRIVATE sita_core)
    add_test(NAME crypto_io_regression COMMAND crypto_io_regression)
    add_executable(network_regression tests/network_regression.cpp src/include/network_connection.cpp)
    target_compile_definitions(network_regression PRIVATE ASIO_STANDALONE)
    target_include_directories(network_regression PRIVATE src/include)
    target_link_libraries(network_regression PRIVATE OpenSSL::SSL OpenSSL::Crypto Threads::Threads PkgConfig::MINIUPNPC)
    add_test(NAME network_regression COMMAND network_regression)
    set_tests_properties(network_regression PROPERTIES TIMEOUT 60)
endif()
