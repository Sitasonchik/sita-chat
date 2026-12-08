#include "app.hpp"

#include <algorithm>
#include <ctime>
#include <exception>

#include "imgui.h"
#include "imgui_impl_opengl3.h"
#include <GLFW/glfw3.h>

namespace sita {
namespace {

namespace Rei {
const ImVec4 Rail{.075f, .095f, .12f, 1};
const ImVec4 Sidebar{.105f, .135f, .17f, 1};
const ImVec4 Chat{.145f, .18f, .22f, 1};
const ImVec4 Surface{.19f, .235f, .28f, 1};
const ImVec4 Ice{.64f, .83f, .90f, 1};
const ImVec4 Red{.85f, .34f, .40f, 1};
const ImVec4 Muted{.56f, .65f, .71f, 1};
} // namespace Rei

void Avatar(const char* label, bool mine, float size = 36.f) {
    const auto p = ImGui::GetCursorScreenPos();
    auto* draw = ImGui::GetWindowDrawList();
    draw->AddCircleFilled(ImVec2(p.x + size / 2, p.y + size / 2), size / 2,
        ImGui::ColorConvertFloat4ToU32(mine ? Rei::Ice : Rei::Red));
    const auto text_size = ImGui::CalcTextSize(label);
    draw->AddText(ImVec2(p.x + (size - text_size.x) / 2, p.y + (size - text_size.y) / 2),
        ImGui::ColorConvertFloat4ToU32(Rei::Rail), label);
    ImGui::Dummy(ImVec2(size, size));
}

void RenderLogin() {
    const auto* vp = ImGui::GetMainViewport();
    ImGui::SetNextWindowPos(
        ImVec2(vp->WorkPos.x + vp->WorkSize.x / 2, vp->WorkPos.y + vp->WorkSize.y / 2),
        ImGuiCond_Always, ImVec2(.5f, .5f));
    ImGui::SetNextWindowSize(ImVec2(std::min(460.f, vp->WorkSize.x), 430));
    ImGui::Begin("Welcome", nullptr, ImGuiWindowFlags_NoDecoration | ImGuiWindowFlags_NoMove);
    ImGui::TextColored(Rei::Ice, "S I T A  /  M E S S E N G E R");
    ImGui::Spacing();
    ImGui::Text("Your conversations. Your keys.");
    ImGui::TextDisabled("Unlock your local encrypted profile to continue.");
    ImGui::Spacing();
    ImGui::SetNextItemWidth(-1);
    ImGui::InputTextWithHint("##nickname", "Your nickname", app.nickname, sizeof(app.nickname));
    ImGui::SetNextItemWidth(-1);
    const bool enter = ImGui::InputTextWithHint(
        "##password", "Master password", app.password, sizeof(app.password),
        ImGuiInputTextFlags_Password | ImGuiInputTextFlags_EnterReturnsTrue);
    if (ImGui::Button("Unlock profile", ImVec2(-1, 44)) || enter) Unlock();
    ImGui::Spacing();
    ImGui::TextWrapped("%s", app.notice.c_str());
    ImGui::Spacing();
    ImGui::TextDisabled("First visit? A local profile is created automatically.");
    ImGui::TextWrapped("Keep your password safe. There is no password recovery.");
    ImGui::End();
}

void RenderAttachment(const msg& m) {
    ImGui::TextWrapped("Attachment: %s", m.filename.c_str());
    auto found = app.files.find(m.filename);
    if (found == app.files.end()) {
        if (ImGui::SmallButton("Load preview / decrypt")) CacheFile(m.filename);
        return;
    }
    if (media::utils::get_file_type(m.filename) == media::FileType::Image) {
        const auto& image = app.media.get_or_load_image_from_memory(m.filename, found->second);
        if (image.is_loaded) {
            const float scale = std::min({1.f, 340.f / image.width, 240.f / image.height,
                std::max(1.f, ImGui::GetContentRegionAvail().x) / image.width});
            ImGui::Image((ImTextureID)(intptr_t)image.texture_id,
                ImVec2(image.width * scale, image.height * scale));
        } else {
            ImGui::TextDisabled("Preview unavailable");
        }
    }
    ImGui::TextDisabled("%.1f KiB", found->second.size() / 1024.f);
    if (ImGui::SmallButton("Export unencrypted copy")) ExportFile(m.filename);
}

void RenderChat() {
    ProcessPendingFile();
    const auto* vp = ImGui::GetMainViewport();
    ImGui::SetNextWindowPos(vp->WorkPos);
    ImGui::SetNextWindowSize(vp->WorkSize);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(0, 0));
    ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(0, 0));
    ImGui::Begin("Sita", nullptr, ImGuiWindowFlags_NoDecoration | ImGuiWindowFlags_NoMove);
    ImGui::PopStyleVar(2);
    const float sidebar = std::min(260.f, vp->WorkSize.x * .28f);
    ImGui::PushStyleColor(ImGuiCol_ChildBg, Rei::Rail);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(12, 16));
    ImGui::BeginChild("navigation", ImVec2(72, 0), ImGuiChildFlags_AlwaysUseWindowPadding);
    ImGui::PushStyleVar(ImGuiStyleVar_FrameRounding, 16);
    ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(.34f, .52f, .60f, 1));
    if (ImGui::Button("S", ImVec2(48, 48))) ImGui::OpenPopup("About Sita");
    ImGui::PopStyleColor();
    if (ImGui::BeginPopup("About Sita")) {
        ImGui::TextColored(Rei::Ice, "SITA MESSENGER");
        ImGui::TextDisabled("Direct messages. Local keys.");
        ImGui::EndPopup();
    }
    ImGui::Spacing();
    ImGui::Separator();
    ImGui::Spacing();

    ImGui::BeginChild("chat_shortcuts", ImVec2(0, -64), ImGuiChildFlags_None, ImGuiWindowFlags_NoScrollbar);
    const auto chats = ChatManager::get_available_chats();
    ImGui::BeginDisabled(app.connected || app.connecting || app.busy);
    int chat_index = 0;
    for (const auto& item : chats) {
        std::lock_guard<std::mutex> lock(app.mutex);
        ImGui::PushID(item.filepath.c_str());
        const bool selected = app.chat.name == item.filepath;
        ImGui::PushStyleColor(ImGuiCol_Button, selected ? ImVec4(.34f, .52f, .60f, 1) : Rei::Surface);
        const std::string label = std::to_string(++chat_index);
        const bool clicked = ImGui::Button(label.c_str(), ImVec2(48, 48));
        ImGui::PopStyleColor();
        if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled)) {
            ImGui::BeginTooltip();
            ImGui::TextUnformatted(item.display_name.c_str());
            if (app.connected || app.connecting || app.busy)
                ImGui::TextDisabled("Disconnect before switching conversations");
            ImGui::EndTooltip();
        }
        if (clicked) OpenChatLocked(item.filepath);
        ImGui::PopID();
    }
    ImGui::EndDisabled();
    if (chats.empty()) {
        ImGui::TextDisabled(" --");
        if (ImGui::IsItemHovered()) ImGui::SetTooltip("No conversations yet");
    }
    ImGui::EndChild();
    Avatar("S", false, 48);
    if (ImGui::IsItemHovered()) ImGui::SetTooltip("Sita Messenger");
    ImGui::PopStyleVar();
    ImGui::EndChild();
    ImGui::PopStyleVar();
    ImGui::PopStyleColor();
    ImGui::SameLine(0, 0);
    ImGui::BeginChild("sidebar", ImVec2(sidebar, 0), ImGuiChildFlags_AlwaysUseWindowPadding);
    ImGui::TextColored(Rei::Ice, "Sita / Direct messages");
    ImGui::TextDisabled("PRIVATE  /  P2P");
    ImGui::Spacing();
    ImGui::Separator();
    ImGui::Spacing();
    Avatar("ME", true, 32);
    ImGui::SameLine();
    ImGui::BeginGroup();
    ImGui::Text("%s", app.nickname);
    ImGui::TextDisabled("Local encrypted profile");
    ImGui::EndGroup();
    if (ImGui::SmallButton("Copy my identity"))
        ImGui::SetClipboardText(app.peer_id.c_str());
    if (ImGui::SmallButton("Copy TLS fingerprint"))
        ImGui::SetClipboardText(app.network.get_local_fingerprint().c_str());
    ImGui::Spacing();
    ImGui::Separator();
    ImGui::Spacing();

    ImGui::TextDisabled("CONNECTION");
    ImGui::BeginDisabled(app.connected || app.connecting);
    ImGui::RadioButton("Host", &app.role, 0);
    ImGui::SameLine();
    ImGui::RadioButton("Join", &app.role, 1);
    if (app.role) {
        ImGui::SetNextItemWidth(-1);
        ImGui::InputTextWithHint("##address", "Address", app.address, sizeof(app.address));
    }
    ImGui::SetNextItemWidth(-1);
    ImGui::InputInt("##port", &app.port, 0);
    ImGui::SetNextItemWidth(-1);
    ImGui::InputTextWithHint("##fingerprint", "Trusted peer TLS fingerprint (required)",
        app.fingerprint, sizeof(app.fingerprint));
    if (app.role == 0) ImGui::Checkbox("Open router port (UPnP)", &app.use_upnp);
    ImGui::EndDisabled();
    bool accept = app.accept_files;
    if (ImGui::Checkbox("Allow incoming attachments", &accept)) app.accept_files = accept;
    {
        std::lock_guard<std::mutex> lock(app.mutex);
        if (!app.internet_endpoint.empty()) ImGui::TextWrapped("%s", app.internet_endpoint.c_str());
    }
    if (app.connected || app.connecting) {
        if (ImGui::Button(app.connecting ? "Cancel connection" : "Disconnect", ImVec2(-1, 36)))
            Disconnect();
    } else if (ImGui::Button(app.role ? "Connect to peer" : "Wait for peer", ImVec2(-1, 36))) {
        StartConnection();
    }
    ImGui::Spacing();
    ImGui::TextWrapped("Share your TLS fingerprint privately. Host needs a public IP + TCP forwarding, UPnP, or a VPN. CGNAT requires a VPN/relay.");
    ImGui::EndChild();
    ImGui::SameLine(0, 0);
    ImGui::PushStyleColor(ImGuiCol_ChildBg, Rei::Chat);
    ImGui::BeginChild("conversation", ImVec2(0, 0), ImGuiChildFlags_AlwaysUseWindowPadding);
    {
        std::lock_guard<std::mutex> lock(app.mutex);
        ImGui::TextColored(Rei::Ice, "@");
        ImGui::SameLine();
        ImGui::Text("%s", app.chat.name.empty() ? "Direct messages" : app.peer_name.c_str());
        ImGui::SameLine();
        ImGui::TextColored(app.connected ? Rei::Ice : Rei::Muted,
            "%s", app.connected ? "  Connected" : app.connecting ? "  Connecting..." : "  Offline");
        ImGui::TextWrapped("%s", app.notice.c_str());
    }
    ImGui::Separator();
    ImGui::BeginChild("messages", ImVec2(0, -108), ImGuiChildFlags_AlwaysUseWindowPadding);
    {
        std::lock_guard<std::mutex> lock(app.mutex);
        const bool at_bottom = ImGui::GetScrollY() >= ImGui::GetScrollMaxY() - 20;
        if (app.chat.msgs.empty()) {
            ImGui::Dummy(ImVec2(0, 32));
            Avatar("@", true, 64);
            ImGui::Spacing();
            ImGui::TextColored(Rei::Ice, "This is the beginning of your conversation.");
            ImGui::TextWrapped("A quiet place to stay connected. Send a message or share a file.");
            ImGui::TextDisabled("Your history stays encrypted on this device.");
        }
        int index = 0;
        for (const auto& m : app.chat.msgs) {
            ImGui::PushID(index++);
            ImGui::Spacing();
            Avatar(m.is_mine ? "ME" : "@", m.is_mine);
            ImGui::SameLine(0, 12);
            ImGui::BeginGroup();
            ImGui::PushTextWrapPos(ImGui::GetWindowContentRegionMax().x - 12);
            const auto timestamp = static_cast<std::time_t>(m.time);
            char time[32] = "";
            if (auto* tm = std::localtime(&timestamp))
                std::strftime(time, sizeof(time), "%d %b  %H:%M", tm);
            ImGui::TextColored(m.is_mine ? Rei::Ice : Rei::Red, "%s",
                m.is_mine ? app.nickname : app.peer_name.c_str());
            ImGui::SameLine();
            ImGui::TextDisabled("%s", time);
            try {
                if (m.is_file) RenderAttachment(m);
                else ImGui::TextWrapped("%s", m.text.c_str());
            } catch (const std::exception& e) {
                app.notice = e.what();
            }
            ImGui::PopTextWrapPos();
            ImGui::EndGroup();
            ImGui::PopID();
        }
        if (at_bottom) ImGui::SetScrollHereY(1);
    }
    ImGui::EndChild();
    ImGui::BeginDisabled(!app.connected || app.busy);
    ImGui::SetNextItemWidth(std::max(80.f, ImGui::GetContentRegionAvail().x - 160));
    const bool enter = ImGui::InputTextWithHint(
        "##message", "Message your peer...", app.input, sizeof(app.input),
        ImGuiInputTextFlags_EnterReturnsTrue);
    ImGui::SameLine();
    if ((ImGui::Button("Send", ImVec2(64, 0)) || enter) && app.input[0] && app.connected && !app.busy) {
        const std::string text = app.input;
        SendText(text);
    }
    ImGui::SameLine();
    ImGui::BeginDisabled(app.selecting);
    if (ImGui::Button("Attach")) SelectFile();
    ImGui::EndDisabled();
    ImGui::EndDisabled();
    ImGui::TextDisabled("%s", app.busy ? "Sending..." : app.selecting
        ? "File picker is open..." : "Enter to send  /  Attachments up to 64 MiB");
    ImGui::EndChild();
    ImGui::PopStyleColor();
    ImGui::End();
}

} // namespace

void ApplyTheme() {
    ImGui::StyleColorsDark();
    auto& s = ImGui::GetStyle();
    s.WindowPadding = ImVec2(16, 16);
    s.FramePadding = ImVec2(12, 10);
    s.ItemSpacing = ImVec2(8, 8);
    s.WindowRounding = 8;
    s.ChildRounding = 0;
    s.FrameRounding = 6;
    s.PopupRounding = 8;
    s.ScrollbarRounding = 8;
    s.ScrollbarSize = 10;
    s.WindowBorderSize = 0;
    s.ChildBorderSize = 0;
    auto* c = s.Colors;
    c[ImGuiCol_WindowBg] = Rei::Chat;
    c[ImGuiCol_ChildBg] = Rei::Sidebar;
    c[ImGuiCol_FrameBg] = Rei::Surface;
    c[ImGuiCol_FrameBgHovered] = ImVec4(.23f, .29f, .34f, 1);
    c[ImGuiCol_FrameBgActive] = ImVec4(.26f, .33f, .39f, 1);
    c[ImGuiCol_Button] = ImVec4(.28f, .43f, .50f, 1);
    c[ImGuiCol_ButtonHovered] = ImVec4(.36f, .55f, .63f, 1);
    c[ImGuiCol_ButtonActive] = ImVec4(.24f, .37f, .44f, 1);
    c[ImGuiCol_Header] = ImVec4(.23f, .31f, .37f, 1);
    c[ImGuiCol_HeaderHovered] = ImVec4(.25f, .34f, .40f, 1);
    c[ImGuiCol_HeaderActive] = ImVec4(.29f, .39f, .45f, 1);
    c[ImGuiCol_Text] = ImVec4(.88f, .92f, .94f, 1);
    c[ImGuiCol_TextDisabled] = Rei::Muted;
    c[ImGuiCol_CheckMark] = Rei::Ice;
    c[ImGuiCol_SliderGrab] = Rei::Ice;
    c[ImGuiCol_Separator] = ImVec4(.22f, .28f, .33f, 1);
    c[ImGuiCol_TextSelectedBg] = ImVec4(.46f, .71f, .82f, .30f);
    c[ImGuiCol_NavCursor] = Rei::Ice;
}

void RenderFrame(GLFWwindow* window) {
    if (app.unlocked) RenderChat();
    else RenderLogin();
    ImGui::Render();
    int w, h;
    glfwGetFramebufferSize(window, &w, &h);
    glViewport(0, 0, w, h);
    glClearColor(Rei::Rail.x, Rei::Rail.y, Rei::Rail.z, 1);
    glClear(GL_COLOR_BUFFER_BIT);
    ImGui_ImplOpenGL3_RenderDrawData(ImGui::GetDrawData());
    glfwSwapBuffers(window);
}

} // namespace sita
