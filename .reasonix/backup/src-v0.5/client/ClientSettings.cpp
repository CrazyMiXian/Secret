// ClientSettings.cpp —— 自己实现 UTF-8 的 key=value 读写
//
// 不用 GetPrivateProfileString/WritePrivateProfileString：这两个 API 在文件里
// 没有 BOM 时会按 ANSI 代码页处理，中文昵称会被写成 "???"。这里统一用 UTF-8，
// 顺便让配置文件跨机器拷贝也不会乱码。
#include "client/ClientSettings.h"

#include <string>
#include <vector>

#include "common/Text.h"
#include "common/WindowsHeader.h"

namespace pegion {

namespace {

std::string TrimLine(const std::string& s) {
    size_t begin = 0;
    size_t end = s.size();
    while (begin < end && (s[begin] == ' ' || s[begin] == '\t' || s[begin] == '\r')) ++begin;
    while (end > begin && (s[end - 1] == ' ' || s[end - 1] == '\t' || s[end - 1] == '\r')) --end;
    return s.substr(begin, end - begin);
}

void EnsureDirectoryOf(const std::wstring& path) {
    const size_t slash = path.find_last_of(L"\\/");
    if (slash != std::wstring::npos && slash > 0) {
        CreateDirectoryW(path.substr(0, slash).c_str(), nullptr);
    }
}

}  // namespace

std::wstring ClientSettingsPath() {
    wchar_t appData[MAX_PATH] = {0};
    const DWORD n = GetEnvironmentVariableW(L"APPDATA", appData, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) {
        return L"client.ini";  // 环境变量缺失时退化到当前目录
    }
    const std::wstring dir = std::wstring(appData) + L"\\Pegion";
    CreateDirectoryW(dir.c_str(), nullptr);
    return dir + L"\\client.ini";
}

ClientSettings LoadClientSettingsFrom(const std::wstring& path) {
    ClientSettings settings;  // 先用默认值

    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return settings;  // 没有配置文件就用默认值

    LARGE_INTEGER size{};
    if (!GetFileSizeEx(h, &size) || size.QuadPart <= 0) {
        CloseHandle(h);
        return settings;
    }
    std::string content(static_cast<size_t>(size.QuadPart), '\0');
    DWORD read = 0;
    const bool ok = ReadFile(h, &content[0], static_cast<DWORD>(content.size()), &read, nullptr) != 0;
    CloseHandle(h);
    if (!ok) return settings;
    content.resize(read);

    // 逐行解析 "key=value"
    size_t pos = 0;
    while (pos < content.size()) {
        size_t eol = content.find('\n', pos);
        if (eol == std::string::npos) eol = content.size();
        const std::string line = TrimLine(content.substr(pos, eol - pos));
        pos = eol + 1;
        if (line.empty() || line[0] == '#' || line[0] == ';' || line[0] == '[') continue;

        const size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        const std::string key = TrimLine(line.substr(0, eq));
        const std::string value = TrimLine(line.substr(eq + 1));

        if (key == "host" && !value.empty()) {
            settings.host = value;
        } else if (key == "port") {
            try {
                const int port = std::stoi(value);
                if (port > 0 && port <= 65535) settings.port = port;
            } catch (...) {
                // 端口非法就保持默认值
            }
        } else if (key == "nick") {
            settings.nick = value;
        }
    }
    return settings;
}

bool SaveClientSettingsTo(const std::wstring& path, const ClientSettings& settings) {
    EnsureDirectoryOf(path);

    std::string content = "# Pegion 客户端配置（自动生成，可手工编辑）\n";
    content += "[connection]\n";
    content += "host=" + settings.host + "\n";
    content += "port=" + std::to_string(settings.port) + "\n";
    content += "nick=" + settings.nick + "\n";

    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    const bool ok =
        WriteFile(h, content.data(), static_cast<DWORD>(content.size()), &written, nullptr) != 0;
    CloseHandle(h);
    if (!ok || written != content.size()) return false;

    // 回验：确认写进去的内容能被自己读回来（含中文昵称）
    const ClientSettings readBack = LoadClientSettingsFrom(path);
    return readBack.host == settings.host && readBack.port == settings.port &&
           readBack.nick == settings.nick;
}

ClientSettings LoadClientSettings() { return LoadClientSettingsFrom(ClientSettingsPath()); }

bool SaveClientSettings(const ClientSettings& settings) {
    return SaveClientSettingsTo(ClientSettingsPath(), settings);
}

}  // namespace pegion
