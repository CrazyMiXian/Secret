// ClientSettings.h —— 记住上次的连接信息（服务器地址 / 端口 / 昵称）
//
// 保存位置：%APPDATA%\Pegion\client.ini
// 放在用户目录而不是 exe 旁边，这样即使程序被放在 Program Files 下也能正常写入。
#pragma once

#include <string>

namespace pegion {

struct ClientSettings {
    std::string host = "127.0.0.1";
    int port = 9000;
    std::string nick;
};

// 默认配置文件路径（不存在时也会给出预期路径，便于首次保存）
std::wstring ClientSettingsPath();

// 读写默认位置
ClientSettings LoadClientSettings();
bool SaveClientSettings(const ClientSettings& settings);

// 指定路径的版本（单元测试用，避免污染真实配置）
ClientSettings LoadClientSettingsFrom(const std::wstring& path);
bool SaveClientSettingsTo(const std::wstring& path, const ClientSettings& settings);

}  // namespace pegion
