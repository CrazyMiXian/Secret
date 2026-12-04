// ClientMain.h —— Win32 GUI 客户端入口
#pragma once

#include <string>

namespace pegion {

struct ClientOptions {
    std::string host;  // 为空表示使用上次保存的地址
    int port = 0;      // 0 表示使用上次保存的端口
    std::string nick;  // 为空表示使用上次保存的昵称（仅回填，不自动登录）
};

// 启动 GUI 客户端；返回进程退出码
int RunClient(const ClientOptions& options);

}  // namespace pegion
