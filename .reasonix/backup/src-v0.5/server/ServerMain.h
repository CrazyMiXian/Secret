// ServerMain.h —— 服务端入口
#pragma once

#include <string>

namespace pegion {

struct ServerOptions {
    int port = 9000;
    int maxClients = 256;
    std::string dataDir = "data";      // 历史日志、上传文件目录
    int idleTimeoutSec = 45;           // 心跳超时秒数
    int heartbeatScanMs = 5000;        // 心跳扫描周期
};

// 启动聊天服务器；阻塞直到收到退出信号（Ctrl+C / 控制台事件）
int RunServer(const ServerOptions& options);

}  // namespace pegion
