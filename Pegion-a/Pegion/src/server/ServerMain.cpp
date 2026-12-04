// ServerMain.cpp —— 服务端进程入口：启动 ChatServer 并等待退出信号
#include "server/ServerMain.h"

#include <atomic>

#include "common/Logger.h"
#include "common/Version.h"
#include "common/WinSockUtil.h"
#include "server/ChatServer.h"

namespace pegion {

namespace {

ChatServer* g_server = nullptr;   // 供控制台事件处理器访问
std::atomic<bool> g_stopping{false};

BOOL WINAPI ConsoleHandler(DWORD eventType) {
    if (eventType == CTRL_C_EVENT || eventType == CTRL_BREAK_EVENT ||
        eventType == CTRL_CLOSE_EVENT) {
        if (!g_stopping.exchange(true)) {
            LogInfo("收到退出信号，正在关闭服务端...");
            if (g_server != nullptr) g_server->Stop();
        }
        return TRUE;
    }
    return FALSE;
}

}  // namespace

int RunServer(const ServerOptions& options) {
    Logger::Instance().OpenFile("logs/server.log");
    LogInfo(std::string("Pegion ") + PEGION_VERSION_SHORT + " 服务端启动（build " +
            PEGION_VERSION_FULL + "）");

    ChatServer server(options);
    g_server = &server;
    SetConsoleCtrlHandler(ConsoleHandler, TRUE);

    if (!server.Start()) {
        LogError("服务端启动失败，请检查端口是否被占用");
        g_server = nullptr;
        SetConsoleCtrlHandler(ConsoleHandler, FALSE);
        return 1;
    }

    LogInfo("按 Ctrl+C 停止服务端");
    server.WaitForExit();

    server.Stop();  // 幂等：正常退出路径再确保一次清理
    g_server = nullptr;
    SetConsoleCtrlHandler(ConsoleHandler, FALSE);
    Logger::Instance().Close();
    return 0;
}

}  // namespace pegion
