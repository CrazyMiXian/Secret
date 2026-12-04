// main.cpp —— 程序入口：按命令行参数切换 服务端 / GUI 客户端 / 测试 三种角色
//
//   Pegion.exe --server [--port 9000] [--data data] [--max-clients 256]
//   Pegion.exe --client [--host 127.0.0.1] [--port 9000] [--nick 昵称]
//   Pegion.exe --test   [--filter 用例名] [--no-e2e] [--port 19100]
//
// 注意：参数不用 main 的 char** argv —— 那是按 ANSI 代码页转换的，
// 中文昵称（如 --nick 小明）在 GBK 系统上会变成乱码。这里改用
// GetCommandLineW + CommandLineToArgvW 拿到 UTF-16 再转 UTF-8。

#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

#include "client/ClientMain.h"
#include "common/Text.h"
#include "common/Version.h"
#include "common/WindowsHeader.h"  // CommandLineToArgvW
#include "common/WinSockUtil.h"
#include "server/ServerMain.h"
#include "test/TestMain.h"

#include <shellapi.h>

namespace {

void PrintUsage() {
    std::cout << "Pegion " PEGION_VERSION_SHORT
                 " —— 多线程多人聊天室（操作系统课程设计）\n"
                 "\n"
                 "用法:\n"
                 "  Pegion.exe --server [--port 9000] [--data data] [--max-clients 256]\n"
                 "  Pegion.exe --client [--host 127.0.0.1] [--port 9000] [--nick 昵称]\n"
                 "  Pegion.exe --test   [--filter 用例名] [--no-e2e] [--port 19100]\n"
                 "\n"
                 "参数:\n"
                 "  --server        启动聊天服务器（阻塞运行，Ctrl+C 退出）\n"
                 "  --client        启动 Win32 图形界面客户端（不带任何参数时默认执行此项）\n"
                 "  --test          运行单元测试与并发集成测试\n"
                 "  --port N        端口号，默认 9000（测试模式默认 19100）\n"
                 "  --host ADDR     客户端连接的服务器地址，支持 IPv4 与域名；\n"
                 "                  省略时使用上次成功登录保存的地址\n"
                 "  --nick NAME     客户端登录昵称；省略时使用上次保存的昵称\n"
                 "  --data DIR      服务端数据目录，默认 data\n"
                 "  --max-clients N 服务端最大在线会话数，默认 256\n"
                 "  --version, -v   显示版本号\n"
                 "  --help, -h      显示本帮助\n"
                 "\n";
}

// 解析 "--key value" 形式的参数；找不到返回 false
bool TakeValue(const std::vector<std::string>& args, const char* key, std::string& out) {
    for (size_t i = 1; i + 1 < args.size(); ++i) {
        if (args[i] == key) {
            out = args[i + 1];
            return true;
        }
    }
    return false;
}

bool HasFlag(const std::vector<std::string>& args, const char* key) {
    for (size_t i = 1; i < args.size(); ++i) {
        if (args[i] == key) return true;
    }
    return false;
}

// 取 UTF-8 编码的命令行参数（内含 argv[0]）
std::vector<std::string> Utf8CommandLine() {
    std::vector<std::string> args;
    int argc = 0;
    LPWSTR* wargv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (wargv == nullptr) {
        args.push_back("Pegion.exe");
        return args;
    }
    for (int i = 0; i < argc; ++i) {
        args.push_back(pegion::WideToUtf8(wargv[i]));
    }
    LocalFree(wargv);
    return args;
}

}  // namespace

int main() {
    pegion::SetupConsoleUtf8();

    const std::vector<std::string> args = Utf8CommandLine();
    std::string value;

    // 无参数（例如双击 exe）：直接进入图形客户端，避免用户以为程序没反应
    if (args.size() < 2) {
        pegion::WsaGuard wsa;
        if (!wsa.Ok()) {
            std::cout << "初始化 WinSock 失败: " << pegion::LastSocketErrorText() << "\n";
            return 2;
        }
        return pegion::RunClient(pegion::ClientOptions{});
    }

    if (HasFlag(args, "--help") || HasFlag(args, "-h") || HasFlag(args, "/?")) {
        PrintUsage();
        return 0;
    }

    if (HasFlag(args, "--version") || HasFlag(args, "-v")) {
        std::cout << "Pegion " PEGION_VERSION_SHORT " (" PEGION_VERSION_FULL ")\n";
        return 0;
    }

    pegion::WsaGuard wsa;
    if (!wsa.Ok()) {
        std::cout << "初始化 WinSock 失败: " << pegion::LastSocketErrorText() << "\n";
        return 2;
    }

    if (HasFlag(args, "--server")) {
        pegion::ServerOptions options;
        if (TakeValue(args, "--port", value)) options.port = std::stoi(value);
        if (TakeValue(args, "--data", value)) options.dataDir = value;
        if (TakeValue(args, "--max-clients", value)) options.maxClients = std::stoi(value);
        return pegion::RunServer(options);
    }

    if (HasFlag(args, "--client")) {
        pegion::ClientOptions options;
        if (TakeValue(args, "--host", value)) options.host = value;
        if (TakeValue(args, "--port", value)) options.port = std::stoi(value);
        if (TakeValue(args, "--nick", value)) options.nick = value;
        return pegion::RunClient(options);
    }

    if (HasFlag(args, "--test")) {
        pegion::TestOptions options;
        if (TakeValue(args, "--filter", value)) options.filter = value;
        if (TakeValue(args, "--port", value)) options.port = std::stoi(value);
        if (HasFlag(args, "--no-e2e")) options.e2e = false;
        return pegion::RunTests(options);
    }

    PrintUsage();
    return 1;
}
