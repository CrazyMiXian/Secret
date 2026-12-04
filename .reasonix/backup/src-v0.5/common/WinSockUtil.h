// WinSockUtil.h —— WinSock 初始化与套接字收发辅助
#pragma once

#include <string>

#include "common/WindowsHeader.h"

namespace pegion {

// 进程级 WinSock 生命周期管理（RAII），程序入口处构造一次即可
class WsaGuard {
public:
    WsaGuard() {
        WSADATA data;
        ok_ = (WSAStartup(MAKEWORD(2, 2), &data) == 0);
    }
    ~WsaGuard() {
        if (ok_) WSACleanup();
    }
    WsaGuard(const WsaGuard&) = delete;
    WsaGuard& operator=(const WsaGuard&) = delete;

    bool Ok() const { return ok_; }

private:
    bool ok_ = false;
};

// 把整个缓冲区发完（处理部分发送）；返回 false 表示失败。
// lastError 为可选输出参数，用于区分「超时」与「连接断开」。
bool SendAll(SOCKET sock, const char* data, int len, int* lastError = nullptr);

// 发送一条报文（MakePacket 的产物）
bool SendPacket(SOCKET sock, const std::string& packet);

// 接收一次；返回 >0 为收到的字节数，0 表示对端正常关闭，<0 表示出错
int RecvSome(SOCKET sock, char* buf, int cap);

// 把套接字错误码翻译成可读文本
std::string LastSocketErrorText();

// 让控制台按 UTF-8 显示中文（否则中文日志会乱码）
void SetupConsoleUtf8();

}  // namespace pegion
