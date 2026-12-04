// WinSockUtil.cpp
#include "common/WinSockUtil.h"

#include "common/WindowsHeader.h"

namespace pegion {

bool SendAll(SOCKET sock, const char* data, int len, int* lastError) {
    int sent = 0;
    while (sent < len) {
        const int n = ::send(sock, data + sent, len - sent, 0);
        if (n <= 0) {
            if (lastError != nullptr) *lastError = WSAGetLastError();
            return false;
        }
        sent += n;
    }
    if (lastError != nullptr) *lastError = 0;
    return true;
}

bool SendPacket(SOCKET sock, const std::string& packet) {
    return SendAll(sock, packet.data(), static_cast<int>(packet.size()));
}

int RecvSome(SOCKET sock, char* buf, int cap) {
    return ::recv(sock, buf, cap, 0);
}

std::string LastSocketErrorText() {
    const int code = WSAGetLastError();
    LPSTR buffer = nullptr;
    const DWORD n = FormatMessageA(
        FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
            FORMAT_MESSAGE_IGNORE_INSERTS,
        nullptr, static_cast<DWORD>(code), MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
        reinterpret_cast<LPSTR>(&buffer), 0, nullptr);
    std::string text = "WSA error " + std::to_string(code);
    if (n && buffer) {
        std::string detail(buffer, n);
        while (!detail.empty() && (detail.back() == '\r' || detail.back() == '\n' || detail.back() == '.')) {
            detail.pop_back();
        }
        text += " (" + detail + ")";
    }
    if (buffer) LocalFree(buffer);
    return text;
}

void SetupConsoleUtf8() {
    // 控制台代码页设为 UTF-8，保证中文日志正常显示
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);
}

}  // namespace pegion
