// Logger.cpp
#include "common/Logger.h"

#include "common/WindowsHeader.h"

#include <cstdio>
#include <share.h>
#include <string>
#include <vector>

namespace pegion {

namespace {

CRITICAL_SECTION g_cs;
bool g_csReady = false;

const char* LevelTag(LogLevel level) {
    switch (level) {
        case LogLevel::Warn: return "[WARN ]";
        case LogLevel::Error: return "[ERROR]";
        default: return "[INFO ]";
    }
}

std::string NowText() {
    SYSTEMTIME st;
    GetLocalTime(&st);
    char buf[32] = {0};
    sprintf_s(buf, sizeof(buf), "%02d:%02d:%02d.%03d", st.wHour, st.wMinute, st.wSecond,
              st.wMilliseconds);
    return buf;
}

}  // namespace

Logger& Logger::Instance() {
    static Logger instance;
    return instance;
}

Logger::~Logger() {
    Close();
    if (g_csReady) {
        DeleteCriticalSection(&g_cs);
        g_csReady = false;
    }
}

void Logger::OpenFile(const std::string& path) {
    // 自动创建日志所在目录，避免 logs 不存在时静默丢掉文件日志
    const size_t slash = path.find_last_of("\\/");
    if (slash != std::string::npos && slash > 0) {
        const std::string dir = path.substr(0, slash);
        // 逐级创建（支持 a\b\c 这种多级路径）
        for (size_t i = 1; i <= dir.size(); ++i) {
            if (i == dir.size() || dir[i] == '\\' || dir[i] == '/') {
                CreateDirectoryA(dir.substr(0, i).c_str(), nullptr);
            }
        }
    }

    if (!g_csReady) {
        InitializeCriticalSection(&g_cs);
        g_csReady = true;
    }
    EnterCriticalSection(&g_cs);
    if (file_ == nullptr) {
        // 用 _fsopen 并允许其他进程读：程序运行时也能用记事本 / tail 查看日志
        FILE* fp = _fsopen(path.c_str(), "a", _SH_DENYWR);
        if (fp != nullptr) {
            file_ = fp;
        }
    }
    LeaveCriticalSection(&g_cs);
}

void Logger::Close() {
    if (!g_csReady) return;
    EnterCriticalSection(&g_cs);
    if (file_ != nullptr) {
        fclose(static_cast<FILE*>(file_));
        file_ = nullptr;
    }
    LeaveCriticalSection(&g_cs);
}

void Logger::Write(LogLevel level, const std::string& message) {
    if (!g_csReady) {
        InitializeCriticalSection(&g_cs);
        g_csReady = true;
    }
    const std::string line = NowText() + " " + LevelTag(level) + " " + message;

    EnterCriticalSection(&g_cs);
    // 优先用 WriteConsoleA（控制台按 UTF-8 显示）；输出被重定向时退回 WriteFile
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    if (out != nullptr && out != INVALID_HANDLE_VALUE) {
        DWORD mode = 0;
        const bool isConsole = GetConsoleMode(out, &mode) != 0;
        DWORD written = 0;
        if (isConsole) {
            WriteConsoleA(out, line.c_str(), static_cast<DWORD>(line.size()), &written, nullptr);
            const char nl = '\n';
            WriteConsoleA(out, &nl, 1, &written, nullptr);
        } else {
            WriteFile(out, line.c_str(), static_cast<DWORD>(line.size()), &written, nullptr);
            const char nl = '\n';
            WriteFile(out, &nl, 1, &written, nullptr);
        }
    }
    if (file_ != nullptr) {
        FILE* fp = static_cast<FILE*>(file_);
        fwrite(line.data(), 1, line.size(), fp);
        fputc('\n', fp);
        fflush(fp);
    }
    LeaveCriticalSection(&g_cs);
}

void LogInfo(const std::string& msg) { Logger::Instance().Write(LogLevel::Info, msg); }
void LogWarn(const std::string& msg) { Logger::Instance().Write(LogLevel::Warn, msg); }
void LogError(const std::string& msg) { Logger::Instance().Write(LogLevel::Error, msg); }

}  // namespace pegion
