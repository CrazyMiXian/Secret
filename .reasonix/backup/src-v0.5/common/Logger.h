// Logger.h —— 线程安全的简单日志（控制台 + 可选文件）
#pragma once

#include <string>

namespace pegion {

enum class LogLevel { Info, Warn, Error };

// 全局日志器：内部用临界区保护，多个工作线程可同时写
class Logger {
public:
    static Logger& Instance();

    // 打开文件日志；失败不影响控制台输出
    void OpenFile(const std::string& path);
    void Close();

    void Write(LogLevel level, const std::string& message);

private:
    Logger() = default;
    ~Logger();

    void* cs_ = nullptr;  // CRITICAL_SECTION*，避免头文件引入 windows.h
    void* file_ = nullptr;  // FILE*
};

void LogInfo(const std::string& msg);
void LogWarn(const std::string& msg);
void LogError(const std::string& msg);

}  // namespace pegion
