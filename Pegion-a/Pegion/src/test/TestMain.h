// TestMain.h —— 测试入口（单元测试 + 集成测试 + 端到端测试）
//
// 这里同时导出一套极简测试框架（TEST_CASE / CHECK_*），
// 让 TestMain.cpp、CryptoTests.cpp 等文件都能注册自己的用例。
#pragma once

#include <sstream>
#include <string>
#include <vector>

namespace pegion {

struct TestOptions {
    std::string filter;    // 为空时运行全部用例
    bool e2e = true;       // 是否运行基于真实 socket 的端到端测试
    int port = 19100;      // 端到端测试使用的端口
};

// 端到端测试结果
struct E2EResult {
    bool skipped = false;  // 未实现时跳过
    bool passed = false;
    int checks = 0;
    int failures = 0;
};

// 端到端测试：在指定端口内嵌启动一个聊天服务器，用多个模拟客户端验证群聊、单聊、
// 在线列表、心跳、文件传输与历史查询（实现见 E2ETest.cpp）
E2EResult RunE2ETests(int port);

// 返回 0 表示全部用例通过
int RunTests(const TestOptions& options);

// ===========================================================================
// 极简测试框架：用例通过静态 Registrar 自注册，RunTests 统一执行
// ===========================================================================
struct TestCase {
    std::string name;
    void (*fn)();
};

std::vector<TestCase>& Registry();
void ReportFail(const char* file, int line, const std::string& expr);

extern int g_checks;
extern int g_caseFailures;

struct Registrar {
    Registrar(const char* name, void (*fn)());
};

}  // namespace pegion

#define TEST_CASE(name)                                       \
    static void name();                                       \
    static ::pegion::Registrar registrar_##name(#name, name); \
    static void name()

#define CHECK_TRUE(cond)                                              \
    do {                                                              \
        ++::pegion::g_checks;                                         \
        if (!(cond)) ::pegion::ReportFail(__FILE__, __LINE__, #cond); \
    } while (0)

#define CHECK_EQ_T(actual, expected)                                                  \
    do {                                                                              \
        ++::pegion::g_checks;                                                         \
        const auto a_ = (actual);                                                     \
        const auto e_ = (expected);                                                   \
        if (!(a_ == e_)) {                                                            \
            std::ostringstream oss_;                                                  \
            oss_ << #actual << " == " << #expected << " (实际 " << a_ << ", 期望 "    \
                 << e_ << ")";                                                        \
            ::pegion::ReportFail(__FILE__, __LINE__, oss_.str());                     \
        }                                                                             \
    } while (0)
