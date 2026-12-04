// TestMain.h —— 测试入口（单元测试 + 集成测试 + 端到端测试）
#pragma once

#include <string>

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

}  // namespace pegion
