// AntiReplay.h —— 防重放攻击组件（时间戳窗口 + nonce 去重）
//
// 威胁模型（对应课设报告 5.7 节）：
//   攻击者把昨天抓到的「Alice 说转账 100 元」的密文再原样发给 Bob。
//   密文本身是合法加密的、签名也是真的，只有「这是旧消息」这一点可判断。
//   因此每条消息都带 timestamp 与随机 nonce：
//     * timestamp 超出允许的时钟偏差窗口 -> 丢弃（防延迟重放）；
//     * nonce 在本窗口内出现过         -> 丢弃（防立即重放）。
// 窗口内的 nonce 集合按发送者分组，过期即清理，内存占用与消息速率成正比。
#pragma once

#include <cstdint>
#include <deque>
#include <string>
#include <unordered_map>

#include "common/WindowsHeader.h"

namespace pegion {

// 当前 unix 毫秒时间戳（消息打时间戳、防重放窗口都基于它）
uint64_t UnixNowMs();

class ReplayGuard {
public:
    explicit ReplayGuard(int windowSeconds = 120);
    ~ReplayGuard();

    ReplayGuard(const ReplayGuard&) = delete;
    ReplayGuard& operator=(const ReplayGuard&) = delete;

    // 判断一条消息是否可以接受。
    //   from        发送者昵称（不同发送者的 nonce 空间相互独立）
    //   nonce       消息携带的随机数（二进制串）
    //   timestampMs 消息时间戳（unix 毫秒）
    //   reason      被拒绝时写入可读原因
    // 返回 true 表示通过检查并已登记该 nonce。
    bool Accept(const std::string& from, const std::string& nonce, uint64_t timestampMs,
                std::string* reason);

    // 被拦下的消息总数（界面上展示「已拦截 N 条重放消息」，答辩时可直接演示）
    size_t RejectedCount() const;

    // 当前缓存的 nonce 条目数（测试与内存占用观察用）
    size_t TrackedCount() const;

    void Reset();

private:
    void PruneLocked(uint64_t nowMs);

    struct Entry {
        std::string nonce;
        uint64_t expireAtMs = 0;
    };

    mutable SRWLOCK lock_;
    int windowSeconds_;
    uint64_t lastPruneMs_ = 0;
    size_t rejected_ = 0;
    std::unordered_map<std::string, std::deque<Entry>> seen_;
};

}  // namespace pegion
