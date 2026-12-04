// AntiReplay.cpp —— 防重放窗口实现
#include "common/AntiReplay.h"

#include <cstdlib>

#include "common/Protocol.h"

namespace pegion {
namespace {

}  // namespace

uint64_t UnixNowMs() {
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER v;
    v.LowPart = ft.dwLowDateTime;
    v.HighPart = ft.dwHighDateTime;
    // FILETIME 是 100ns 单位、起点 1601-01-01；换算成 unix 毫秒
    return (v.QuadPart - 116444736000000000ULL) / 10000ULL;
}

ReplayGuard::ReplayGuard(int windowSeconds)
    : windowSeconds_(windowSeconds > 0 ? windowSeconds : kReplayWindowSeconds) {
    InitializeSRWLock(&lock_);
}

ReplayGuard::~ReplayGuard() = default;

void ReplayGuard::PruneLocked(uint64_t nowMs) {
    // 每 5 秒批量清理一次，避免每条消息都遍历所有发送者
    if (nowMs - lastPruneMs_ < 5000) return;
    lastPruneMs_ = nowMs;
    for (auto it = seen_.begin(); it != seen_.end();) {
        auto& queue = it->second;
        while (!queue.empty() && queue.front().expireAtMs <= nowMs) queue.pop_front();
        if (queue.empty()) {
            it = seen_.erase(it);
        } else {
            ++it;
        }
    }
}

bool ReplayGuard::Accept(const std::string& from, const std::string& nonce, uint64_t timestampMs,
                         std::string* reason) {
    const uint64_t now = UnixNowMs();
    const uint64_t windowMs = static_cast<uint64_t>(windowSeconds_) * 1000ULL;

    // 1) 时间戳检查：超前或滞后超过窗口都视为可疑
    if (timestampMs > now + windowMs) {
        AcquireSRWLockExclusive(&lock_);
        ++rejected_;
        ReleaseSRWLockExclusive(&lock_);
        if (reason != nullptr) *reason = "消息时间戳超前，超出允许的时钟偏差";
        return false;
    }
    if (now > timestampMs && now - timestampMs > windowMs) {
        AcquireSRWLockExclusive(&lock_);
        ++rejected_;
        ReleaseSRWLockExclusive(&lock_);
        if (reason != nullptr) *reason = "消息已过期，超出重放窗口";
        return false;
    }
    // 2) nonce 必须存在且未被用过
    if (nonce.empty()) {
        AcquireSRWLockExclusive(&lock_);
        ++rejected_;
        ReleaseSRWLockExclusive(&lock_);
        if (reason != nullptr) *reason = "消息缺少防重放随机数";
        return false;
    }

    AcquireSRWLockExclusive(&lock_);
    PruneLocked(now);
    auto& queue = seen_[from];
    for (const Entry& entry : queue) {
        if (entry.nonce == nonce) {
            ++rejected_;
            ReleaseSRWLockExclusive(&lock_);
            if (reason != nullptr) *reason = "检测到重放消息（nonce 已使用过）";
            return false;
        }
    }
    Entry entry;
    entry.nonce = nonce;
    entry.expireAtMs = now + windowMs;
    queue.push_back(std::move(entry));
    ReleaseSRWLockExclusive(&lock_);
    return true;
}

size_t ReplayGuard::RejectedCount() const {
    AcquireSRWLockShared(&lock_);
    const size_t value = rejected_;
    ReleaseSRWLockShared(&lock_);
    return value;
}

size_t ReplayGuard::TrackedCount() const {
    AcquireSRWLockShared(&lock_);
    size_t total = 0;
    for (const auto& kv : seen_) total += kv.second.size();
    ReleaseSRWLockShared(&lock_);
    return total;
}

void ReplayGuard::Reset() {
    AcquireSRWLockExclusive(&lock_);
    seen_.clear();
    rejected_ = 0;
    lastPruneMs_ = 0;
    ReleaseSRWLockExclusive(&lock_);
}

}  // namespace pegion
