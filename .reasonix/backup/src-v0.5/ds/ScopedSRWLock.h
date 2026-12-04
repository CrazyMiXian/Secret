// ScopedSRWLock.h —— SRW 锁的 RAII 包装
//
// 对应选题报告 4.3 节：SRW 锁支持“共享（读者）/ 独占（写者）”两种模式，
// 用作用域守卫保证任何异常路径都能释放锁，避免手写 Acquire/Release 漏配对。
#pragma once

#include "common/WindowsHeader.h"

namespace pegion {

// 共享模式守卫：多个读者可同时持有
class SharedLockGuard {
public:
    explicit SharedLockGuard(SRWLOCK& lock) : lock_(&lock) { AcquireSRWLockShared(lock_); }
    ~SharedLockGuard() {
        if (lock_ != nullptr) ReleaseSRWLockShared(lock_);
    }
    SharedLockGuard(const SharedLockGuard&) = delete;
    SharedLockGuard& operator=(const SharedLockGuard&) = delete;

    void Unlock() {
        if (lock_ != nullptr) {
            ReleaseSRWLockShared(lock_);
            lock_ = nullptr;
        }
    }

private:
    SRWLOCK* lock_;
};

// 独占模式守卫：同一时刻只允许一个写者
class ExclusiveLockGuard {
public:
    explicit ExclusiveLockGuard(SRWLOCK& lock) : lock_(&lock) { AcquireSRWLockExclusive(lock_); }
    ~ExclusiveLockGuard() {
        if (lock_ != nullptr) ReleaseSRWLockExclusive(lock_);
    }
    ExclusiveLockGuard(const ExclusiveLockGuard&) = delete;
    ExclusiveLockGuard& operator=(const ExclusiveLockGuard&) = delete;

    void Unlock() {
        if (lock_ != nullptr) {
            ReleaseSRWLockExclusive(lock_);
            lock_ = nullptr;
        }
    }

private:
    SRWLOCK* lock_;
};

// 临界区守卫（用于临界区 + 条件变量的场景）
class CriticalSectionGuard {
public:
    explicit CriticalSectionGuard(CRITICAL_SECTION& cs) : cs_(&cs) { EnterCriticalSection(cs_); }
    ~CriticalSectionGuard() {
        if (cs_ != nullptr) LeaveCriticalSection(cs_);
    }
    CriticalSectionGuard(const CriticalSectionGuard&) = delete;
    CriticalSectionGuard& operator=(const CriticalSectionGuard&) = delete;

    void Unlock() {
        if (cs_ != nullptr) {
            LeaveCriticalSection(cs_);
            cs_ = nullptr;
        }
    }

private:
    CRITICAL_SECTION* cs_;
};

}  // namespace pegion
