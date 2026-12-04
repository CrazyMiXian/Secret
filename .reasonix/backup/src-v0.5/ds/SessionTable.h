// SessionTable.h —— 线程安全的在线会话表（哈希桶 + 链地址 + SRW 锁 + 引用计数）
//
// 这是选题报告 3.2、4.3 节的核心数据结构：
//   * 读者（Find / Snapshot / Size / CollectIf）可以并发进入，用共享锁；
//   * 写者（Add / Remove / Clear）互斥进入，用独占锁；
//   * 表内保存裸指针，靠“引用计数 + 持锁期间增引用”避免读者拿到已释放的对象。
//
// T 需要提供：
//   const std::string& Nick() const;   // 昵称（表键）
//   void AddRef(); void Release();     // intrusion 引用计数
#pragma once

#include <atomic>
#include <cstddef>
#include <functional>
#include <string>
#include <vector>

#include "ds/ScopedSRWLock.h"

namespace pegion {

template <typename T>
class SessionTable {
public:
    static constexpr size_t kBucketCount = 1024;  // 2 的幂，取模可优化为掩码

    SessionTable() { InitializeSRWLock(&lock_); }

    ~SessionTable() { Clear(); }

    SessionTable(const SessionTable&) = delete;
    SessionTable& operator=(const SessionTable&) = delete;

    // 写者：插入会话；昵称已存在时返回 false（用于登录判重）
    bool Add(const std::string& nick, T* session) {
        if (session == nullptr || nick.empty()) return false;
        ExclusiveLockGuard guard(lock_);
        const size_t bucket = BucketOf(nick);
        for (T* p = buckets_[bucket]; p != nullptr; p = p->next_in_table_) {
            if (p->Nick() == nick) return false;
        }
        session->next_in_table_ = buckets_[bucket];
        buckets_[bucket] = session;
        session->AddRef();  // 表自身持有一个引用
        ++count_;
        return true;
    }

    // 写者：按昵称摘除；找到时释放表持有的引用
    bool Remove(const std::string& nick) {
        ExclusiveLockGuard guard(lock_);
        const size_t bucket = BucketOf(nick);
        T* prev = nullptr;
        for (T* p = buckets_[bucket]; p != nullptr; p = p->next_in_table_) {
            if (p->Nick() == nick) {
                if (prev == nullptr) {
                    buckets_[bucket] = p->next_in_table_;
                } else {
                    prev->next_in_table_ = p->next_in_table_;
                }
                p->next_in_table_ = nullptr;
                --count_;
                // 出锁后再 Release，避免在持锁期间触发析构（析构可能再次加锁）
                guard.Unlock();
                p->Release();
                return true;
            }
            prev = p;
        }
        return false;
    }

    // 读者：查找并增引用；未找到返回 nullptr。调用方负责 Release。
    T* Find(const std::string& nick) const {
        SharedLockGuard guard(lock_);
        const size_t bucket = BucketOf(nick);
        for (T* p = buckets_[bucket]; p != nullptr; p = p->next_in_table_) {
            if (p->Nick() == nick) {
                p->AddRef();
                return p;
            }
        }
        return nullptr;
    }

    bool Contains(const std::string& nick) const {
        SharedLockGuard guard(lock_);
        const size_t bucket = BucketOf(nick);
        for (T* p = buckets_[bucket]; p != nullptr; p = p->next_in_table_) {
            if (p->Nick() == nick) return true;
        }
        return false;
    }

    // 读者：把当前所有会话复制成快照（每个都增引用），用于群聊广播。
    // 复制在共享锁内完成、投递在锁外进行，把临界区压到最短（报告 4.3 节）。
    std::vector<T*> Snapshot() const {
        std::vector<T*> result;
        SharedLockGuard guard(lock_);
        result.reserve(count_);
        for (size_t i = 0; i < kBucketCount; ++i) {
            for (T* p = buckets_[i]; p != nullptr; p = p->next_in_table_) {
                p->AddRef();
                result.push_back(p);
            }
        }
        return result;
    }

    // 读者：按谓词收集（例如心跳线程收集超时会话）
    template <typename Pred>
    std::vector<T*> CollectIf(Pred pred) const {
        std::vector<T*> result;
        SharedLockGuard guard(lock_);
        for (size_t i = 0; i < kBucketCount; ++i) {
            for (T* p = buckets_[i]; p != nullptr; p = p->next_in_table_) {
                if (pred(p)) {
                    p->AddRef();
                    result.push_back(p);
                }
            }
        }
        return result;
    }

    template <typename Fn>
    void ForEach(Fn fn) const {
        std::vector<T*> snapshot = Snapshot();
        for (T* p : snapshot) {
            fn(p);
            p->Release();
        }
    }

    size_t Size() const {
        SharedLockGuard guard(lock_);
        return count_;
    }

    bool Empty() const { return Size() == 0; }

    std::vector<std::string> Nicks() const {
        std::vector<std::string> nicks;
        SharedLockGuard guard(lock_);
        nicks.reserve(count_);
        for (size_t i = 0; i < kBucketCount; ++i) {
            for (T* p = buckets_[i]; p != nullptr; p = p->next_in_table_) {
                nicks.push_back(p->Nick());
            }
        }
        return nicks;
    }

    // 写者：清空整表（用于停机与测试）
    void Clear() {
        std::vector<T*> removed;
        {
            ExclusiveLockGuard guard(lock_);
            for (size_t i = 0; i < kBucketCount; ++i) {
                for (T* p = buckets_[i]; p != nullptr; p = p->next_in_table_) {
                    p->next_in_table_ = nullptr;
                    removed.push_back(p);
                }
                buckets_[i] = nullptr;
            }
            count_ = 0;
        }
        for (T* p : removed) p->Release();
    }

private:
    static size_t BucketOf(const std::string& nick) {
        return std::hash<std::string>{}(nick) & (kBucketCount - 1);
    }

    mutable SRWLOCK lock_;
    T* buckets_[kBucketCount] = {nullptr};
    size_t count_ = 0;
};

}  // namespace pegion
