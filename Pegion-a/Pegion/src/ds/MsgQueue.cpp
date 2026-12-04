// MsgQueue.cpp
#include "ds/MsgQueue.h"

#include "ds/ScopedSRWLock.h"

namespace pegion {

MsgQueue::MsgQueue(size_t maxDepth, size_t maxBytes)
    : maxDepth_(maxDepth), maxBytes_(maxBytes) {
    InitializeCriticalSection(&cs_);
    InitializeConditionVariable(&cv_);
}

MsgQueue::~MsgQueue() {
    DeleteCriticalSection(&cs_);
}

bool MsgQueue::Push(uint16_t command, std::string payload, uint16_t seq) {
    const size_t incoming = payload.size() + sizeof(OutMessage);
    EnterCriticalSection(&cs_);
    bool accepted = false;
    if (!shutdown_) {
        // 条数与字节数都不能超：文件块单条 64 KB，只卡条数挡不住内存暴涨
        if (queue_.size() < maxDepth_ && queuedBytes_ + incoming <= maxBytes_) {
            OutMessage msg;
            msg.command = command;
            msg.seq = seq;
            msg.payload = std::move(payload);
            queue_.push_back(std::move(msg));
            queuedBytes_ += incoming;
            ++pushed_;
            accepted = true;
            WakeConditionVariable(&cv_);
        } else {
            // 消费者严重滞后（慢客户端）：丢弃并计数
            ++dropped_;
        }
    }
    LeaveCriticalSection(&cs_);
    return accepted;
}

bool MsgQueue::Pop(OutMessage& out) {
    EnterCriticalSection(&cs_);
    while (queue_.empty() && !shutdown_) {
        SleepConditionVariableCS(&cv_, &cs_, INFINITE);
    }
    if (queue_.empty()) {  // 只剩“已关闭”这一种可能
        LeaveCriticalSection(&cs_);
        return false;
    }
    out = std::move(queue_.front());
    queuedBytes_ -= out.payload.size() + sizeof(OutMessage);
    queue_.pop_front();
    ++popped_;
    LeaveCriticalSection(&cs_);
    return true;
}

bool MsgQueue::PopWithTimeout(OutMessage& out, DWORD timeoutMs) {
    EnterCriticalSection(&cs_);
    while (queue_.empty() && !shutdown_) {
        if (!SleepConditionVariableCS(&cv_, &cs_, timeoutMs)) {
            if (GetLastError() == ERROR_TIMEOUT && queue_.empty() && !shutdown_) {
                LeaveCriticalSection(&cs_);
                return false;
            }
        }
    }
    if (queue_.empty()) {
        LeaveCriticalSection(&cs_);
        return false;
    }
    out = std::move(queue_.front());
    queuedBytes_ -= out.payload.size() + sizeof(OutMessage);
    queue_.pop_front();
    ++popped_;
    LeaveCriticalSection(&cs_);
    return true;
}

size_t MsgQueue::Size() const {
    EnterCriticalSection(&cs_);
    const size_t n = queue_.size();
    LeaveCriticalSection(&cs_);
    return n;
}

size_t MsgQueue::QueuedBytes() const {
    EnterCriticalSection(&cs_);
    const size_t n = queuedBytes_;
    LeaveCriticalSection(&cs_);
    return n;
}

void MsgQueue::SetMaxDepth(size_t depth) {
    EnterCriticalSection(&cs_);
    maxDepth_ = depth;
    LeaveCriticalSection(&cs_);
}

void MsgQueue::SetMaxBytes(size_t bytes) {
    EnterCriticalSection(&cs_);
    maxBytes_ = bytes;
    LeaveCriticalSection(&cs_);
}

void MsgQueue::Reopen() {
    EnterCriticalSection(&cs_);
    queue_.clear();
    queuedBytes_ = 0;
    shutdown_ = false;
    LeaveCriticalSection(&cs_);
    WakeAllConditionVariable(&cv_);
}

void MsgQueue::Shutdown() {
    EnterCriticalSection(&cs_);
    shutdown_ = true;
    WakeAllConditionVariable(&cv_);
    LeaveCriticalSection(&cs_);
}

bool MsgQueue::ShutdownRequested() const {
    EnterCriticalSection(&cs_);
    const bool v = shutdown_;
    LeaveCriticalSection(&cs_);
    return v;
}

void MsgQueue::Clear() {
    EnterCriticalSection(&cs_);
    queue_.clear();
    queuedBytes_ = 0;
    LeaveCriticalSection(&cs_);
}

uint64_t MsgQueue::PushedCount() const {
    EnterCriticalSection(&cs_);
    const uint64_t v = pushed_;
    LeaveCriticalSection(&cs_);
    return v;
}

uint64_t MsgQueue::PoppedCount() const {
    EnterCriticalSection(&cs_);
    const uint64_t v = popped_;
    LeaveCriticalSection(&cs_);
    return v;
}

uint64_t MsgQueue::DroppedCount() const {
    EnterCriticalSection(&cs_);
    const uint64_t v = dropped_;
    LeaveCriticalSection(&cs_);
    return v;
}

}  // namespace pegion
