// FileTaskQueue.cpp
#include "ds/FileTaskQueue.h"

#include "ds/ScopedSRWLock.h"

namespace pegion {

void FileTaskQueue::Push(const FileTask& task) {
    ExclusiveLockGuard guard(lock_);
    if (closed_) return;
    tasks_.push_back(task);
    ++pushed_;
    WakeConditionVariable(&cv_);
}

uint32_t FileTaskQueue::PushMany(const std::vector<FileTask>& tasks) {
    ExclusiveLockGuard guard(lock_);
    if (closed_) return 0;
    uint32_t n = 0;
    for (const FileTask& t : tasks) {
        tasks_.push_back(t);
        ++pushed_;
        ++n;
    }
    if (n > 0) WakeAllConditionVariable(&cv_);
    return n;
}

bool FileTaskQueue::Pop(FileTask& task) {
    ExclusiveLockGuard guard(lock_);
    while (tasks_.empty() && !closed_) {
        SleepConditionVariableSRW(&cv_, &lock_, INFINITE, 0);
    }
    if (tasks_.empty()) {
        return false;  // 已关闭且无剩余任务
    }
    task = tasks_.front();
    tasks_.pop_front();
    ++popped_;
    return true;
}

void FileTaskQueue::Close() {
    ExclusiveLockGuard guard(lock_);
    closed_ = true;
    WakeAllConditionVariable(&cv_);
}

bool FileTaskQueue::Closed() const {
    SharedLockGuard guard(lock_);
    return closed_;
}

size_t FileTaskQueue::Size() const {
    SharedLockGuard guard(lock_);
    return tasks_.size();
}

uint64_t FileTaskQueue::PushedCount() const {
    SharedLockGuard guard(lock_);
    return pushed_;
}

uint64_t FileTaskQueue::PoppedCount() const {
    SharedLockGuard guard(lock_);
    return popped_;
}

}  // namespace pegion
