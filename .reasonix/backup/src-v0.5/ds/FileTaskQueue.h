// FileTaskQueue.h —— 线程安全的文件分块任务队列（SRW 锁 + 条件变量）
//
// 对应选题报告 3.4 节：把文件切成固定大小的块，块信息放入任务队列，
// 由传输线程池中的多个线程竞争领取 —— 下载速度快的线程自然多领任务，
// 从而避免“固定分块”方式下慢线程拖住整体进度的问题。
#pragma once

#include <cstdint>
#include <deque>
#include <vector>

#include "common/WindowsHeader.h"

namespace pegion {

// 一个待发送（或待重传）的分块任务
struct FileTask {
    uint32_t fileId = 0;      // 文件标识
    uint32_t chunkIndex = 0;  // 块序号
    uint32_t length = 0;      // 块长度（字节）
    uint64_t offset = 0;      // 在文件中的偏移
};

class FileTaskQueue {
public:
    FileTaskQueue() { InitializeSRWLock(&lock_); InitializeConditionVariable(&cv_); }
    ~FileTaskQueue() = default;

    FileTaskQueue(const FileTaskQueue&) = delete;
    FileTaskQueue& operator=(const FileTaskQueue&) = delete;

    // 生产者：压入一个分块任务
    void Push(const FileTask& task);

    // 消费者：取一个任务；队列空时阻塞。返回 false 表示队列已关闭。
    bool Pop(FileTask& task);

    uint32_t PushMany(const std::vector<FileTask>& tasks);

    // 关闭队列：唤醒所有等待者
    void Close();
    bool Closed() const;

    size_t Size() const;
    uint64_t PushedCount() const;
    uint64_t PoppedCount() const;

private:
    mutable SRWLOCK lock_;
    CONDITION_VARIABLE cv_;
    std::deque<FileTask> tasks_;
    bool closed_ = false;
    uint64_t pushed_ = 0;
    uint64_t popped_ = 0;
};

}  // namespace pegion
