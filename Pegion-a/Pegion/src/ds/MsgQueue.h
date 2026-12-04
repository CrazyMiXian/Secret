// MsgQueue.h —— 线程安全的发送消息队列（临界区 + 条件变量）
//
// 对应选题报告 3.3 节：
//   * 生产者可以是任意线程（群聊广播者、单聊转发者、心跳应答者、文件发送者）；
//   * 消费者只有该会话自己的发送线程；
//   * 队列为空时消费者在条件变量上睡眠，入队后被唤醒；
//   * “判空”与“取队首”在同一个临界区内完成，不存在先判空后取到空指针的时间窗口。
#pragma once

#include <cstdint>
#include <deque>
#include <string>

#include "common/WindowsHeader.h"

namespace pegion {

// 一条待发送的报文（尚未序列化成字节流）
struct OutMessage {
    uint16_t command = 0;
    uint16_t seq = 0;
    std::string payload;
};

class MsgQueue {
public:
    // maxDepth 限制条数，maxBytes 限制字节数 —— 文件块单条 64 KB，
    // 只按条数限制会让一个慢客户端把服务器内存吃光，所以两者都要卡。
    explicit MsgQueue(size_t maxDepth = 10000, size_t maxBytes = 4 * 1024 * 1024);
    ~MsgQueue();

    MsgQueue(const MsgQueue&) = delete;
    MsgQueue& operator=(const MsgQueue&) = delete;

    // 生产者：入队并唤醒一个等待中的消费者。
    // 返回 false 表示队列已关闭或已达上限（调用方可据此做背压/丢弃）。
    bool Push(uint16_t command, std::string payload, uint16_t seq = 0);

    // 消费者：取出队首；队列空时阻塞。返回 false 表示队列已关闭。
    bool Pop(OutMessage& out);

    // 消费者：带超时的取出，用于发送线程在关闭时及时退出
    bool PopWithTimeout(OutMessage& out, DWORD timeoutMs);

    size_t Size() const;
    size_t QueuedBytes() const;
    size_t MaxDepth() const { return maxDepth_; }
    size_t MaxBytes() const { return maxBytes_; }
    void SetMaxDepth(size_t depth);
    void SetMaxBytes(size_t bytes);

    // 关闭队列：唤醒所有等待者，之后 Pop 一律返回 false 且不再接受入队
    void Shutdown();
    bool ShutdownRequested() const;
    void Clear();

    // 客户端断线重连时用：清空残留报文并重新接受入队（服务端不会用到）
    void Reopen();

    // 统计（供测试做“入队数 == 出队数”的不变式判定）
    uint64_t PushedCount() const;
    uint64_t PoppedCount() const;
    // 因超过 maxDepth / maxBytes 被丢弃的条数（慢客户端保护，服务端据此判定是否断开）
    uint64_t DroppedCount() const;

private:
    std::deque<OutMessage> queue_;
    mutable CRITICAL_SECTION cs_;
    CONDITION_VARIABLE cv_;
    size_t maxDepth_;
    size_t maxBytes_;
    size_t queuedBytes_ = 0;
    bool shutdown_ = false;
    uint64_t pushed_ = 0;
    uint64_t popped_ = 0;
    uint64_t dropped_ = 0;
};

}  // namespace pegion
