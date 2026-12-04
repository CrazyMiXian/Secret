// HistoryIndex.h —— 历史消息存储与关键词倒排索引（SRW 锁 + 追加日志）
//
// 对应选题报告 3.5、4.7 节：
//   * 写者（Append / Flush）独占进入，把消息编号挂到每个关键词的链表上；
//   * 读者（Search）共享进入，多个查询可以并发执行，不受落盘影响；
//   * 消息正文按行追加写入日志文件，落盘线程批量刷写以降低 I/O 次数。
#pragma once

#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

#include "common/WindowsHeader.h"

namespace pegion {

struct HistoryRecord {
    uint32_t id = 0;
    uint64_t time = 0;      // unix 毫秒
    std::string from;       // 发送者昵称
    std::string to;         // 接收者昵称；群聊为 "#group"
    std::string text;       // 消息正文（UTF-8）
};

class HistoryIndex {
public:
    HistoryIndex() { InitializeSRWLock(&lock_); }
    ~HistoryIndex();

    HistoryIndex(const HistoryIndex&) = delete;
    HistoryIndex& operator=(const HistoryIndex&) = delete;

    // 打开（或创建）日志文件；失败返回 false，此时索引仍在内存中可用
    bool Open(const std::string& logPath);

    // 等待缓冲写盘并关闭文件
    void Close();

    // 写者：追加一条消息，更新倒排索引并写入待刷盘缓冲
    uint32_t Append(uint64_t time, const std::string& from, const std::string& to,
                    const std::string& text);

    // 写者：把待刷盘缓冲写入文件
    void Flush();

    // 读者：按关键词查询（多词取交集），返回命中的消息记录（按时间升序）
    std::vector<HistoryRecord> Search(const std::string& keyword) const;

    // 读者：取最近 n 条记录（用于客户端查看历史）
    std::vector<HistoryRecord> Recent(size_t n) const;

    size_t Count() const;
    size_t KeywordCount() const;
    size_t PendingBytes() const;

    // 仅测试使用：清空内存中的索引与记录（不删除日志文件）
    void ClearForTest();

private:
    // 把正文中的制表符/换行替换为空格，保证“一行一条记录”的日志格式不被破坏
    static std::string Sanitize(const std::string& text);

    // 需在持独占锁的情况下调用
    void FlushLocked();

    mutable SRWLOCK lock_;
    std::unordered_map<std::string, std::vector<uint32_t>> index_;  // 关键词 -> 消息编号列表
    std::vector<HistoryRecord> records_;
    std::string pending_;   // 待刷盘的文本
    uint32_t nextId_ = 1;
    void* file_ = nullptr;  // HANDLE
};

}  // namespace pegion
