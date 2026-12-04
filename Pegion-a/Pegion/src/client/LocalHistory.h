// LocalHistory.h —— 客户端本地加密历史库
//
// 为什么历史放在客户端（对应课设报告 5.10 节）：
//   端到端加密后服务器手里只有密文，无法再做关键词检索。为了让「查历史」这个功能
//   继续可用，历史记录由客户端自己保存：
//     * 落库前用「本地存储密钥」做 SM4 加密（密钥由登录口令派生，不落盘）；
//     * 检索时在内存里解密后匹配（数据量小，几千条量级完全够用）；
//     * 即使别人拿走整个 local.db 文件，没有口令也只能看到密文。
#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "common/WindowsHeader.h"

struct sqlite3;

namespace pegion {

// 一条本地历史（解密后的明文形式，只在内存中出现）
struct LocalMessage {
    std::string peer;    // 会话对象：私聊为对方昵称，群聊为 "#group"
    bool isGroup = false;
    std::string from;    // 发送者
    uint64_t timestampMs = 0;
    std::string text;    // 明文正文
};

class LocalHistory {
public:
    LocalHistory() { InitializeSRWLock(&lock_); }
    ~LocalHistory();

    LocalHistory(const LocalHistory&) = delete;
    LocalHistory& operator=(const LocalHistory&) = delete;

    // storageKey 为 16 字节本地存储密钥（由登录口令派生）
    bool Open(const std::string& path, const std::vector<uint8_t>& storageKey, std::string& error);
    void Close();
    bool IsOpen() const { return db_ != nullptr; }

    bool Append(const LocalMessage& message);

    // 关键词检索（空关键词返回最近若干条）；多关键词按「同时出现」匹配
    std::vector<LocalMessage> Search(const std::string& keyword, size_t limit);
    // 某个会话的最近消息（按时间升序）
    std::vector<LocalMessage> Recent(const std::string& peer, size_t limit);
    // 最近联系人（按最后一条消息时间倒序）
    std::vector<std::string> RecentPeers(size_t limit);

    size_t Count();

private:
    bool EnsureSchema(std::string& error);

    sqlite3* db_ = nullptr;
    std::string path_;
    std::vector<uint8_t> storageKey_;
    mutable SRWLOCK lock_;
};

}  // namespace pegion
