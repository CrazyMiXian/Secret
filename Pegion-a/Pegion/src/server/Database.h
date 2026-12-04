// Database.h —— 服务端持久化层（SQLite）
//
// 对应课设报告 5.8 节「服务器数据存储」：
//   * users 表：用户名、口令盐、口令摘要（SM3 迭代）、SM2 公钥、时间戳
//   * messages 表：**只存密文**（时间戳/nonce/密钥包裹/密文/签名/摘要），
//     服务器既没有会话密钥也没有私钥，因此拿到数据库也读不出聊天内容；
//   * contacts 表（文档里的 Friend 表）：最近联系人，用于界面上快速选人。
//
// 并发模型：SQLite 以「串行化」模式编译（amalgamation 默认 SQLITE_THREADSAFE=1），
// 这里再套一把 SRWLOCK 把「读-改-写」序列化，避免多会话线程并发写同一个库文件。
#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "common/WindowsHeader.h"

struct sqlite3;

namespace pegion {

// users 表的一行
struct UserRecord {
    std::string username;
    std::vector<uint8_t> pwdSalt;   // 16 字节
    std::vector<uint8_t> pwdHash;   // 32 字节（SM3 加盐迭代摘要）
    std::vector<uint8_t> pubKey;    // 64 字节（SM2 公钥 x||y）
    uint32_t iterations = 0;        // 口令派生迭代次数
    uint64_t createdAt = 0;
    uint64_t lastLogin = 0;
};

// messages 表的一行：全部字段都是密文或元数据，没有明文正文
struct StoredMessage {
    int64_t id = 0;
    uint32_t msgId = 0;   // 发送方的消息编号（参与签名，必须原样保留）
    std::string sender;
    std::string receiver;   // 群聊为 "#group"
    uint64_t timestampMs = 0;
    uint32_t epoch = 0;
    std::vector<uint8_t> nonce;
    std::vector<uint8_t> encKey;
    std::vector<uint8_t> cipher;
    std::vector<uint8_t> signature;
    std::vector<uint8_t> digest;
    bool delivered = false;
};

class Database {
public:
    Database() { InitializeSRWLock(&lock_); }
    ~Database();

    Database(const Database&) = delete;
    Database& operator=(const Database&) = delete;

    // 打开（或创建）数据库文件并建表；失败时 error 给出原因
    bool Open(const std::string& path, std::string& error);
    void Close();
    bool IsOpen() const { return db_ != nullptr; }

    // ---- 用户 ----
    bool CreateUser(const UserRecord& user, std::string& error);
    bool FindUser(const std::string& username, UserRecord& out);
    bool TouchLastLogin(const std::string& username, uint64_t timestampMs);

    // ---- 消息（只存密文）----
    bool StoreMessage(const StoredMessage& message);
    // 取某个接收者的未送达消息（登录补发用），按时间升序
    bool LoadUndelivered(const std::string& receiver, std::vector<StoredMessage>& out,
                         size_t limit);
    bool MarkDelivered(const std::string& receiver);

    // ---- 最近联系人（Friend 表）----
    bool TouchContact(const std::string& owner, const std::string& peer, uint64_t timestampMs);
    std::vector<std::string> RecentContacts(const std::string& owner, size_t limit);

    // ---- 统计与自检（测试/报告用）----
    size_t CountUsers();
    size_t CountMessages();
    // 用来证明「服务器库里没有明文」：在 messages 表的所有二进制列里搜索给定明文
    bool MessagesContainPlaintext(const std::string& plaintext);

    const std::string& Path() const { return path_; }

private:
    bool ExecLocked(const char* sql, std::string& error);
    bool EnsureSchema(std::string& error);

    sqlite3* db_ = nullptr;
    std::string path_;
    mutable SRWLOCK lock_;
};

}  // namespace pegion
