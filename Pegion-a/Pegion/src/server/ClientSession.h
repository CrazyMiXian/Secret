// ClientSession.h —— 服务端的一个客户端会话
//
// 每个会话拥有：
//   * 一个套接字
//   * 一个线程安全的发送队列 MsgQueue（生产者任意、消费者唯一）
//   * 一个接收线程（拆包 + 分派）和一个发送线程（从队列取包发送）—— 收发分离，
//     发送端被慢客户端阻塞时不会影响接收，也不会拖住其它会话（报告 4.2 节）
//   * 一个引用计数：表、收发线程、临时持有者各自持引用，避免悬空指针（报告 4.3 节）
#pragma once

#include <atomic>
#include <string>

#include "common/Protocol.h"
#include "common/WindowsHeader.h"
#include "ds/MsgQueue.h"

namespace pegion {

class ChatServer;

// 登录认证的两步状态机：连接后先报昵称拿到挑战值，再用私钥签名应答
enum class AuthStage : uint8_t {
    kAnonymous = 0,  // 尚未通过认证，只能发 CMD_LOGIN / CMD_REGISTER
    kChallenged = 1, // 已下发 nonce，等待 CMD_LOGIN_RESPONSE
    kAuthed = 2      // 认证通过，昵称已写入昵称字段
};

class ClientSession {
public:
    ClientSession(ChatServer* server, SOCKET sock, const sockaddr_in& addr);
    ~ClientSession();

    ClientSession(const ClientSession&) = delete;
    ClientSession& operator=(const ClientSession&) = delete;

    // ---- SessionTable 要求的最小接口 ----
    std::string Nick() const {
        SharedNickGuard guard(&nickLock_);
        return nick_;
    }
    void AddRef() { refs_.fetch_add(1); }
    void Release() {
        if (refs_.fetch_sub(1) == 1) delete this;
    }
    ClientSession* next_in_table_ = nullptr;  // SessionTable 侵入式链表的挂接点

    // ---- 状态访问 ----
    bool LoggedIn() const {
        SharedNickGuard guard(&nickLock_);
        return !nick_.empty();
    }
    void SetNick(const std::string& nick) {
        ExclusiveNickGuard guard(&nickLock_);
        nick_ = nick;
    }
    SOCKET Socket() const { return sock_; }
    std::string PeerText() const;
    // 待发送报文总条数（高优先级 + 文件队列），用于判断慢客户端
    size_t QueueDepth() const { return queueHigh_.Size() + queueFile_.Size(); }

    // ---- 认证状态（挑战应答用）----
    // 这些字段只在认证阶段读写，且读写者可能来自不同线程（接收线程 + 心跳线程），
    // 因此单独用一把 SRW 锁保护，避免与昵称锁相互影响。
    AuthStage Stage() const;
    // 记录本次挑战：昵称、nonce、以及待验证的服务器公钥
    void BeginChallenge(const std::string& nick, const std::string& nonce,
                        const std::vector<uint8_t>& pubKey);
    bool TakeChallenge(std::string& nick, std::string& nonce, std::vector<uint8_t>& pubKey);
    void MarkAuthed(const std::string& nick);
    void ResetAuth();

    uint64_t LastActive() const;
    void Touch();  // 刷新活跃时间（收到任何报文时调用）

    // ---- 生命周期 ----
    bool Start();              // 启动收发线程（失败返回 false）
    void RequestClose();       // 幂等：关闭套接字并唤醒所有等待者
    bool Closing() const { return closing_.load(); }
    void WaitClosed(int timeoutMs) const;

    // ---- 发送 ----
    // 返回 false 表示会话已关闭或该会话的发送队列已满（慢客户端），
    // 调用方可以据此做背压或断开，避免把服务器内存吃光。
    bool Send(uint16_t command, std::string payload, uint16_t seq = 0);
    void SendPacketRaw(const std::string& packet);

private:
    // 昵称的读写锁守卫（昵称只在登录时写一次，之后被大量读取）
    class SharedNickGuard {
    public:
        explicit SharedNickGuard(SRWLOCK* lock) : lock_(lock) { AcquireSRWLockShared(lock_); }
        ~SharedNickGuard() { ReleaseSRWLockShared(lock_); }

    private:
        SRWLOCK* lock_;
    };
    class ExclusiveNickGuard {
    public:
        explicit ExclusiveNickGuard(SRWLOCK* lock) : lock_(lock) { AcquireSRWLockExclusive(lock_); }
        ~ExclusiveNickGuard() { ReleaseSRWLockExclusive(lock_); }

    private:
        SRWLOCK* lock_;
    };

    void RecvLoop();
    void SendLoop();
    void Dispatch(uint16_t command, uint16_t seq, const std::string& payload);

    ChatServer* server_;
    SOCKET sock_;
    sockaddr_in addr_;
    mutable SRWLOCK nickLock_;
    std::string nick_;
    // 认证状态：挑战应答期间临时保存昵称 / nonce / 公钥
    mutable SRWLOCK authLock_;
    AuthStage stage_ = AuthStage::kAnonymous;
    std::string authNick_;
    std::string challengeNonce_;
    std::vector<uint8_t> challengePubKey_;
    // 双队列：聊天/心跳/控制消息走 queueHigh_，文件控制与数据块走 queueFile_。
    // 发送线程每次先清空高优先级队列，这样传大文件时聊天消息不会被几十 MB
    // 文件块堵在后面（文件三类消息同队列以保证 REQ→CHUNK→DONE 的顺序）。
    MsgQueue queueHigh_;
    MsgQueue queueFile_;
    std::atomic<long> refs_{1};  // 创建者持有的初始引用（Start 后由收发线程接管）
    std::atomic<bool> closing_{false};
    std::atomic<LONG64> lastActive_{0};
};

}  // namespace pegion
