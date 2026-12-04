// ChatServer.h —— 聊天服务器主体（安全即时通信版）
//
// 线程模型（沿用操作系统课设的设计，对应课设报告 5.9 节）：
//   * 接受线程（Start 内部创建，select + accept 循环）
//   * 每个会话两个线程（接收 + 发送，见 ClientSession）
//   * 心跳扫描线程（定时清理超时会话）
//
// 与 v0.5 的最大区别——服务器不再是"可信中继"：
//   * 只持有用户公钥与口令摘要，没有任何私钥、也没有任何会话密钥；
//   * 聊天消息、文件分块一律原样转发/原样落库，服务器解不开；
//   * 群密钥由客户端生成并逐个成员包裹，服务器只转发包裹；
//   * 服务端不再提供明文关键词检索（历史检索移到客户端本地库）。
#pragma once

#include <atomic>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include "common/Protocol.h"
#include "common/WindowsHeader.h"
#include "ds/SessionTable.h"
#include "server/ClientSession.h"
#include "server/Database.h"
#include "server/ServerMain.h"

namespace pegion {

class ChatServer {
public:
    explicit ChatServer(const ServerOptions& options);
    ~ChatServer();

    ChatServer(const ChatServer&) = delete;
    ChatServer& operator=(const ChatServer&) = delete;

    // 绑定端口、打开数据库并启动接受线程与心跳线程
    bool Start();

    // 优雅停机：关闭监听与所有会话，等待线程退出，关闭数据库
    void Stop();

    int Port() const { return actualPort_; }
    bool IsStopping() const { return stop_.load(); }
    void WaitForExit();

    // ---- 供 ClientSession 回调 ----
    void HandlePacket(ClientSession* session, uint16_t command, uint16_t seq,
                      const std::string& payload);
    void OnSessionClosed(ClientSession* session);
    void AddWorkerThreads(int delta);

    size_t OnlineCount() const { return sessions_.Size(); }

    // ---- 供测试与演示使用 ----
    Database& Db() { return db_; }
    uint32_t GroupEpoch() const;
    std::string GroupHolder() const;
    // 在线用户的公钥快照（测试断言用）
    std::vector<std::pair<std::string, std::vector<uint8_t>>> OnlinePublicKeys();

private:
    // 文件转发登记：key = 发送者昵称 + "#" + fileId
    struct FileRelayInfo {
        std::string toNick;
        uint32_t totalChunks = 0;
    };

    void AcceptLoop();
    void HeartbeatLoop();

    // 认证失败限速（按对端地址）
    bool AuthBlocked(const std::string& peer);
    void RecordAuthFailure(const std::string& peer);
    // 仅用于测试与运维（热路径上不调用：清零会让攻击者绕过 IP 限速）
    void ClearAuthFailures(const std::string& peer);

    // ---- 认证 ----
    void HandleRegister(ClientSession* session, const std::string& payload);
    void HandleLoginRequest(ClientSession* session, const std::string& payload);
    void HandleLoginResponse(ClientSession* session, const std::string& payload);
    void HandlePubKeyQuery(ClientSession* session, const std::string& payload);

    // ---- 密文消息 ----
    void HandleSecureMessage(ClientSession* session, const std::string& payload);
    void HandleGroupSecureMessage(ClientSession* session, const std::string& payload);
    void HandleGroupKeyDist(ClientSession* session, const std::string& payload);

    // ---- 加密文件传输 ----
    void HandleFileRequest(ClientSession* session, const std::string& payload);
    void HandleFileChunk(ClientSession* session, const std::string& payload);
    void HandleFileDone(ClientSession* session, const std::string& payload);
    void HandleFileResult(ClientSession* session, const std::string& payload);

    void HandleUserList(ClientSession* session);

    // 成员变化时推进群密钥版本号并重新选举密钥持有者（昵称字典序最小者）
    void AdvanceGroupEpoch();
    void BroadcastPacket(uint16_t command, const std::string& payload,
                         ClientSession* except = nullptr);
    void BroadcastUserList();
    void BroadcastNotice(const std::string& text);
    void NotifyPresence(const std::string& nick, uint8_t event);

    // command 默认 CMD_LOGIN_ACK；注册流程必须显式传 CMD_REGISTER_ACK，
    // 否则客户端无法区分"注册成功"和"登录成功"（这是 v1.0 首个版本的真实缺陷）
    void SendAuthAck(ClientSession* session, uint8_t result, const std::string& text,
                     uint16_t command = CMD_LOGIN_ACK);
    void SendNotice(ClientSession* session, const std::string& text);
    void SendUserList(ClientSession* session);
    void DeliverOfflineMessages(ClientSession* session);

    void PutFileRelay(const std::string& from, uint32_t fileId, const std::string& to,
                      uint32_t totalChunks);
    bool FindFileRelay(const std::string& from, uint32_t fileId, std::string& to) const;
    bool TakeFileRelay(const std::string& from, uint32_t fileId, uint32_t* totalChunks,
                       std::string& to);

    ServerOptions options_;
    SOCKET listenSock_ = INVALID_SOCKET;
    int actualPort_ = 0;

    std::atomic<bool> stop_{false};
    std::atomic<int> workerThreads_{0};
    HANDLE stopEvent_ = nullptr;  // 唤醒心跳线程
    HANDLE exitEvent_ = nullptr;  // Stop 完成（RunServer 等待它）

    SessionTable<ClientSession> sessions_;
    Database db_;

    // 群密钥状态：只记录"版本号 + 谁负责分发"，服务器自己不知道密钥内容
    mutable SRWLOCK groupLock_;
    uint32_t groupEpoch_ = 1;
    std::string groupHolder_;

    std::thread acceptThread_;
    std::thread heartbeatThread_;

    mutable SRWLOCK relayLock_;
    std::unordered_map<std::string, FileRelayInfo> fileRelays_;

    // 认证失败计数（按对端地址），用于限速，避免在线爆破口令
    mutable SRWLOCK authGuardLock_;
    std::unordered_map<std::string, std::pair<int, ULONGLONG>> authFailures_;
};

}  // namespace pegion
