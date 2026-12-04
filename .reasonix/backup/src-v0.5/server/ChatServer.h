// ChatServer.h —— 聊天服务器主体
//
// 线程模型（对应选题报告 4.2 节）：
//   * 接受线程（Start 内部创建，select + accept 循环）
//   * 每个会话两个线程（接收 + 发送，见 ClientSession）
//   * 心跳扫描线程（定时清理超时会话）
//   * 历史落盘线程（定期把消息缓冲写入磁盘）
#pragma once

#include <atomic>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include "common/Protocol.h"
#include "common/WindowsHeader.h"
#include "ds/HistoryIndex.h"
#include "ds/SessionTable.h"
#include "server/ClientSession.h"
#include "server/ServerMain.h"

namespace pegion {

class ChatServer {
public:
    explicit ChatServer(const ServerOptions& options);
    ~ChatServer();

    ChatServer(const ChatServer&) = delete;
    ChatServer& operator=(const ChatServer&) = delete;

    // 绑定端口并启动接受线程、心跳线程、落盘线程
    bool Start();

    // 优雅停机：关闭监听与所有会话，等待线程退出，落盘并关闭历史文件
    void Stop();

    // 监听的实际端口（传 0 时由系统分配）
    int Port() const { return actualPort_; }
    bool IsStopping() const { return stop_.load(); }

    // 阻塞直到 Stop() 完成（供 RunServer 使用）
    void WaitForExit();

    // ---- 供 ClientSession 回调 ----
    void HandlePacket(ClientSession* session, uint16_t command, uint16_t seq,
                      const std::string& payload);
    void OnSessionClosed(ClientSession* session);
    void AddWorkerThreads(int delta);

    // 在线会话数（测试断言用）
    size_t OnlineCount() const { return sessions_.Size(); }

private:
    // 文件转发登记：key = 发送者昵称 + "#" + fileId
    struct FileRelayInfo {
        std::string toNick;
        uint32_t totalChunks = 0;
    };

    void AcceptLoop();
    void HeartbeatLoop();
    void HistoryLoop();

    void HandleLogin(ClientSession* session, const std::string& payload);
    void HandleGroupMessage(ClientSession* session, const std::string& payload);
    void HandlePrivateMessage(ClientSession* session, const std::string& payload);
    void HandleUserList(ClientSession* session);
    void HandleFileRequest(ClientSession* session, const std::string& payload);
    void HandleFileChunk(ClientSession* session, const std::string& payload);
    void HandleFileDone(ClientSession* session, const std::string& payload);
    void HandleFileResult(ClientSession* session, const std::string& payload);
    void HandleHistoryQuery(ClientSession* session, const std::string& payload);
    // 登录成功后推送最近的公开（群聊）消息，让新人一进来就有上下文
    void SendRecentPublicMessages(ClientSession* session);

    void BroadcastPacket(uint16_t command, const std::string& payload,
                         ClientSession* except = nullptr);
    void BroadcastUserList();
    void BroadcastNotice(const std::string& text);
    void NotifyPresence(const std::string& nick, uint8_t event);

    void SendLoginAck(ClientSession* session, uint8_t result, const std::string& text);
    void SendNotice(ClientSession* session, const std::string& text);
    void SendUserList(ClientSession* session);

    void SaveOfflineMessage(const std::string& nick, const std::string& from,
                            const std::string& text);
    void DeliverOfflineMessages(ClientSession* session);

    void PutFileRelay(const std::string& from, uint32_t fileId, const std::string& to,
                      uint32_t totalChunks);
    bool FindFileRelay(const std::string& from, uint32_t fileId, std::string& to) const;
    bool TakeFileRelay(const std::string& from, uint32_t fileId, uint32_t* totalChunks,
                       std::string& to);

    std::string OfflineDir() const;
    std::string OfflinePath(const std::string& nick) const;

    ServerOptions options_;
    SOCKET listenSock_ = INVALID_SOCKET;
    int actualPort_ = 0;

    std::atomic<bool> stop_{false};
    std::atomic<int> workerThreads_{0};
    HANDLE stopEvent_ = nullptr;   // 唤醒心跳/落盘线程
    HANDLE exitEvent_ = nullptr;   // Stop 完成（RunServer 等待它）

    SessionTable<ClientSession> sessions_;
    HistoryIndex history_;

    std::thread acceptThread_;
    std::thread heartbeatThread_;
    std::thread historyThread_;

    mutable SRWLOCK relayLock_;
    std::unordered_map<std::string, FileRelayInfo> fileRelays_;
};

}  // namespace pegion
