// SecureClient.h —— 客户端安全层：把「网络层 ChatClient」和「国密算法」粘起来
//
// 层次划分（对应课设报告 5.3 节）：
//
//     界面（ClientMain）
//          |  明文消息 / 事件回调
//     SecureClient          <-- 本文件：认证、加解密、验签、防重放、群密钥、本地历史
//          |  应用层报文
//       ChatClient          <-- 收发线程、拆包、文件分块、加密文件流
//          |  TCP
//       服务器（只转发密文）
//
// 这样做的好处：GUI 完全不碰密码学，网络层完全不碰密码学，
// 所有密钥都只存在于 SecureClient 内部，便于审查"私钥有没有泄漏到别处"。
//
// 【已知限制】对端公钥来自服务器下发的在线列表 / PUBKEY_ACK，没有证书链或 TOFU
// 校验，因此**恶意服务器理论上可以替换公钥实施中间人攻击**。缓解手段是界面上
// 展示公钥指纹（Sm2PublicKeyFingerprint）供双方人工核对；彻底解决需引入
// 国密 CA + 证书链（报告 7.3 节列为未来方向）。
#pragma once

#include <atomic>
#include <cstdint>
#include <thread>
#include <functional>
#include <map>
#include <string>
#include <vector>

#include "client/ChatClient.h"
#include "client/GroupKeyManager.h"
#include "client/KeyStore.h"
#include "client/LocalHistory.h"
#include "common/AntiReplay.h"
#include "common/Protocol.h"
#include "common/WindowsHeader.h"

namespace pegion {

// 在线成员（含其 SM2 公钥，发消息前要用它包裹会话密钥）
struct PeerInfo {
    std::string nick;
    std::vector<uint8_t> pubKey;
};

// 一条已解密并验签通过的聊天消息
struct ChatMessage {
    std::string from;
    std::string peer;  // 会话标识：私聊=对方昵称，群聊="#group"
    bool isGroup = false;
    std::string text;
    uint64_t timestampMs = 0;
    bool signatureOk = true;
    bool fromSelf = false;
};

// 安全事件（重放被拦、验签失败、解密失败等），界面会显示出来
struct SecurityEvent {
    std::string from;
    std::string reason;
};

class SecureClient {
public:
    struct Callbacks {
        // 注册结果（result 为 AuthResult）。
        // **注册成功不等于登录成功**：注册只是在服务器建了账号、在本机存了私钥，
        // 会话仍然是匿名状态，必须再走 Login() 才会出现在在线列表里。
        std::function<void(uint8_t result, const std::string& text)> onRegisterResult;
        // 登录结果（result 为 AuthResult）
        std::function<void(uint8_t result, const std::string& text)> onAuthResult;
        // 在线列表变化（同时携带群密钥版本与持有者）
        std::function<void(const std::vector<PeerInfo>& peers, uint32_t epoch,
                           const std::string& holder)>
            onUserList;
        // 收到一条已解密的聊天消息
        std::function<void(const ChatMessage& message)> onMessage;
        // 普通提示文本
        std::function<void(const std::string& text)> onNotice;
        // 安全事件（被拦截的消息会走这里，界面上单独标记）
        std::function<void(const SecurityEvent& event)> onSecurityEvent;
        // 文件传输进度
        std::function<void(const FileProgress& progress)> onFileProgress;
        // 离线消息条数
        std::function<void(uint16_t count)> onOfflineCount;
        // 连接断开
        std::function<void()> onDisconnected;
    };

    SecureClient();
    ~SecureClient();

    SecureClient(const SecureClient&) = delete;
    SecureClient& operator=(const SecureClient&) = delete;

    // 连接服务器并启动收发线程
    bool Start(const std::string& host, int port, const Callbacks& callbacks, std::string& error);
    void Stop();
    bool Connected() const { return client_.Connected(); }

    // ---- 账号 ----
    // 注册：本地生成 SM2 密钥对 -> 私钥用口令加密存盘 -> 上行公钥与口令摘要
    bool Register(const std::string& nick, const std::string& password, std::string& error);
    // 登录：读本地私钥文件（口令解锁）-> 挑战应答
    bool Login(const std::string& nick, const std::string& password, std::string& error);
    void Logout();

    // ---- 聊天 ----
    // to 为空串表示发群聊；否则发单聊
    bool SendText(const std::string& to, const std::string& text, std::string& error);
    // 发送加密文件（to 必须是具体用户）
    bool SendFile(const std::wstring& path, const std::string& to, std::string& error);

    // ---- 状态查询（界面展示用）----
    bool HasLocalKey(const std::string& nick) const;
    bool LoggedIn() const { return loggedIn_.load(); }
    std::string MyNick() const;
    std::string MyFingerprint() const;
    size_t ReplayBlocked() const { return replay_.RejectedCount(); }
    uint32_t GroupEpoch() const { return epoch_.load(); }
    std::string GroupHolder() const;
    bool HasGroupKey() const { return group_.HasKey(epoch_.load()); }
    std::vector<PeerInfo> Peers() const;
    bool HasPeerKey(const std::string& nick) const;
    LocalHistory& History() { return history_; }

    // 主动向服务器索要某个用户的公钥（离线对端首次发消息时用）
    void QueryPeerKey(const std::string& nick);
    // 心跳（界面定时器每 15 秒调用一次）
    void Ping();

    // ---- 仅供端到端测试使用的钩子 ----
    // 直接发应用层报文：用来模拟"攻击者绕过客户端密码学"的场景
    bool SendRawForTest(uint16_t command, const std::string& payload) {
        return client_.Send(command, payload);
    }
    // 取最近一次收到的加密信封：用来构造"原样重放"攻击
    struct RawEnvelope {
        std::string from;
        SecureMessage message;
        bool isGroup = false;
        bool valid = false;
    };
    RawEnvelope LastReceivedEnvelope() const {
        AcquireSRWLockShared(&envelopeLock_);
        const RawEnvelope copy = lastEnvelope_;
        ReleaseSRWLockShared(&envelopeLock_);
        return copy;
    }

private:
    // 网络层报文分发（在接收线程里执行）
    void OnPacket(uint16_t command, const std::string& payload);
    void HandleChallenge(const std::string& payload);
    void HandleRegisterAck(const std::string& payload);
    void HandleAuthAck(const std::string& payload);
    void HandleUserList(const std::string& payload);
    void HandleGroupKeyForward(const std::string& payload);
    void HandleSecureMessage(const std::string& payload);
    void HandleGroupSecureMessage(const std::string& payload);
    void HandlePubKeyAck(const std::string& payload);

    // 若自己是当前群密钥持有者且缺少该 epoch 的密钥，则生成并分发
    void MaybeDistributeGroupKey();

    // 组装一条加密消息（单聊/群聊共用），失败时 error 说明原因
    bool BuildSecureMessage(const std::string& from, const std::string& to, uint32_t epoch,
                            const std::vector<uint8_t>& sm4Key, const std::string& encKey,
                            const std::string& text, SecureMessage& out, std::string& error);
    // 处理收到的加密消息：验签 -> 防重放 -> 解密 -> 存本地历史
    void ProcessIncoming(const std::string& from, const std::string& to, bool isGroup,
                         const SecureMessage& message, const std::vector<uint8_t>& sm4Key);
    // 把排队的消息在拿到对方公钥后发出去
    void FlushPending(const std::string& peer);

    std::vector<uint8_t> PeerKey(const std::string& nick) const;
    std::vector<uint8_t> StorageKeyForHistory() const;
    std::wstring HistoryPath() const;

    ChatClient client_;
    Callbacks callbacks_;
    // 心跳线程：每 15 秒发一次 PING，服务端 45 秒收不到就会把会话踢掉
    std::thread heartbeatThread_;
    std::atomic<bool> heartbeatStop_{false};

    mutable SRWLOCK credLock_;
    UserCredential cred_;

    GroupKeyManager group_;
    ReplayGuard replay_;
    LocalHistory history_;

    std::atomic<bool> loggedIn_{false};
    std::atomic<uint32_t> nextMsgId_{1};
    std::atomic<uint32_t> epoch_{0};

    mutable SRWLOCK envelopeLock_;   // 保护 lastEnvelope_（仅测试用）
    RawEnvelope lastEnvelope_;

    mutable SRWLOCK peerLock_;
    std::string holder_;
    // peers_ 缓存"见过的所有用户公钥"（给离线好友发消息时也要能包裹密钥），
    // online_ 只记录当前在线昵称（群密钥只分发给在线成员）。
    std::vector<PeerInfo> peers_;
    std::vector<std::string> online_;
    std::vector<std::pair<std::string, std::string>> pendingTexts_;  // 等待公钥的消息
    // 收到的群密钥包裹可能比在线列表先到（服务器分发与广播是两条路径）。
    // holder 尚未确定时先缓存，等在线列表到了再校验处理，避免"该 epoch 永久缺密钥"。
    struct PendingKeyForward {
        std::string from;
        uint32_t epoch;
        std::string encKey;
    };
    std::vector<PendingKeyForward> pendingKeyForwards_;
    bool pendingConnect_ = false;
};

}  // namespace pegion
