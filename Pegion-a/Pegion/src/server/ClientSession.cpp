// ClientSession.cpp
#include "server/ClientSession.h"

#include <thread>

#include "common/Logger.h"
#include "common/WinSockUtil.h"
#include "server/ChatServer.h"

namespace pegion {

namespace {
// 发送线程在队列空闲时的轮询上限（毫秒）：用于及时发现“队列已关闭”
constexpr DWORD kSendPollMs = 200;
}  // namespace

ClientSession::ClientSession(ChatServer* server, SOCKET sock, const sockaddr_in& addr)
    : server_(server), sock_(sock), addr_(addr) {
    InitializeSRWLock(&nickLock_);
    InitializeSRWLock(&authLock_);
    Touch();
}

// ---------------------------------------------------------------------------
// 认证状态（挑战应答）
// ---------------------------------------------------------------------------
AuthStage ClientSession::Stage() const {
    AcquireSRWLockShared(&authLock_);
    const AuthStage stage = stage_;
    ReleaseSRWLockShared(&authLock_);
    return stage;
}

void ClientSession::BeginChallenge(const std::string& nick, const std::string& nonce,
                                   const std::vector<uint8_t>& pubKey) {
    AcquireSRWLockExclusive(&authLock_);
    stage_ = AuthStage::kChallenged;
    authNick_ = nick;
    challengeNonce_ = nonce;
    challengePubKey_ = pubKey;
    ReleaseSRWLockExclusive(&authLock_);
}

bool ClientSession::TakeChallenge(std::string& nick, std::string& nonce,
                                  std::vector<uint8_t>& pubKey) {
    AcquireSRWLockExclusive(&authLock_);
    const bool valid = (stage_ == AuthStage::kChallenged) && !challengeNonce_.empty();
    if (valid) {
        nick = authNick_;
        nonce = challengeNonce_;
        pubKey = challengePubKey_;
        // 挑战值一次性使用：取出后立即失效，防止同一 nonce 被重复应答（重放登录）
        challengeNonce_.clear();
        stage_ = AuthStage::kAnonymous;
    }
    ReleaseSRWLockExclusive(&authLock_);
    return valid;
}

void ClientSession::MarkAuthed(const std::string& nick) {
    AcquireSRWLockExclusive(&authLock_);
    stage_ = AuthStage::kAuthed;
    authNick_ = nick;
    challengeNonce_.clear();
    challengePubKey_.clear();
    ReleaseSRWLockExclusive(&authLock_);
}

void ClientSession::ResetAuth() {
    AcquireSRWLockExclusive(&authLock_);
    stage_ = AuthStage::kAnonymous;
    authNick_.clear();
    challengeNonce_.clear();
    challengePubKey_.clear();
    ReleaseSRWLockExclusive(&authLock_);
}

ClientSession::~ClientSession() {
    RequestClose();
    if (sock_ != INVALID_SOCKET) {
        closesocket(sock_);
        sock_ = INVALID_SOCKET;
    }
    LogInfo("会话析构: " + PeerText() + (nick_.empty() ? "" : " (" + nick_ + ")"));
}

std::string ClientSession::PeerText() const {
    char ip[64] = {0};
    inet_ntop(AF_INET, const_cast<in_addr*>(&addr_.sin_addr), ip, sizeof(ip));
    return std::string(ip) + ":" + std::to_string(ntohs(addr_.sin_port));
}

uint64_t ClientSession::LastActive() const { return lastActive_.load(); }

void ClientSession::Touch() { lastActive_.store(GetTickCount64()); }

bool ClientSession::Start() {
    AddRef();  // 接收线程持有的引用
    AddRef();  // 发送线程持有的引用
    server_->AddWorkerThreads(2);
    try {
        std::thread(&ClientSession::RecvLoop, this).detach();
        std::thread(&ClientSession::SendLoop, this).detach();
    } catch (const std::exception& ex) {
        LogError(std::string("创建会话线程失败: ") + ex.what());
        server_->AddWorkerThreads(-2);
        Release();
        Release();
        return false;
    }
    return true;
}

void ClientSession::RequestClose() {
    // 注意：这里不能因为「已经关闭过」就提前返回 —— 两个收发线程与心跳线程都会调用
    // 本函数，先到者若在 shutdown 之前失败，后到者必须还能补上，否则阻塞中的 recv
    // 永远醒不过来。队列的 Shutdown() 与 shutdown() 本身都是幂等的。
    closing_.store(true);
    queueHigh_.Shutdown();  // 唤醒发送线程
    queueFile_.Shutdown();
    if (sock_ != INVALID_SOCKET) {
        shutdown(sock_, SD_BOTH);  // 唤醒阻塞中的 recv
        // shutdown() 未必能打断阻塞中的 send（慢客户端会导致发送线程卡在 send 上），
        // 再用 CancelIoEx 取消该套接字上挂起的 I/O，否则停机要等满发送超时。
        CancelIoEx(reinterpret_cast<HANDLE>(sock_), nullptr);
    }
}

void ClientSession::WaitClosed(int timeoutMs) const {
    const ULONGLONG deadline = GetTickCount64() + static_cast<ULONGLONG>(timeoutMs);
    while (!closing_.load() && GetTickCount64() < deadline) {
        Sleep(5);
    }
}

bool ClientSession::Send(uint16_t command, std::string payload, uint16_t seq) {
    if (closing_.load()) return false;
    // 文件的三类消息走低优先级队列（同时保证 REQ→CHUNK→DONE 的先后顺序），
    // 其余（聊天、心跳、登录、历史应答）走高优先级队列，不会被文件块堵住。
    const bool fileTraffic = (command == CMD_FILE_CHUNK || command == CMD_FILE_REQ ||
                              command == CMD_FILE_DONE);
    if (fileTraffic) return queueFile_.Push(command, std::move(payload), seq);
    return queueHigh_.Push(command, std::move(payload), seq);
}

void ClientSession::SendPacketRaw(const std::string& packet) {
    // 极少数场景（如登录立即失败后断开）需要绕过队列直接发送
    SendAll(sock_, packet.data(), static_cast<int>(packet.size()));
}

void ClientSession::RecvLoop() {
    PacketSplitter splitter;
    std::vector<char> buffer(16 * 1024);

    while (!closing_.load()) {
        // 用 select 带超时等待可读：即便 shutdown() 没能唤醒 recv，
        // 最迟 200 ms 后这里也会回到循环顶部检查 closing_ 并退出。
        fd_set readSet;
        FD_ZERO(&readSet);
        FD_SET(sock_, &readSet);
        timeval timeout{0, 200000};
        const int ready = select(0, &readSet, nullptr, nullptr, &timeout);
        if (ready < 0) break;       // 套接字已失效
        if (ready == 0) continue;   // 超时：回到循环顶部检查关闭标志

        const int n = RecvSome(sock_, buffer.data(), static_cast<int>(buffer.size()));
        if (n <= 0) break;  // 0=对端关闭，<0=出错
        Touch();
        splitter.Append(buffer.data(), static_cast<size_t>(n));

        uint16_t command = 0;
        uint16_t seq = 0;
        std::string payload;
        while (splitter.Next(command, seq, payload)) {
            Dispatch(command, seq, payload);
            if (closing_.load()) break;
        }
        if (splitter.Fatal()) {
            LogWarn("报文长度非法，断开连接: " + PeerText());
            break;
        }
    }

    RequestClose();
    server_->OnSessionClosed(this);  // 摘表 + 广播离开事件
    server_->AddWorkerThreads(-1);
    LogInfo("接收线程退出: " + PeerText() + " (" + Nick() + ")");
    Release();  // 释放接收线程持有的引用
}

void ClientSession::SendLoop() {
    OutMessage msg;
    while (!closing_.load()) {
        // 先非阻塞取高优先级；取不到再等文件队列（最多 kSendPollMs）
        if (!queueHigh_.PopWithTimeout(msg, 0)) {
            if (!queueFile_.PopWithTimeout(msg, kSendPollMs)) {
                continue;  // 超时：回到循环顶部检查 closing_
            }
        }
        const std::string packet = MakePacket(msg.command, msg.payload, msg.seq);
        if (!SendPacket(sock_, packet)) {
            if (closing_.load()) break;  // 正在关闭：正常退出
            // 发送超时多半是客户端读得太慢，重试一次；再失败就只能断开这个会话
            if (!SendPacket(sock_, packet)) {
                LogWarn("向会话发送失败，断开连接: " + PeerText());
                break;
            }
        }
    }
    RequestClose();
    server_->AddWorkerThreads(-1);
    LogInfo("发送线程退出: " + PeerText() + " (" + Nick() + ")");
    Release();  // 释放发送线程持有的引用
}

void ClientSession::Dispatch(uint16_t command, uint16_t seq, const std::string& payload) {
    server_->HandlePacket(this, command, seq, payload);
}

}  // namespace pegion


