// ChatServer.cpp —— 安全即时通信服务器实现
//
// 服务器的职责被刻意压到最小：
//   1. 注册：保存「昵称 + 口令盐 + 口令摘要 + SM2 公钥」，不保存私钥与明文口令；
//   2. 登录：下发随机挑战值，验证口令摘要与 SM2 签名（双因素）；
//   3. 转发：把加密消息信封原样转给目标（在线直接转，离线落库待补发）；
//   4. 分发群密钥包裹：只按昵称把包裹转给对应成员，自己解不开；
//   5. 文件：只转发加密分块，不落盘。
// 任何一处都不需要也不允许服务器解密聊天内容。
#include "server/ChatServer.h"

#include <algorithm>
#include <cstdio>
#include <cstring>

#include "common/AntiReplay.h"
#include "common/Logger.h"
#include "common/Text.h"
#include "common/WinSockUtil.h"
#include "crypto/CryptoUtil.h"
#include "crypto/Sm2.h"

namespace pegion {

namespace {

// 昵称只允许字母、数字、下划线与常见中文，避免用于文件名或协议分隔时出问题
bool ValidNick(const std::string& nick) {
    if (nick.empty() || nick.size() > 31) return false;
    for (char c : nick) {
        const unsigned char u = static_cast<unsigned char>(c);
        if (u < 0x80) {
            const bool ok = (u >= '0' && u <= '9') || (u >= 'a' && u <= 'z') ||
                            (u >= 'A' && u <= 'Z') || u == '_' || u == '-' || u == '.';
            if (!ok) return false;
        }
    }
    return true;
}

// 路径一律走宽字符 API：数据目录或昵称里带中文时才不会因为 UTF-8↔ANSI 转换失败
void EnsureDirectoryW(const std::string& utf8Dir) {
    if (utf8Dir.empty()) return;
    CreateDirectoryW(Utf8ToWide(utf8Dir).c_str(), nullptr);
}

constexpr const char* kGroupTag = "#group";

// 会话套接字的发送超时：慢客户端导致 send 阻塞时，最多卡这么久
constexpr DWORD kSessionSendTimeoutMs = 2000;

// 从 "ip:port" 里取出 IP：限速必须按 IP 计数，否则攻击者换个源端口就是新桶
std::string PeerIp(const std::string& peerText) {
    const size_t pos = peerText.find(':');
    return pos == std::string::npos ? peerText : peerText.substr(0, pos);
}

// 单条密文载荷上限（明文 64 KB 经 SM4-CBC 后约 64 KB + 32 字节 IV/填充）
constexpr size_t kMaxCipherSize = kSecMaxTextSize + 256;
// 离线消息单次补发上限
constexpr size_t kMaxOfflineBatch = 200;

}  // namespace

ChatServer::ChatServer(const ServerOptions& options) : options_(options) {
    InitializeSRWLock(&relayLock_);
    InitializeSRWLock(&groupLock_);
    InitializeSRWLock(&authGuardLock_);
}

ChatServer::~ChatServer() {
    Stop();
    if (stopEvent_ != nullptr) {
        CloseHandle(stopEvent_);
        stopEvent_ = nullptr;
    }
    if (exitEvent_ != nullptr) {
        CloseHandle(exitEvent_);
        exitEvent_ = nullptr;
    }
}

bool ChatServer::Start() {
    stop_ = false;
    stopEvent_ = CreateEventA(nullptr, TRUE, FALSE, nullptr);
    exitEvent_ = CreateEventA(nullptr, TRUE, FALSE, nullptr);

    listenSock_ = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listenSock_ == INVALID_SOCKET) {
        LogError("创建监听套接字失败: " + LastSocketErrorText());
        return false;
    }
    int reuse = 1;
    setsockopt(listenSock_, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse),
               sizeof(reuse));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(static_cast<u_short>(options_.port));
    if (bind(listenSock_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == SOCKET_ERROR) {
        LogError("绑定端口 " + std::to_string(options_.port) + " 失败: " + LastSocketErrorText());
        closesocket(listenSock_);
        listenSock_ = INVALID_SOCKET;
        return false;
    }
    if (listen(listenSock_, SOMAXCONN) == SOCKET_ERROR) {
        LogError("监听失败: " + LastSocketErrorText());
        closesocket(listenSock_);
        listenSock_ = INVALID_SOCKET;
        return false;
    }

    // 端口传 0 时由系统分配，这里取回实际端口
    sockaddr_in bound{};
    int boundLen = sizeof(bound);
    if (getsockname(listenSock_, reinterpret_cast<sockaddr*>(&bound), &boundLen) == 0) {
        actualPort_ = ntohs(bound.sin_port);
    } else {
        actualPort_ = options_.port;
    }

    EnsureDirectoryW(options_.dataDir);
    const std::string dbPath = options_.dataDir + "\\chat.db";
    std::string dbError;
    if (!db_.Open(dbPath, dbError)) {
        LogError("打开数据库失败: " + dbError + "（路径 " + dbPath + "）");
        closesocket(listenSock_);
        listenSock_ = INVALID_SOCKET;
        return false;
    }
    LogInfo("数据库: " + dbPath + "，已注册用户 " + std::to_string(db_.CountUsers()) +
            " 个，历史密文 " + std::to_string(db_.CountMessages()) + " 条");

    acceptThread_ = std::thread(&ChatServer::AcceptLoop, this);
    heartbeatThread_ = std::thread(&ChatServer::HeartbeatLoop, this);

    LogInfo("服务端启动完成，监听端口 " + std::to_string(actualPort_) + "，最大在线 " +
            std::to_string(options_.maxClients) + "，心跳超时 " +
            std::to_string(options_.idleTimeoutSec) + " 秒（服务器不持有任何会话密钥）");
    return true;
}

void ChatServer::Stop() {
    if (stop_.exchange(true)) return;  // 幂等
    LogInfo("服务端正在停止...");

    if (listenSock_ != INVALID_SOCKET) {
        closesocket(listenSock_);  // 让 select/accept 立刻返回
        listenSock_ = INVALID_SOCKET;
    }
    if (stopEvent_ != nullptr) SetEvent(stopEvent_);

    // 通知所有会话关闭（表里持有的引用由 Clear 统一释放）
    std::vector<ClientSession*> all = sessions_.Snapshot();
    for (ClientSession* s : all) {
        s->RequestClose();
        s->Release();
    }
    sessions_.Clear();

    // 等待会话的收发线程退出（最多 5 秒）
    for (int i = 0; i < 500 && workerThreads_.load() > 0; ++i) {
        if (i == 100 || i == 300) {
            LogWarn("等待会话线程退出中，剩余 " + std::to_string(workerThreads_.load()) + " 个");
        }
        Sleep(10);
    }
    if (workerThreads_.load() > 0) {
        LogWarn("仍有 " + std::to_string(workerThreads_.load()) + " 个会话线程未退出");
    }

    if (acceptThread_.joinable()) acceptThread_.join();
    if (heartbeatThread_.joinable()) heartbeatThread_.join();

    db_.Close();

    if (exitEvent_ != nullptr) SetEvent(exitEvent_);
    LogInfo("服务端已停止");
}

void ChatServer::WaitForExit() {
    if (exitEvent_ != nullptr) {
        WaitForSingleObject(exitEvent_, INFINITE);
    }
}

void ChatServer::AddWorkerThreads(int delta) { workerThreads_.fetch_add(delta); }

uint32_t ChatServer::GroupEpoch() const {
    AcquireSRWLockShared(&groupLock_);
    const uint32_t value = groupEpoch_;
    ReleaseSRWLockShared(&groupLock_);
    return value;
}

std::string ChatServer::GroupHolder() const {
    AcquireSRWLockShared(&groupLock_);
    const std::string value = groupHolder_;
    ReleaseSRWLockShared(&groupLock_);
    return value;
}

std::vector<std::pair<std::string, std::vector<uint8_t>>> ChatServer::OnlinePublicKeys() {
    std::vector<std::pair<std::string, std::vector<uint8_t>>> out;
    const std::vector<std::string> nicks = sessions_.Nicks();
    for (const std::string& nick : nicks) {
        UserRecord record;
        if (db_.FindUser(nick, record)) {
            out.emplace_back(nick, record.pubKey);
        }
    }
    return out;
}

// ---------------------------------------------------------------------------
// 接受连接
// ---------------------------------------------------------------------------
void ChatServer::AcceptLoop() {
    while (!stop_.load()) {
        fd_set readSet;
        FD_ZERO(&readSet);
        FD_SET(listenSock_, &readSet);
        timeval timeout{0, 200000};  // 200 ms：既省 CPU，又能及时响应停机
        const int ready = select(0, &readSet, nullptr, nullptr, &timeout);
        if (ready <= 0) continue;

        sockaddr_in addr{};
        int addrLen = sizeof(addr);
        SOCKET client = accept(listenSock_, reinterpret_cast<sockaddr*>(&addr), &addrLen);
        if (client == INVALID_SOCKET) continue;

        if (sessions_.Size() >= static_cast<size_t>(options_.maxClients)) {
            LogWarn("在线人数已达上限，拒绝新连接");
            closesocket(client);
            continue;
        }

        // 给客户端套接字设发送超时：慢客户端导致 send 阻塞时，
        // 发送线程最多卡 2 秒就能回到循环顶部检查关闭标志，不会拖住停机。
        DWORD sendTimeout = kSessionSendTimeoutMs;
        setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&sendTimeout),
                   sizeof(sendTimeout));

        ClientSession* session = new ClientSession(this, client, addr);
        if (!session->Start()) {
            session->Release();
            continue;
        }
        session->Release();  // 创建者引用交给收发线程与在线会话表
        LogInfo("新连接: " + session->PeerText());
    }
}

// ---------------------------------------------------------------------------
// 心跳扫描：清理长时间无报文的会话
// ---------------------------------------------------------------------------
void ChatServer::HeartbeatLoop() {
    const ULONGLONG timeoutMs = static_cast<ULONGLONG>(options_.idleTimeoutSec) * 1000ull;
    while (WaitForSingleObject(stopEvent_, static_cast<DWORD>(options_.heartbeatScanMs)) ==
           WAIT_TIMEOUT) {
        const ULONGLONG now = GetTickCount64();
        // CollectIf 在共享锁内完成遍历并增引用，谓词里不调用其它加锁函数
        std::vector<ClientSession*> idle = sessions_.CollectIf([&](ClientSession* s) {
            return now - s->LastActive() > timeoutMs;
        });
        for (ClientSession* s : idle) {
            LogWarn("心跳超时，清理会话: " + s->Nick() + " (" + s->PeerText() + ")");
            s->RequestClose();
            OnSessionClosed(s);  // 摘表 + 广播离开
            s->Release();
        }
    }
}

namespace {
// 同一来源在 60 秒内允许的认证失败次数
constexpr int kMaxAuthFailures = 8;
constexpr ULONGLONG kAuthFailureWindowMs = 60000;
}  // namespace

bool ChatServer::AuthBlocked(const std::string& peer) {
    const std::string key = PeerIp(peer);  // 按 IP 计，换源端口绕不过去
    AcquireSRWLockShared(&authGuardLock_);
    bool blocked = false;
    const auto it = authFailures_.find(key);
    if (it != authFailures_.end()) {
        const ULONGLONG now = GetTickCount64();
        blocked = it->second.first >= kMaxAuthFailures &&
                  (now - it->second.second) < kAuthFailureWindowMs;
    }
    ReleaseSRWLockShared(&authGuardLock_);
    return blocked;
}

void ChatServer::RecordAuthFailure(const std::string& peer) {
    const std::string key = PeerIp(peer);
    AcquireSRWLockExclusive(&authGuardLock_);
    const ULONGLONG now = GetTickCount64();
    auto& entry = authFailures_[key];
    if (entry.second == 0 || (now - entry.second) >= kAuthFailureWindowMs) {
        entry.first = 0;  // 窗口过期，重新计数
    }
    entry.second = now;
    ++entry.first;
    if (entry.first == kMaxAuthFailures) {
        LogWarn("来源 IP " + key + " 认证失败次数过多，已限速 60 秒");
    }
    // 条目老化：只在表变大时清理，避免 map 被大量连接撑爆
    if (authFailures_.size() > 256) {
        for (auto it = authFailures_.begin(); it != authFailures_.end();) {
            if ((now - it->second.second) >= kAuthFailureWindowMs) {
                it = authFailures_.erase(it);
            } else {
                ++it;
            }
        }
    }
    ReleaseSRWLockExclusive(&authGuardLock_);
}

void ChatServer::ClearAuthFailures(const std::string& peer) {
    const std::string key = PeerIp(peer);
    AcquireSRWLockExclusive(&authGuardLock_);
    authFailures_.erase(key);
    ReleaseSRWLockExclusive(&authGuardLock_);
}

// ---------------------------------------------------------------------------
// 报文分派
// ---------------------------------------------------------------------------
void ChatServer::HandlePacket(ClientSession* session, uint16_t command, uint16_t seq,
                              const std::string& payload) {
    // 认证之前只允许注册 / 登录 / 心跳，其余一律拒绝（防越权）
    // 认证前的报文先做来源限速，避免在线暴力猜口令
    if (session->Stage() != AuthStage::kAuthed && command != CMD_PING &&
        AuthBlocked(session->PeerText())) {
        SendAuthAck(session, AUTH_INTERNAL_ERROR, "认证失败次数过多，请稍后再试");
        return;
    }

    const AuthStage stage = session->Stage();
    if (stage != AuthStage::kAuthed) {
        switch (command) {
            case CMD_REGISTER: HandleRegister(session, payload); return;
            case CMD_LOGIN: HandleLoginRequest(session, payload); return;
            case CMD_LOGIN_RESPONSE: HandleLoginResponse(session, payload); return;
            case CMD_PING: session->Touch(); session->Send(CMD_PONG, std::string(), seq); return;
            default:
                SendNotice(session, "请先完成登录认证");
                return;
        }
    }

    switch (command) {
        case CMD_USER_LIST: HandleUserList(session); break;
        case CMD_PING: session->Touch(); session->Send(CMD_PONG, std::string(), seq); break;
        case CMD_PUBKEY_QUERY: HandlePubKeyQuery(session, payload); break;
        case CMD_SECURE_MSG: HandleSecureMessage(session, payload); break;
        case CMD_GROUP_SECURE_MSG: HandleGroupSecureMessage(session, payload); break;
        case CMD_GROUP_KEY_DIST: HandleGroupKeyDist(session, payload); break;
        case CMD_FILE_REQ: HandleFileRequest(session, payload); break;
        case CMD_FILE_CHUNK: HandleFileChunk(session, payload); break;
        case CMD_FILE_DONE: HandleFileDone(session, payload); break;
        case CMD_FILE_RESULT: HandleFileResult(session, payload); break;
        default:
            LogWarn("未知命令字: " + std::to_string(command) + " 来自 " + session->PeerText());
            break;
    }
}

// ---------------------------------------------------------------------------
// 注册：客户端本地生成密钥对，只把公钥与口令摘要送上来
// ---------------------------------------------------------------------------
void ChatServer::HandleRegister(ClientSession* session, const std::string& payload) {
    PacketReader reader(payload.data(), payload.size());
    const std::string nick = Trim(reader.GetStr());
    const uint32_t iterations = reader.GetU32();
    const std::string salt = reader.GetStr();
    const std::string pwdHash = reader.GetStr();
    const std::string pubKey = reader.GetStr();
    if (!reader.Ok()) return;

    if (!ValidNick(nick)) {
        SendAuthAck(session, AUTH_BAD_NICK,
                    "昵称须为 1~31 字节，且只含字母、数字、下划线、点、横线或中文", CMD_REGISTER_ACK);
        return;
    }
    if (salt.size() != kSecSaltSize || pwdHash.size() != kSecPwdHashSize ||
        pubKey.size() != kSecPubKeySize) {
        SendAuthAck(session, AUTH_BAD_NICK, "注册数据字段长度非法", CMD_REGISTER_ACK);
        return;
    }
    if (iterations < 1 || iterations > 10000000) {
        SendAuthAck(session, AUTH_BAD_NICK, "口令派生迭代次数非法", CMD_REGISTER_ACK);
        return;
    }
    // 公钥必须在曲线上，否则后续验签会一直被绕过（无效曲线攻击的入口）
    if (!crypto::Sm2ValidatePublicKey(
            reinterpret_cast<const uint8_t*>(pubKey.data()))) {
        SendAuthAck(session, AUTH_BAD_NICK, "公钥不是合法的 SM2 曲线点", CMD_REGISTER_ACK);
        return;
    }

    UserRecord user;
    user.username = nick;
    user.iterations = iterations;
    user.pwdSalt.assign(salt.begin(), salt.end());
    user.pwdHash.assign(pwdHash.begin(), pwdHash.end());
    user.pubKey.assign(pubKey.begin(), pubKey.end());
    user.createdAt = UnixNowMs();

    std::string error;
    if (!db_.CreateUser(user, error)) {
        SendAuthAck(session, AUTH_USER_EXISTS, "注册失败：" + error, CMD_REGISTER_ACK);
        LogWarn("注册失败(" + nick + "): " + error);
        return;
    }
    SendAuthAck(session, AUTH_OK, "注册成功，请用同一口令登录", CMD_REGISTER_ACK);
    LogInfo("新用户注册: " + nick + "（公钥指纹 " +
            crypto::Sm2PublicKeyFingerprint(reinterpret_cast<const uint8_t*>(pubKey.data())) +
            "）");
}

// ---------------------------------------------------------------------------
// 登录第一步：校验昵称是否存在，下发挑战值
// ---------------------------------------------------------------------------
void ChatServer::HandleLoginRequest(ClientSession* session, const std::string& payload) {
    PacketReader reader(payload.data(), payload.size());
    const std::string nick = Trim(reader.GetStr());
    if (!reader.Ok() || nick.empty()) return;

    if (session->Stage() == AuthStage::kAuthed) {
        SendAuthAck(session, AUTH_ALREADY_ONLINE, "你已经登录过了");
        return;
    }
    if (!ValidNick(nick)) {
        SendAuthAck(session, AUTH_BAD_NICK, "昵称格式非法");
        return;
    }
    if (sessions_.Size() >= static_cast<size_t>(options_.maxClients)) {
        SendAuthAck(session, AUTH_SERVER_FULL, "服务器在线人数已满，请稍后再试");
        return;
    }

    UserRecord user;
    if (!db_.FindUser(nick, user)) {
        // 区分「未注册」与「口令错」是为了让用户能自助注册；代价是暴露昵称是否存在
        // （内部 IM 场景可接受，报告中已如实说明）。这里同样计入失败次数，
        // 让批量枚举昵称也要付出限速代价。
        RecordAuthFailure(session->PeerText());
        SendAuthAck(session, AUTH_NO_SUCH_USER, "该昵称尚未注册，请先注册");
        return;
    }

    // 16 字节随机挑战值，一次一用
    uint8_t nonceBytes[kSecNonceSize];
    if (!crypto::RandomBytes(nonceBytes, sizeof(nonceBytes))) {
        SendAuthAck(session, AUTH_INTERNAL_ERROR, "服务器随机数不可用，请稍后重试");
        return;
    }
    const std::string nonce(reinterpret_cast<const char*>(nonceBytes), sizeof(nonceBytes));
    session->BeginChallenge(nick, nonce, user.pubKey);

    PacketWriter writer;
    writer.PutStr(nonce);
    writer.PutU32(user.iterations);
    writer.PutStr(std::string(user.pwdSalt.begin(), user.pwdSalt.end()));
    session->Send(CMD_CHALLENGE, writer.Data());
    LogInfo("已下发登录挑战: " + nick + "（挑战值不写日志，避免被日志侧信道利用）");
}

// ---------------------------------------------------------------------------
// 登录第二步：校验口令摘要 + SM2 挑战签名（双因素）
// ---------------------------------------------------------------------------
void ChatServer::HandleLoginResponse(ClientSession* session, const std::string& payload) {
    PacketReader reader(payload.data(), payload.size());
    const std::string pwdHash = reader.GetStr();
    const std::string signature = reader.GetStr();
    if (!reader.Ok()) return;

    std::string nick;
    std::string nonce;
    std::vector<uint8_t> pubKey;
    if (!session->TakeChallenge(nick, nonce, pubKey)) {
        SendAuthAck(session, AUTH_INTERNAL_ERROR, "没有待验证的挑战值，请重新发起登录");
        return;
    }

    UserRecord user;
    if (!db_.FindUser(nick, user)) {
        SendAuthAck(session, AUTH_NO_SUCH_USER, "该昵称尚未注册");
        return;
    }
    // 因素一：口令摘要（服务器只存摘要，比对用常量时间，避免时序侧信道）
    const bool pwdOk = (pwdHash.size() == user.pwdHash.size()) &&
                       crypto::ConstantTimeEqual(
                           reinterpret_cast<const uint8_t*>(pwdHash.data()), user.pwdHash.data(),
                           user.pwdHash.size());
    if (!pwdOk) {
        session->ResetAuth();
        RecordAuthFailure(session->PeerText());
        SendAuthAck(session, AUTH_BAD_PASSWORD, "口令错误");
        LogWarn("登录失败（口令错误）: " + nick + " 来自 " + session->PeerText());
        return;
    }
    // 因素二：用私钥对 nonce 签名，证明自己确实持有私钥
    const std::string signedData = SecureLoginData(nick, nonce);
    const bool sigOk =
        (signature.size() == kSecSigSize) &&
        crypto::Sm2Verify(pubKey.data(), reinterpret_cast<const uint8_t*>(signedData.data()),
                          signedData.size(),
                          reinterpret_cast<const uint8_t*>(signature.data()));
    if (!sigOk) {
        session->ResetAuth();
        RecordAuthFailure(session->PeerText());
        SendAuthAck(session, AUTH_BAD_SIGNATURE, "挑战签名验证失败（私钥不匹配）");
        LogWarn("登录失败（签名错误）: " + nick + " 来自 " + session->PeerText());
        return;
    }

    // 认证通过：昵称入表（同名在线视为重复登录）
    session->SetNick(nick);
    if (!sessions_.Add(nick, session)) {
        session->SetNick("");
        session->ResetAuth();
        SendAuthAck(session, AUTH_ALREADY_ONLINE, "该账号已在别处登录");
        return;
    }
    session->MarkAuthed(nick);
    // 注意：这里**故意不清零**该 IP 的失败计数。
    // 清零看起来对用户友好，但攻击者只要持有任意一个自己的账号，
    // 就能"猜 7 次 -> 拿自己账号登录成功一次 -> 计数归零"无限循环，
    // 把 IP 限速完全绕过。计数只在 60 秒时间窗到期后自然失效。
    db_.TouchLastLogin(nick, UnixNowMs());

    SendAuthAck(session, AUTH_OK,
                "登录成功，当前在线 " + std::to_string(sessions_.Size()) + " 人");
    NotifyPresence(nick, 1);
    // 成员变化 -> 群密钥版本递增 -> 广播在线列表（带公钥、epoch 与 holder）
    AdvanceGroupEpoch();
    // 先补发离线密文消息，再刷新界面
    DeliverOfflineMessages(session);
    LogInfo("登录成功: " + nick + " (" + session->PeerText() + ")，当前在线 " +
            std::to_string(sessions_.Size()) + " 人");
}

void ChatServer::HandlePubKeyQuery(ClientSession* session, const std::string& payload) {
    PacketReader reader(payload.data(), payload.size());
    const std::string nick = Trim(reader.GetStr());
    if (!reader.Ok() || nick.empty()) return;

    UserRecord user;
    if (!db_.FindUser(nick, user)) {
        SendNotice(session, "用户 " + nick + " 未注册，无法获取其公钥");
        return;
    }
    PacketWriter writer;
    writer.PutStr(nick);
    writer.PutStr(std::string(user.pubKey.begin(), user.pubKey.end()));
    session->Send(CMD_PUBKEY_ACK, writer.Data());
}

// ---------------------------------------------------------------------------
// 加密单聊：服务器只做「查表 -> 转发或落库」，全程不碰明文
// ---------------------------------------------------------------------------
void ChatServer::HandleSecureMessage(ClientSession* session, const std::string& payload) {
    PacketReader reader(payload.data(), payload.size());
    const std::string to = Trim(reader.GetStr());
    SecureMessage message;
    if (!GetSecureMessage(reader, message) || to.empty()) {
        SendNotice(session, "消息格式非法，已丢弃");
        return;
    }
    if (message.cipher.size() > kMaxCipherSize) {
        SendNotice(session, "消息过长，已丢弃");
        return;
    }

    const std::string from = session->Nick();
    // 服务器不检查密文能否解开（它本来就没有密钥），但要求目标用户存在
    UserRecord targetUser;
    if (!db_.FindUser(to, targetUser)) {
        SendNotice(session, "用户 " + to + " 不存在");
        return;
    }

    PacketWriter out;
    out.PutStr(from);
    PutSecureMessage(out, message);
    const std::string forwardPayload = out.Data();

    ClientSession* target = sessions_.Find(to);  // 读者
    const bool online = (target != nullptr);
    if (online) {
        target->Send(CMD_SECURE_MSG_BC, forwardPayload);
        target->Release();
    }

    // 无论在线与否都把密文存一份：文档要求服务器"接收密文、转发密文、保存密文"。
    // 在线消息标记为已送达（不会重复补发），离线消息留待对方登录后补发。
    StoredMessage stored;
    stored.msgId = message.msgId;  // 参与签名，必须原样保留才能被对方验签
    stored.sender = from;
    stored.receiver = to;
    stored.timestampMs = message.timestamp;
    stored.epoch = message.epoch;
    stored.nonce.assign(message.nonce.begin(), message.nonce.end());
    stored.encKey.assign(message.encKey.begin(), message.encKey.end());
    stored.cipher.assign(message.cipher.begin(), message.cipher.end());
    stored.signature.assign(message.signature.begin(), message.signature.end());
    stored.digest.assign(message.digest.begin(), message.digest.end());
    stored.delivered = online;
    if (!db_.StoreMessage(stored)) {
        SendNotice(session, "服务器存储消息失败（不影响已转发的内容）");
    }
    if (!online) {
        SendNotice(session, "用户 " + to + " 不在线，消息已加密暂存，待其上线后补发");
    }

    // 服务器作为"诚实但好奇"的中继，恰好知道通信关系（这一点在报告中如实说明）
    db_.TouchContact(from, to, message.timestamp);
    db_.TouchContact(to, from, message.timestamp);
    LogInfo("密文消息 " + from + " -> " + to + "（" + std::to_string(message.cipher.size()) +
            " 字节密文，服务器无法解密）");
}

// ---------------------------------------------------------------------------
// 加密群聊：用群密钥加密，服务器把它广播给所有人（服务器同样解不开）
// ---------------------------------------------------------------------------
void ChatServer::HandleGroupSecureMessage(ClientSession* session, const std::string& payload) {
    PacketReader reader(payload.data(), payload.size());
    SecureMessage message;
    if (!GetSecureMessage(reader, message)) {
        SendNotice(session, "群消息格式非法，已丢弃");
        return;
    }
    if (message.cipher.size() > kMaxCipherSize) {
        SendNotice(session, "群消息过长，已丢弃");
        return;
    }

    const std::string from = session->Nick();
    PacketWriter out;
    out.PutStr(from);
    PutSecureMessage(out, message);
    // 一次提交、多目标投递：广播方只负责入队，不会被慢客户端阻塞
    BroadcastPacket(CMD_GROUP_SECURE_MSG_BC, out.Data());

    StoredMessage stored;
    stored.msgId = message.msgId;
    stored.sender = from;
    stored.receiver = kGroupTag;
    stored.timestampMs = message.timestamp;
    stored.epoch = message.epoch;
    stored.nonce.assign(message.nonce.begin(), message.nonce.end());
    stored.cipher.assign(message.cipher.begin(), message.cipher.end());
    stored.signature.assign(message.signature.begin(), message.signature.end());
    stored.digest.assign(message.digest.begin(), message.digest.end());
    stored.delivered = true;  // 群消息不补发（旧 epoch 密钥已轮换，补发也解不开）
    db_.StoreMessage(stored);
}

// ---------------------------------------------------------------------------
// 群密钥包裹分发：只有当前 holder 能发，服务器逐个转给对应成员
// ---------------------------------------------------------------------------
void ChatServer::HandleGroupKeyDist(ClientSession* session, const std::string& payload) {
    PacketReader reader(payload.data(), payload.size());
    const uint32_t epoch = reader.GetU32();
    const uint16_t count = reader.GetU16();
    if (!reader.Ok() || count == 0 || count > 512) return;

    const std::string from = session->Nick();
    // 只有被服务端认定的 holder 才有权分发群密钥，否则任何人都能"重新分配"密钥
    const std::string holder = GroupHolder();
    if (holder.empty() || from != holder) {
        SendNotice(session, "你不是当前群密钥持有者，无权分发群密钥");
        LogWarn("拒绝非法群密钥分发: " + from + "（当前 holder=" + holder + "）");
        return;
    }

    size_t forwarded = 0;
    for (uint16_t i = 0; i < count; ++i) {
        const std::string to = reader.GetStr();
        const std::string encKey = reader.GetStr();
        if (!reader.Ok()) return;
        if (to.empty() || encKey.empty() || encKey.size() > 512) continue;

        ClientSession* target = sessions_.Find(to);
        if (target == nullptr) continue;  // 成员刚好掉线，跳过即可
        PacketWriter out;
        out.PutStr(from);
        out.PutU32(epoch);
        out.PutStr(encKey);
        target->Send(CMD_GROUP_KEY_FWD, out.Data());
        target->Release();
        ++forwarded;
    }
    LogInfo("已转发群密钥包裹 epoch=" + std::to_string(epoch) + "，持有者 " + from + "，共 " +
            std::to_string(forwarded) + "/" + std::to_string(count) + " 个成员");
}

void ChatServer::HandleUserList(ClientSession* session) { SendUserList(session); }

// ---------------------------------------------------------------------------
// 加密文件传输：请求里带 SM2 包裹的文件密钥与整文件 SM3
// ---------------------------------------------------------------------------
void ChatServer::HandleFileRequest(ClientSession* session, const std::string& payload) {
    PacketReader reader(payload.data(), payload.size());
    const std::string to = Trim(reader.GetStr());
    const uint32_t fileId = reader.GetU32();
    const std::string fileName = reader.GetStr();
    const uint64_t fileSize = reader.GetU64();
    const uint32_t chunkSize = reader.GetU32();
    const std::string encKey = reader.GetStr();
    const std::string fileHash = reader.GetStr();
    if (!reader.Ok() || to.empty() || chunkSize == 0) return;
    if (fileName.empty() || fileName.size() > 255) {
        SendNotice(session, "文件名为空或过长（上限 255 字节）");
        return;
    }
    if (chunkSize > kFileChunkSize) {
        SendNotice(session, "文件分块大小超出上限");
        return;
    }
    if (encKey.empty() || fileHash.size() != kSecDigestSize) {
        SendNotice(session, "文件传输请求缺少加密参数，已拒绝（本系统不接受明文文件）");
        return;
    }

    const std::string from = session->Nick();
    ClientSession* target = sessions_.Find(to);
    if (target == nullptr) {
        PacketWriter writer;
        writer.PutStr(from);  // 这条结果发给谁
        writer.PutU32(fileId);
        writer.PutU8(FILE_TARGET_OFFLINE);
        writer.PutStr("用户 " + to + " 不在线，无法接收文件");
        session->Send(CMD_FILE_RESULT, writer.Data());
        return;
    }

    const uint32_t totalChunks =
        static_cast<uint32_t>((fileSize + chunkSize - 1) / static_cast<uint64_t>(chunkSize));
    PutFileRelay(from, fileId, to, totalChunks);

    PacketWriter writer;
    writer.PutStr(from);
    writer.PutU32(fileId);
    writer.PutStr(fileName);
    writer.PutU64(fileSize);
    writer.PutU32(chunkSize);
    writer.PutStr(encKey);
    writer.PutStr(fileHash);
    target->Send(CMD_FILE_REQ, writer.Data());
    target->Release();
    LogInfo(from + " 向 " + to + " 发送加密文件 " + fileName + "（" + std::to_string(fileSize) +
            " 字节，" + std::to_string(totalChunks) + " 块，服务器只转发密文块）");
}

void ChatServer::HandleFileChunk(ClientSession* session, const std::string& payload) {
    PacketReader reader(payload.data(), payload.size());
    const uint32_t fileId = reader.GetU32();
    const uint32_t chunkIndex = reader.GetU32();
    const uint32_t nBytes = reader.GetU32();
    if (!reader.Ok() || nBytes > kFileChunkSize) return;
    std::vector<char> data(nBytes);
    if (nBytes > 0 && !reader.GetBytes(data.data(), nBytes)) return;

    std::string to;
    if (!FindFileRelay(session->Nick(), fileId, to)) {
        // 没有对应的传输登记（可能是过期块），静默丢弃
        return;
    }
    ClientSession* target = sessions_.Find(to);
    if (target == nullptr) return;

    PacketWriter writer;
    writer.PutU32(fileId);
    writer.PutU32(chunkIndex);
    writer.PutU32(nBytes);
    if (nBytes > 0) writer.PutBytes(data.data(), nBytes);
    const std::string packetPayload = writer.Data();

    // 背压：目标会话的发送队列按字节限流。队列满时短暂等待重试，
    // 让发送方的 TCP 窗口自然收紧，而不是把几十 MB 文件块全灌进服务器内存。
    bool delivered = false;
    for (int attempt = 0; attempt < 300; ++attempt) {
        if (target->Send(CMD_FILE_CHUNK, packetPayload)) {
            delivered = true;
            break;
        }
        if (target->Closing()) break;
        Sleep(10);
    }
    target->Release();

    if (!delivered) {
        LogWarn("文件块转发失败（接收方队列长期拥塞），丢弃第 " + std::to_string(chunkIndex) +
                " 块");
    }
}

void ChatServer::HandleFileDone(ClientSession* session, const std::string& payload) {
    PacketReader reader(payload.data(), payload.size());
    const uint32_t fileId = reader.GetU32();
    const uint32_t totalChunks = reader.GetU32();
    if (!reader.Ok()) return;

    std::string to;
    uint32_t expectChunks = 0;
    if (!TakeFileRelay(session->Nick(), fileId, &expectChunks, to)) return;

    ClientSession* target = sessions_.Find(to);
    if (target == nullptr) return;
    PacketWriter writer;
    writer.PutU32(fileId);
    writer.PutU32(totalChunks > 0 ? totalChunks : expectChunks);
    target->Send(CMD_FILE_DONE, writer.Data());
    target->Release();
}

void ChatServer::HandleFileResult(ClientSession* session, const std::string& payload) {
    PacketReader reader(payload.data(), payload.size());
    const std::string to = Trim(reader.GetStr());
    const uint32_t fileId = reader.GetU32();
    const uint8_t ok = reader.GetU8();
    const std::string text = reader.GetStr();
    if (!reader.Ok() || to.empty()) return;

    ClientSession* target = sessions_.Find(to);
    if (target == nullptr) return;
    PacketWriter writer;
    writer.PutStr(to);
    writer.PutU32(fileId);
    writer.PutU8(ok);
    writer.PutStr(text);
    target->Send(CMD_FILE_RESULT, writer.Data());
    target->Release();
}

// ---------------------------------------------------------------------------
// 群状态维护
// ---------------------------------------------------------------------------
void ChatServer::AdvanceGroupEpoch() {
    // 每次成员变动都递增版本号：新密钥与旧密钥无关，离开的人拿不到新密钥，
    // 新加入的人也解不开旧消息（前向/后向隔离）。
    std::string holder;
    {
        std::vector<std::string> nicks = sessions_.Nicks();
        std::sort(nicks.begin(), nicks.end());
        if (!nicks.empty()) holder = nicks.front();

        AcquireSRWLockExclusive(&groupLock_);
        ++groupEpoch_;
        groupHolder_ = holder;
        ReleaseSRWLockExclusive(&groupLock_);
    }
    LogInfo("群密钥版本推进到 epoch=" + std::to_string(GroupEpoch()) + "，持有者=" +
            (holder.empty() ? std::string("(无)") : holder));
    BroadcastUserList();
}

void ChatServer::OnSessionClosed(ClientSession* session) {
    const std::string nick = session->Nick();
    if (nick.empty()) return;  // 未登录的连接直接消失，无需广播
    if (sessions_.Remove(nick)) {
        LogInfo("会话离开: " + nick + "，当前在线 " + std::to_string(sessions_.Size()) + " 人");
        NotifyPresence(nick, 2);
        AdvanceGroupEpoch();
    }
}

// ---------------------------------------------------------------------------
// 广播与应答
// ---------------------------------------------------------------------------
void ChatServer::BroadcastPacket(uint16_t command, const std::string& payload,
                                 ClientSession* except) {
    std::vector<ClientSession*> targets = sessions_.Snapshot();
    for (ClientSession* s : targets) {
        if (s != except && s->LoggedIn()) {
            s->Send(command, payload);
        }
        s->Release();
    }
}

void ChatServer::BroadcastUserList() {
    std::vector<ClientSession*> targets = sessions_.Snapshot();
    if (targets.empty()) return;

    // 在线列表对所有会话都相同：只构造一次，多人复用同一份字节
    // 格式：[u32 epoch][str holder][u16 count]{[str nick][str pubKey]}...
    PacketWriter writer;
    writer.PutU32(GroupEpoch());
    writer.PutStr(GroupHolder());
    const std::vector<std::string> nicks = sessions_.Nicks();
    writer.PutU16(static_cast<uint16_t>(nicks.size()));
    for (const std::string& nick : nicks) {
        writer.PutStr(nick);
        UserRecord record;
        if (db_.FindUser(nick, record)) {
            writer.PutStr(std::string(record.pubKey.begin(), record.pubKey.end()));
        } else {
            writer.PutStr(std::string());  // 理论上不会发生：在线用户必然已注册
        }
    }
    const std::string payload = writer.Data();

    for (ClientSession* s : targets) {
        if (s->LoggedIn()) s->Send(CMD_USER_LIST_ACK, payload);
        s->Release();
    }
}

void ChatServer::BroadcastNotice(const std::string& text) {
    PacketWriter writer;
    writer.PutStr(text);
    BroadcastPacket(CMD_SYSTEM_NOTICE, writer.Data());
}

void ChatServer::NotifyPresence(const std::string& nick, uint8_t event) {
    PacketWriter writer;
    writer.PutU8(event);
    writer.PutStr(nick);
    BroadcastPacket(CMD_LOGIN_NOTIFY, writer.Data());
}

void ChatServer::SendAuthAck(ClientSession* session, uint8_t result, const std::string& text,
                             uint16_t command) {
    PacketWriter writer;
    writer.PutU8(result);
    writer.PutStr(text);
    session->Send(command, writer.Data());
}

void ChatServer::SendNotice(ClientSession* session, const std::string& text) {
    PacketWriter writer;
    writer.PutStr(text);
    session->Send(CMD_SYSTEM_NOTICE, writer.Data());
}

void ChatServer::SendUserList(ClientSession* session) {
    PacketWriter writer;
    writer.PutU32(GroupEpoch());
    writer.PutStr(GroupHolder());
    const std::vector<std::string> nicks = sessions_.Nicks();
    writer.PutU16(static_cast<uint16_t>(nicks.size()));
    for (const std::string& nick : nicks) {
        writer.PutStr(nick);
        UserRecord record;
        if (db_.FindUser(nick, record)) {
            writer.PutStr(std::string(record.pubKey.begin(), record.pubKey.end()));
        } else {
            writer.PutStr(std::string());
        }
    }
    session->Send(CMD_USER_LIST_ACK, writer.Data());
}

// ---------------------------------------------------------------------------
// 离线消息补发：把库里的密文原样推给客户端，服务器依然看不到内容
// ---------------------------------------------------------------------------
void ChatServer::DeliverOfflineMessages(ClientSession* session) {
    const std::string nick = session->Nick();
    std::vector<StoredMessage> pending;
    if (!db_.LoadUndelivered(nick, pending, kMaxOfflineBatch) || pending.empty()) {
        return;
    }

    // 先告知条数，界面上可以显示「有 N 条离线消息」
    {
        PacketWriter writer;
        writer.PutU16(static_cast<uint16_t>(pending.size()));
        session->Send(CMD_OFFLINE_COUNT, writer.Data());
    }

    for (const StoredMessage& stored : pending) {
        SecureMessage message;
        message.msgId = stored.msgId;  // 保留原始编号，否则对方验签会失败
        message.timestamp = stored.timestampMs;
        message.epoch = stored.epoch;
        message.nonce.assign(stored.nonce.begin(), stored.nonce.end());
        message.encKey.assign(stored.encKey.begin(), stored.encKey.end());
        message.cipher.assign(stored.cipher.begin(), stored.cipher.end());
        message.signature.assign(stored.signature.begin(), stored.signature.end());
        message.digest.assign(stored.digest.begin(), stored.digest.end());

        PacketWriter writer;
        writer.PutStr(stored.sender);
        PutSecureMessage(writer, message);
        session->Send(CMD_SECURE_MSG_BC, writer.Data());
    }
    db_.MarkDelivered(nick);
    LogInfo("向 " + nick + " 补发离线密文消息 " + std::to_string(pending.size()) + " 条");
}

// ---------------------------------------------------------------------------
// 文件转发登记表
// ---------------------------------------------------------------------------
namespace {
std::string RelayKey(const std::string& from, uint32_t fileId) {
    return from + "#" + std::to_string(fileId);
}
}  // namespace

void ChatServer::PutFileRelay(const std::string& from, uint32_t fileId, const std::string& to,
                              uint32_t totalChunks) {
    AcquireSRWLockExclusive(&relayLock_);
    FileRelayInfo info;
    info.toNick = to;
    info.totalChunks = totalChunks;
    fileRelays_[RelayKey(from, fileId)] = info;
    ReleaseSRWLockExclusive(&relayLock_);
}

bool ChatServer::FindFileRelay(const std::string& from, uint32_t fileId, std::string& to) const {
    AcquireSRWLockShared(&relayLock_);
    const auto it = fileRelays_.find(RelayKey(from, fileId));
    const bool found = it != fileRelays_.end();
    if (found) to = it->second.toNick;
    ReleaseSRWLockShared(&relayLock_);
    return found;
}

bool ChatServer::TakeFileRelay(const std::string& from, uint32_t fileId, uint32_t* totalChunks,
                               std::string& to) {
    AcquireSRWLockExclusive(&relayLock_);
    const auto it = fileRelays_.find(RelayKey(from, fileId));
    const bool found = it != fileRelays_.end();
    if (found) {
        to = it->second.toNick;
        if (totalChunks != nullptr) *totalChunks = it->second.totalChunks;
        fileRelays_.erase(it);
    }
    ReleaseSRWLockExclusive(&relayLock_);
    return found;
}

}  // namespace pegion
