// SecureClient.cpp —— 客户端安全层实现
#include "client/SecureClient.h"

#include <algorithm>
#include <cstring>

#include "common/Logger.h"
#include "common/Text.h"
#include "crypto/CryptoUtil.h"
#include "crypto/Sm2.h"
#include "crypto/Sm3.h"
#include "crypto/Sm4.h"

namespace pegion {
namespace {

using namespace pegion::crypto;

constexpr const char* kGroupPeer = "#group";

std::vector<uint8_t> ToVec(const std::string& s) {
    return std::vector<uint8_t>(s.begin(), s.end());
}

std::string ToStr(const std::vector<uint8_t>& v) {
    return std::string(v.begin(), v.end());
}

}  // namespace

SecureClient::SecureClient() : replay_(kReplayWindowSeconds) {
    InitializeSRWLock(&credLock_);
    InitializeSRWLock(&peerLock_);
    InitializeSRWLock(&envelopeLock_);
}

SecureClient::~SecureClient() { Stop(); }

bool SecureClient::Start(const std::string& host, int port, const Callbacks& callbacks,
                         std::string& error) {
    callbacks_ = callbacks;

    ChatClient::Callbacks net;
    net.onPacket = [this](uint16_t command, const std::string& payload) {
        OnPacket(command, payload);
    };
    net.onNotice = [this](const std::string& text) {
        if (callbacks_.onNotice) callbacks_.onNotice(text);
    };
    net.onDisconnected = [this]() {
        loggedIn_.store(false);
        if (callbacks_.onDisconnected) callbacks_.onDisconnected();
    };
    net.onFileProgress = [this](const FileProgress& progress) {
        if (callbacks_.onFileProgress) callbacks_.onFileProgress(progress);
    };
    // 文件密钥解包：用本机私钥解开对方送来的 SM2 包裹
    net.unwrapFileKey = [this](const std::string& from, const std::string& encKey,
                               std::vector<uint8_t>& fileKey) -> bool {
        (void)from;
        AcquireSRWLockShared(&credLock_);
        const bool hasKey = cred_.Valid();
        std::vector<uint8_t> priv = cred_.privKey;
        ReleaseSRWLockShared(&credLock_);
        if (!hasKey || priv.size() != kSm2PrivKeySize) return false;
        std::vector<uint8_t> plain;
        const bool ok = Sm2Decrypt(priv.data(), reinterpret_cast<const uint8_t*>(encKey.data()),
                                   encKey.size(), plain) &&
                        plain.size() == kSm4KeySize;
        SecureZero(priv.data(), priv.size());
        if (!ok) return false;
        fileKey = plain;
        SecureZero(plain.data(), plain.size());
        return true;
    };

    if (!client_.Connect(host, port, net, error)) return false;
    pendingConnect_ = true;

    // 心跳：SecureClient 自己负责，界面层不需要关心（服务端 45 秒无报文就踢人）
    // 与 ChatClient::Connect 同理：旧的心跳线程必须先 join，否则赋值时 terminate。
    heartbeatStop_.store(true);
    if (heartbeatThread_.joinable()) heartbeatThread_.join();
    heartbeatStop_.store(false);
    heartbeatThread_ = std::thread([this]() {
        while (!heartbeatStop_.load()) {
            for (int i = 0; i < 150 && !heartbeatStop_.load(); ++i) Sleep(100);
            if (heartbeatStop_.load()) break;
            if (client_.Connected()) client_.Send(CMD_PING, std::string());
        }
    });
    return true;
}

void SecureClient::Stop() {
    heartbeatStop_.store(true);
    if (heartbeatThread_.joinable()) heartbeatThread_.join();
    client_.Close();
    history_.Close();
    group_.Reset();
    replay_.Reset();
    AcquireSRWLockExclusive(&credLock_);
    cred_.ClearSecrets();
    cred_ = UserCredential();
    ReleaseSRWLockExclusive(&credLock_);
    AcquireSRWLockExclusive(&peerLock_);
    peers_.clear();
    online_.clear();
    holder_.clear();
    pendingTexts_.clear();
    pendingKeyForwards_.clear();
    ReleaseSRWLockExclusive(&peerLock_);
    loggedIn_.store(false);
}

// ---------------------------------------------------------------------------
// 注册 / 登录
// ---------------------------------------------------------------------------
bool SecureClient::Register(const std::string& nick, const std::string& password,
                            std::string& error) {
    if (!client_.Connected()) {
        error = "尚未连接服务器";
        return false;
    }
    if (nick.empty()) {
        error = "昵称不能为空";
        return false;
    }
    if (password.size() < 6) {
        error = "口令至少 6 位（它同时用于保护本地私钥文件）";
        return false;
    }

    UserCredential cred;
    cred.nick = nick;
    cred.iterations = kDefaultPwdIterations;
    cred.pwdSalt.resize(kSecSaltSize);
    if (!RandomBytes(cred.pwdSalt.data(), cred.pwdSalt.size())) {
        error = "本机随机数不可用，无法生成密钥";
        return false;
    }

    Sm2KeyPair keyPair;
    if (!Sm2GenerateKeyPair(keyPair)) {
        error = "SM2 密钥生成失败";
        return false;
    }
    cred.pubKey.assign(keyPair.pub, keyPair.pub + kSecPubKeySize);
    cred.privKey.assign(keyPair.priv, keyPair.priv + kSm2PrivKeySize);
    cred.pwdHash = DerivePasswordHash(password, cred.pwdSalt, cred.iterations);

    // 私钥先落盘（用口令派生密钥加密），避免"注册成功但私钥丢了"
    const std::wstring path = KeyFilePath(nick);
    std::string saveError;
    if (!SaveKeyFile(path, cred, password, saveError)) {
        error = "保存本地私钥失败：" + saveError;
        SecureZero(keyPair.priv, sizeof(keyPair.priv));
        return false;
    }
    SecureZero(keyPair.priv, sizeof(keyPair.priv));

    PacketWriter writer;
    writer.PutStr(nick);
    writer.PutU32(cred.iterations);
    writer.PutStr(ToStr(cred.pwdSalt));
    writer.PutStr(ToStr(cred.pwdHash));
    writer.PutStr(ToStr(cred.pubKey));
    const bool sent = client_.Send(CMD_REGISTER, writer.Data());
    SecureZero(cred.privKey.data(), cred.privKey.size());
    if (!sent) {
        error = "注册请求发送失败（连接可能已断开）";
        return false;
    }
    return true;
}

bool SecureClient::Login(const std::string& nick, const std::string& password,
                         std::string& error) {
    if (!client_.Connected()) {
        error = "尚未连接服务器";
        return false;
    }
    UserCredential cred;
    std::string loadError;
    if (!LoadKeyFile(KeyFilePath(nick), password, cred, loadError)) {
        error = loadError;
        return false;
    }
    {
        AcquireSRWLockExclusive(&credLock_);
        cred_ = cred;
        ReleaseSRWLockExclusive(&credLock_);
    }
    SecureZero(cred.privKey.data(), cred.privKey.size());

    PacketWriter writer;
    writer.PutStr(nick);
    if (!client_.Send(CMD_LOGIN, writer.Data())) {
        error = "登录请求发送失败（连接可能已断开）";
        return false;
    }
    return true;
}

void SecureClient::Logout() {
    loggedIn_.store(false);
    history_.Close();
    AcquireSRWLockExclusive(&credLock_);
    cred_.ClearSecrets();
    cred_ = UserCredential();
    ReleaseSRWLockExclusive(&credLock_);
}

// ---------------------------------------------------------------------------
// 报文分发
// ---------------------------------------------------------------------------
void SecureClient::OnPacket(uint16_t command, const std::string& payload) {
    switch (command) {
        case CMD_CHALLENGE: HandleChallenge(payload); break;
        case CMD_REGISTER_ACK: HandleRegisterAck(payload); break;
        case CMD_LOGIN_ACK: HandleAuthAck(payload); break;
        case CMD_USER_LIST_ACK: HandleUserList(payload); break;
        case CMD_GROUP_KEY_FWD: HandleGroupKeyForward(payload); break;
        case CMD_SECURE_MSG_BC: HandleSecureMessage(payload); break;
        case CMD_GROUP_SECURE_MSG_BC: HandleGroupSecureMessage(payload); break;
        case CMD_PUBKEY_ACK: HandlePubKeyAck(payload); break;
        case CMD_SYSTEM_NOTICE: {
            PacketReader reader(payload.data(), payload.size());
            const std::string text = reader.GetStr();
            if (reader.Ok() && callbacks_.onNotice) callbacks_.onNotice(text);
            break;
        }
        case CMD_OFFLINE_COUNT: {
            PacketReader reader(payload.data(), payload.size());
            const uint16_t count = reader.GetU16();
            if (reader.Ok() && callbacks_.onOfflineCount) callbacks_.onOfflineCount(count);
            break;
        }
        case CMD_LOGIN_NOTIFY: break;  // 成员变化已通过 USER_LIST_ACK 全量下发
        default: break;
    }
}

void SecureClient::HandleChallenge(const std::string& payload) {
    PacketReader reader(payload.data(), payload.size());
    const std::string nonce = reader.GetStr();
    reader.GetU32();  // iterations：客户端本地文件里已有，这里仅作参考
    reader.GetStr();  // salt：同上
    if (!reader.Ok() || nonce.empty()) return;

    std::string nick;
    std::vector<uint8_t> priv;
    std::vector<uint8_t> pub;
    std::vector<uint8_t> pwdHash;
    {
        AcquireSRWLockShared(&credLock_);
        nick = cred_.nick;
        priv = cred_.privKey;
        pub = cred_.pubKey;
        pwdHash = cred_.pwdHash;
        ReleaseSRWLockShared(&credLock_);
    }
    if (nick.empty() || priv.size() != kSm2PrivKeySize || pub.size() != kSecPubKeySize) {
        if (callbacks_.onAuthResult) callbacks_.onAuthResult(AUTH_INTERNAL_ERROR, "本地私钥未就绪");
        return;
    }

    // 对挑战值签名：证明自己此刻确实持有私钥
    const std::string signedData = SecureLoginData(nick, nonce);
    uint8_t signature[kSecSigSize] = {0};
    const bool signed_ok =
        Sm2Sign(priv.data(), pub.data(), reinterpret_cast<const uint8_t*>(signedData.data()),
                signedData.size(), signature);
    SecureZero(priv.data(), priv.size());
    if (!signed_ok) {
        if (callbacks_.onAuthResult) callbacks_.onAuthResult(AUTH_INTERNAL_ERROR, "签名失败");
        return;
    }

    PacketWriter writer;
    writer.PutStr(ToStr(pwdHash));
    writer.PutStr(std::string(reinterpret_cast<const char*>(signature), sizeof(signature)));
    client_.Send(CMD_LOGIN_RESPONSE, writer.Data());
}

void SecureClient::HandleRegisterAck(const std::string& payload) {
    PacketReader reader(payload.data(), payload.size());
    const uint8_t result = reader.GetU8();
    const std::string text = reader.GetStr();
    if (!reader.Ok()) return;

    // 注册成功只意味着"服务器里多了个账号、本机多了个私钥文件"，
    // 会话依然是匿名状态 —— 这里绝不能置 loggedIn_、也不能开历史库
    // （开发中这里曾与登录应答混用，导致"注册后显示已登录但实际没上线"）。
    if (result == AUTH_OK) {
        LogInfo("注册成功，等待用户发起登录: " + text);
    } else {
        LogWarn("注册失败: " + text);
    }
    if (callbacks_.onRegisterResult) callbacks_.onRegisterResult(result, text);
}

void SecureClient::HandleAuthAck(const std::string& payload) {
    PacketReader reader(payload.data(), payload.size());
    const uint8_t result = reader.GetU8();
    const std::string text = reader.GetStr();
    if (!reader.Ok()) return;

    if (result == AUTH_OK) {
        loggedIn_.store(true);
        // 登录成功后才打开本地历史库。这里必须确认凭据已经就绪：
        // 历史库密钥来自私钥文件（随机生成、随文件加密保存），
        // 若 cred_ 还没加载好，拿到的就是空密钥，开库会失败。
        const std::vector<uint8_t> storageKey = StorageKeyForHistory();
        if (storageKey.size() == kSm4KeySize) {
            std::string error;
            if (!history_.Open(WideToUtf8(HistoryPath()), storageKey, error)) {
                if (callbacks_.onNotice) {
                    callbacks_.onNotice("本地历史库打开失败：" + error + "（不影响聊天）");
                }
            }
        } else if (callbacks_.onNotice) {
            callbacks_.onNotice("本地凭据未就绪，历史库暂不可用（不影响聊天）");
        }
    }
    if (callbacks_.onAuthResult) callbacks_.onAuthResult(result, text);
}

void SecureClient::HandleUserList(const std::string& payload) {
    PacketReader reader(payload.data(), payload.size());
    const uint32_t epoch = reader.GetU32();
    const std::string holder = reader.GetStr();
    const uint16_t count = reader.GetU16();
    if (!reader.Ok()) return;

    std::vector<PeerInfo> peers;
    peers.reserve(count);
    for (uint16_t i = 0; i < count; ++i) {
        PeerInfo info;
        info.nick = reader.GetStr();
        const std::string pub = reader.GetStr();
        info.pubKey = ToVec(pub);
        if (!reader.Ok()) return;
        peers.push_back(std::move(info));
    }

    {
        AcquireSRWLockExclusive(&peerLock_);
        // 公钥缓存只增不减：用户下线后仍能给他发消息（消息会被服务器暂存）
        for (const PeerInfo& info : peers) {
            bool found = false;
            for (PeerInfo& cached : peers_) {
                if (cached.nick == info.nick) {
                    cached.pubKey = info.pubKey;
                    found = true;
                    break;
                }
            }
            if (!found) peers_.push_back(info);
        }
        online_.clear();
        for (const PeerInfo& info : peers) online_.push_back(info.nick);
        holder_ = holder;
        ReleaseSRWLockExclusive(&peerLock_);
    }
    epoch_.store(epoch);
    group_.UpdateGroupState(epoch, holder);
    LogInfo("在线列表更新：epoch=" + std::to_string(epoch) + "，成员 " +
            std::to_string(peers.size()) + " 人");

    // 先把"在线列表到达前就收到"的密钥包裹按现在的 holder 校验处理掉
    {
        std::vector<PendingKeyForward> pending;
        {
            AcquireSRWLockExclusive(&peerLock_);
            pending.swap(pendingKeyForwards_);
            ReleaseSRWLockExclusive(&peerLock_);
        }
        for (const PendingKeyForward& item : pending) {
            const std::string current = GroupHolder();
            if (current.empty() || item.from != current) {
                LogWarn("暂存的群密钥包裹来源不可信，丢弃：from=" + item.from +
                        " holder=" + current);
                if (callbacks_.onSecurityEvent) {
                    callbacks_.onSecurityEvent(
                        {item.from, "群密钥包裹来源不是当前持有者，已丢弃"});
                }
                continue;
            }
            UserCredential cred;
            {
                AcquireSRWLockShared(&credLock_);
                cred = cred_;
                ReleaseSRWLockShared(&credLock_);
            }
            const bool ok = group_.AcceptWrappedKey(item.epoch, ToVec(item.encKey), cred);
            SecureZero(cred.privKey.data(), cred.privKey.size());
            if (ok && callbacks_.onNotice) {
                callbacks_.onNotice("已从 " + item.from + " 收到群密钥（epoch=" +
                                    std::to_string(item.epoch) + "）");
            }
        }
    }

    // 自己成为持有者时立刻分发本轮的群密钥
    MaybeDistributeGroupKey();
    // 有新上线的人：把等待公钥的待发消息补发出去
    for (const PeerInfo& info : peers) FlushPending(info.nick);

    if (callbacks_.onUserList) callbacks_.onUserList(peers, epoch, holder);
}

void SecureClient::HandleGroupKeyForward(const std::string& payload) {
    PacketReader reader(payload.data(), payload.size());
    const std::string from = reader.GetStr();
    const uint32_t epoch = reader.GetU32();
    const std::string encKey = reader.GetStr();
    if (!reader.Ok()) return;

    // 只接受「当前 epoch 的 holder」发来的密钥包裹：
    // 否则任意成员都能给其他人塞一把自己知道的密钥，把群聊拆成两半。
    {
        std::string holder;
        AcquireSRWLockExclusive(&peerLock_);
        holder = holder_;
        if (holder.empty()) {
            // 在线列表还没到，无法判断来源是否可信 —— 先缓存，别丢。
            // 上限按"已知成员数 + 余量"算，既能容纳一次完整分发（一人一份包裹），
            // 又不给恶意对端刷爆队列的机会。
            const size_t cap = peers_.size() + 16;
            if (pendingKeyForwards_.size() < cap) {
                pendingKeyForwards_.push_back(PendingKeyForward{from, epoch, encKey});
                LogInfo("在线列表尚未到达，暂存来自 " + from + " 的群密钥包裹（epoch=" +
                        std::to_string(epoch) + "）");
            } else {
                LogWarn("暂存的群密钥包裹已达上限（" + std::to_string(cap) + "），丢弃来自 " +
                        from + " 的包裹");
            }
            ReleaseSRWLockExclusive(&peerLock_);
            return;
        }
        ReleaseSRWLockExclusive(&peerLock_);
        if (from != holder) {
            LogWarn("拒绝非持有者发来的群密钥包裹：from=" + from + " holder=" + holder);
            if (callbacks_.onSecurityEvent) {
                callbacks_.onSecurityEvent(
                    {from, "群密钥包裹来源不是当前持有者（" + holder + "），已拒绝"});
            }
            return;
        }
    }

    UserCredential cred;
    {
        AcquireSRWLockShared(&credLock_);
        cred = cred_;
        ReleaseSRWLockShared(&credLock_);
    }
    const bool ok = group_.AcceptWrappedKey(epoch, ToVec(encKey), cred);
    SecureZero(cred.privKey.data(), cred.privKey.size());
    if (ok) {
        if (callbacks_.onNotice) {
            callbacks_.onNotice("已从 " + from + " 收到群密钥（epoch=" + std::to_string(epoch) +
                                "），群聊已就绪");
        }
    } else if (callbacks_.onSecurityEvent) {
        callbacks_.onSecurityEvent({from, "群密钥包裹无法解开（可能是发给别人的）"});
    }
}

void SecureClient::HandlePubKeyAck(const std::string& payload) {
    PacketReader reader(payload.data(), payload.size());
    const std::string nick = reader.GetStr();
    const std::string pub = reader.GetStr();
    if (!reader.Ok() || nick.empty()) return;

    {
        AcquireSRWLockExclusive(&peerLock_);
        bool replaced = false;
        for (PeerInfo& info : peers_) {
            if (info.nick == nick) {
                info.pubKey = ToVec(pub);
                replaced = true;
                break;
            }
        }
        if (!replaced) peers_.push_back(PeerInfo{nick, ToVec(pub)});
        ReleaseSRWLockExclusive(&peerLock_);
    }
    FlushPending(nick);
}

// ---------------------------------------------------------------------------
// 群密钥分发
// ---------------------------------------------------------------------------
void SecureClient::MaybeDistributeGroupKey() {
    if (!loggedIn_.load()) return;

    std::string myNick;
    {
        AcquireSRWLockShared(&credLock_);
        myNick = cred_.nick;
        ReleaseSRWLockShared(&credLock_);
    }
    if (myNick.empty()) return;

    std::string holder;
    std::map<std::string, std::vector<uint8_t>> members;
    {
        AcquireSRWLockShared(&peerLock_);
        holder = holder_;
        // 群密钥只分发给"此刻在线"的成员：离线成员的包裹发过去也没人接，
        // 而且会让 epoch 与实际可达集合不一致。
        for (const std::string& nick : online_) {
            for (const PeerInfo& info : peers_) {
                if (info.nick == nick && info.pubKey.size() == kSecPubKeySize) {
                    members[nick] = info.pubKey;
                    break;
                }
            }
        }
        ReleaseSRWLockShared(&peerLock_);
    }
    const uint32_t epoch = epoch_.load();
    // 只有持有者负责分发；且必须包含自己，否则自己也拿不到密钥
    // 非持有者、没有成员、或本轮已分发过：都直接返回
    if (holder != myNick || members.empty()) return;
    if (members.find(myNick) == members.end()) return;
    if (group_.HasKey(epoch)) return;

    std::vector<std::pair<std::string, std::vector<uint8_t>>> wrapped;
    if (!group_.CreateGroupKey(epoch, members, wrapped)) {
        if (callbacks_.onNotice) callbacks_.onNotice("生成群密钥失败，群聊暂不可用");
        return;
    }

    PacketWriter writer;
    writer.PutU32(epoch);
    writer.PutU16(static_cast<uint16_t>(wrapped.size()));
    for (const auto& item : wrapped) {
        writer.PutStr(item.first);
        writer.PutStr(ToStr(item.second));
    }
    const bool sent = client_.Send(CMD_GROUP_KEY_DIST, writer.Data());
    if (!sent) LogWarn("群密钥包裹发送失败（连接可能已断开）");
    else {
        LogInfo("已生成本轮群密钥 epoch=" + std::to_string(epoch) + "，分发给 " +
                std::to_string(wrapped.size()) + " 位成员");
    }
    if (callbacks_.onNotice) {
        callbacks_.onNotice("已生成本轮群密钥（epoch=" + std::to_string(epoch) + "）并分发给 " +
                            std::to_string(wrapped.size()) + " 位成员");
    }
}

// ---------------------------------------------------------------------------
// 发送消息
// ---------------------------------------------------------------------------
bool SecureClient::BuildSecureMessage(const std::string& from, const std::string& to,
                                      uint32_t epoch, const std::vector<uint8_t>& sm4Key,
                                      const std::string& encKey, const std::string& text,
                                      SecureMessage& out, std::string& error) {
    if (sm4Key.size() != kSm4KeySize) {
        error = "会话密钥长度非法";
        return false;
    }
    out.msgId = nextMsgId_.fetch_add(1);
    out.timestamp = UnixNowMs();
    out.epoch = epoch;
    out.encKey = encKey;  // 密钥包裹也要纳入签名，防止被替换
    out.nonce.resize(kSecNonceSize);
    if (!RandomBytes(reinterpret_cast<uint8_t*>(&out.nonce[0]), out.nonce.size())) {
        error = "本机随机数不可用";
        return false;
    }
    // SM4-CBC + 随机 IV（IV 前缀在密文里）
    const std::vector<uint8_t> cipher =
        Sm4CbcEncryptAutoIv(sm4Key.data(), reinterpret_cast<const uint8_t*>(text.data()),
                            text.size());
    if (cipher.empty()) {
        error = "消息加密失败";
        return false;
    }
    out.cipher = ToStr(cipher);

    // 摘要与签名：覆盖 from/to/epoch/msgId/timestamp/nonce/encKey/cipher，
    // 服务器改动其中任何一个字段都会导致验签失败
    const std::string signedData = SecureSignedData(from, to, out);
    uint8_t digest[kSecDigestSize];
    Sm3::Hash(signedData.data(), signedData.size(), digest);
    out.digest.assign(reinterpret_cast<const char*>(digest), sizeof(digest));

    std::vector<uint8_t> priv;
    std::vector<uint8_t> pub;
    {
        AcquireSRWLockShared(&credLock_);
        priv = cred_.privKey;
        pub = cred_.pubKey;
        ReleaseSRWLockShared(&credLock_);
    }
    uint8_t signature[kSecSigSize] = {0};
    const bool ok =
        priv.size() == kSm2PrivKeySize &&
        Sm2Sign(priv.data(), pub.data(), digest, sizeof(digest), signature);
    SecureZero(priv.data(), priv.size());
    if (!ok) {
        error = "消息签名失败";
        return false;
    }
    out.signature.assign(reinterpret_cast<const char*>(signature), sizeof(signature));
    return true;
}

bool SecureClient::SendText(const std::string& to, const std::string& text, std::string& error) {
    if (!loggedIn_.load()) {
        error = "尚未登录";
        return false;
    }
    if (text.empty()) {
        error = "消息不能为空";
        return false;
    }
    if (text.size() > kSecMaxTextSize) {
        error = "消息过长（上限 64 KB）";
        return false;
    }

    std::string myNick;
    {
        AcquireSRWLockShared(&credLock_);
        myNick = cred_.nick;
        ReleaseSRWLockShared(&credLock_);
    }

    if (to.empty()) {
        // ---- 群聊：用共享群密钥加密 ----
        const uint32_t epoch = epoch_.load();
        std::vector<uint8_t> groupKey;
        if (!group_.KeyFor(epoch, groupKey)) {
            error = "还没有拿到本轮群密钥（等密钥分发完成后再发，或稍后重试）";
            return false;
        }
        SecureMessage message;
        if (!BuildSecureMessage(myNick, kGroupPeer, epoch, groupKey, std::string(), text, message,
                                error)) {
            return false;
        }
        SecureZero(groupKey.data(), groupKey.size());

        PacketWriter writer;
        PutSecureMessage(writer, message);
        if (!client_.Send(CMD_GROUP_SECURE_MSG, writer.Data())) {
            error = "发送失败（连接可能已断开）";
            return false;
        }
        // 服务器会广播回给自己，界面上由回调统一显示，避免重复插入
        return true;
    }

    // ---- 单聊：一次性 SM4 密钥 + SM2 包裹给接收方 ----
    const std::vector<uint8_t> peerKey = PeerKey(to);
    if (peerKey.size() != kSecPubKeySize) {
        QueryPeerKey(to);
        // 先把消息排队，等公钥回来再发——用户不需要重复点发送
        AcquireSRWLockExclusive(&peerLock_);
        pendingTexts_.emplace_back(to, text);
        ReleaseSRWLockExclusive(&peerLock_);
        error = "正在获取 " + to + " 的公钥，消息已排队，稍后自动发出";
        return false;
    }

    uint8_t sm4Key[kSm4KeySize];
    if (!RandomBytes(sm4Key, sizeof(sm4Key))) {
        error = "本机随机数不可用";
        return false;
    }
    std::vector<uint8_t> wrappedKey = Sm2Encrypt(peerKey.data(), sm4Key, sizeof(sm4Key));
    if (wrappedKey.empty()) {
        SecureZero(sm4Key, sizeof(sm4Key));
        error = "会话密钥包裹失败";
        return false;
    }

    SecureMessage message;
    const bool built = BuildSecureMessage(myNick, to, 0, std::vector<uint8_t>(sm4Key, sm4Key + 16),
                                          ToStr(wrappedKey), text, message, error);
    SecureZero(sm4Key, sizeof(sm4Key));
    if (!built) return false;

    PacketWriter writer;
    writer.PutStr(to);
    PutSecureMessage(writer, message);
    if (!client_.Send(CMD_SECURE_MSG, writer.Data())) {
        error = "发送失败（连接可能已断开）";
        return false;
    }

    // 单聊不像群聊那样会被服务器广播回自己（群聊靠 BroadcastPacket 回显），
    // 所以发送方必须本地回显一条，否则用户看不到自己刚发出去的消息
    // （曾经的 bug：只在本地历史里记了一笔，界面上什么都不显示，
    //   表现为"对方能收到、自己看不到、但查历史又有"）。
    // 例外：发给自己的消息服务器会原样回转，此时不能再本地回显，否则会显示两次
    if (to != myNick) {
        ChatMessage echo;
        echo.from = myNick;
        echo.peer = to;
        echo.isGroup = false;
        echo.text = text;
        echo.timestampMs = message.timestamp;
        echo.signatureOk = true;  // 自己签的名，不需要再验
        echo.fromSelf = true;
        if (callbacks_.onMessage) callbacks_.onMessage(echo);
    }

    // 本地历史也只存这一条自己发出的消息（收到的消息在 ProcessIncoming 里存）
    if (history_.IsOpen()) {
        LocalMessage local;
        local.peer = to;
        local.isGroup = false;
        local.from = myNick;
        local.timestampMs = message.timestamp;
        local.text = text;
        history_.Append(local);
    }
    return true;
}

void SecureClient::FlushPending(const std::string& peer) {
    std::vector<std::string> texts;
    {
        AcquireSRWLockExclusive(&peerLock_);
        for (auto it = pendingTexts_.begin(); it != pendingTexts_.end();) {
            if (it->first == peer) {
                texts.push_back(it->second);
                it = pendingTexts_.erase(it);
            } else {
                ++it;
            }
        }
        ReleaseSRWLockExclusive(&peerLock_);  // 必须在锁外发送，且不能漏释放
    }
    for (const std::string& text : texts) {
        std::string error;
        if (!SendText(peer, text, error) && callbacks_.onNotice) {
            callbacks_.onNotice("补发排队的消息失败：" + error);
        }
    }
}

// ---------------------------------------------------------------------------
// 接收消息
// ---------------------------------------------------------------------------
void SecureClient::ProcessIncoming(const std::string& from, const std::string& to, bool isGroup,
                                   const SecureMessage& message,
                                   const std::vector<uint8_t>& sm4Key) {
    // 1) 验签（防伪造/防篡改）：签名覆盖 from/to/epoch/msgId/时间戳/nonce/密钥包裹/密文
    const std::string signedData = SecureSignedData(from, to, message);
    uint8_t digest[kSecDigestSize];
    Sm3::Hash(signedData.data(), signedData.size(), digest);
    const bool digestOk =
        message.digest.size() == kSecDigestSize &&
        ConstantTimeEqual(digest, reinterpret_cast<const uint8_t*>(message.digest.data()),
                          kSecDigestSize);

    const std::vector<uint8_t> peerKey = PeerKey(from);
    bool signatureOk = false;
    if (digestOk && peerKey.size() == kSecPubKeySize && message.signature.size() == kSecSigSize) {
        signatureOk = Sm2Verify(peerKey.data(), digest, sizeof(digest),
                                reinterpret_cast<const uint8_t*>(message.signature.data()));
    }
    if (!signatureOk) {
        LogWarn("消息验签失败 from=" + from + " digestOk=" + (digestOk ? "1" : "0") +
                " peerKeyLen=" + std::to_string(peerKey.size()) +
                " sigLen=" + std::to_string(message.signature.size()));
        if (callbacks_.onSecurityEvent) {
            callbacks_.onSecurityEvent(
                {from, digestOk ? "签名验证失败（消息可能被冒充或公钥不匹配）"
                                : "消息摘要不一致（内容可能被篡改）"});
        }
        return;
    }

    // 2) 防重放：时间戳窗口 + nonce 去重
    std::string reason;
    if (!replay_.Accept(from, message.nonce, message.timestamp, &reason)) {
        LogWarn("消息被防重放拦截 from=" + from + " 原因=" + reason);
        if (callbacks_.onSecurityEvent) callbacks_.onSecurityEvent({from, reason});
        return;
    }

    // 3) 解密
    if (sm4Key.size() != kSm4KeySize) {
        if (callbacks_.onSecurityEvent) callbacks_.onSecurityEvent({from, "缺少解密密钥"});
        return;
    }
    std::vector<uint8_t> plain;
    if (!Sm4CbcDecryptAutoIv(sm4Key.data(), reinterpret_cast<const uint8_t*>(message.cipher.data()),
                             message.cipher.size(), plain)) {
        LogWarn("消息解密失败 from=" + from + " cipherLen=" +
                std::to_string(message.cipher.size()));
        if (callbacks_.onSecurityEvent) callbacks_.onSecurityEvent({from, "密文解密失败"});
        return;
    }
    const std::string text(plain.begin(), plain.end());

    ChatMessage chat;
    chat.from = from;
    chat.peer = isGroup ? kGroupPeer : from;
    chat.isGroup = isGroup;
    chat.text = text;
    chat.timestampMs = message.timestamp;
    chat.signatureOk = true;
    {
        AcquireSRWLockShared(&credLock_);
        chat.fromSelf = (from == cred_.nick);
        ReleaseSRWLockShared(&credLock_);
    }

    // 4) 本地历史（自己发的单聊已在发送时就写过，避免重复）
    if (history_.IsOpen() && !(chat.fromSelf && !isGroup)) {
        LocalMessage local;
        local.peer = chat.peer;
        local.isGroup = isGroup;
        local.from = from;
        local.timestampMs = message.timestamp;
        local.text = text;
        history_.Append(local);
    }

    if (callbacks_.onMessage) callbacks_.onMessage(chat);
}

void SecureClient::HandleSecureMessage(const std::string& payload) {
    PacketReader reader(payload.data(), payload.size());
    const std::string from = reader.GetStr();
    SecureMessage message;
    if (!reader.Ok() || !GetSecureMessage(reader, message)) return;

    // 测试钩子：记下原始信封，端到端测试会把这条消息原样重放一次
    {
        AcquireSRWLockExclusive(&envelopeLock_);
        lastEnvelope_.from = from;
        lastEnvelope_.message = message;
        lastEnvelope_.isGroup = false;
        lastEnvelope_.valid = true;
        ReleaseSRWLockExclusive(&envelopeLock_);
    }

    std::string myNick;
    std::vector<uint8_t> priv;
    {
        AcquireSRWLockShared(&credLock_);
        myNick = cred_.nick;
        priv = cred_.privKey;
        ReleaseSRWLockShared(&credLock_);
    }
    if (priv.size() != kSm2PrivKeySize) return;

    // 解开对方给的一次性 SM4 密钥
    std::vector<uint8_t> sm4Key;
    const bool unwrapped =
        message.encKey.size() > 0 &&
        Sm2Decrypt(priv.data(), reinterpret_cast<const uint8_t*>(message.encKey.data()),
                   message.encKey.size(), sm4Key) &&
        sm4Key.size() == kSm4KeySize;
    SecureZero(priv.data(), priv.size());
    if (!unwrapped) {
        LogWarn("无法解开消息密钥 from=" + from + " encKeyLen=" +
                std::to_string(message.encKey.size()));
        if (callbacks_.onSecurityEvent) {
            callbacks_.onSecurityEvent({from, "无法解开消息密钥（可能不是发给你的消息）"});
        }
        return;
    }
    ProcessIncoming(from, myNick, false, message, sm4Key);
    SecureZero(sm4Key.data(), sm4Key.size());
}

void SecureClient::HandleGroupSecureMessage(const std::string& payload) {
    PacketReader reader(payload.data(), payload.size());
    const std::string from = reader.GetStr();
    SecureMessage message;
    if (!reader.Ok() || !GetSecureMessage(reader, message)) return;

    {
        AcquireSRWLockExclusive(&envelopeLock_);
        lastEnvelope_.from = from;
        lastEnvelope_.message = message;
        lastEnvelope_.isGroup = true;
        lastEnvelope_.valid = true;
        ReleaseSRWLockExclusive(&envelopeLock_);
    }

    std::vector<uint8_t> groupKey;
    if (!group_.KeyFor(message.epoch, groupKey)) {
        if (callbacks_.onSecurityEvent) {
            callbacks_.onSecurityEvent(
                {from, "缺少 epoch=" + std::to_string(message.epoch) + " 的群密钥，无法解密"});
        }
        return;
    }
    ProcessIncoming(from, kGroupPeer, true, message, groupKey);
    SecureZero(groupKey.data(), groupKey.size());
}

// ---------------------------------------------------------------------------
// 文件发送：生成文件密钥并用对方公钥包裹
// ---------------------------------------------------------------------------
bool SecureClient::SendFile(const std::wstring& path, const std::string& to, std::string& error) {
    if (!loggedIn_.load()) {
        error = "尚未登录";
        return false;
    }
    if (to.empty()) {
        error = "请先选择接收文件的用户";
        return false;
    }
    const std::vector<uint8_t> peerKey = PeerKey(to);
    if (peerKey.size() != kSecPubKeySize) {
        QueryPeerKey(to);
        error = "正在获取 " + to + " 的公钥，请稍后再试";
        return false;
    }

    std::vector<uint8_t> fileKey(kSm4KeySize);
    if (!RandomBytes(fileKey.data(), fileKey.size())) {
        error = "本机随机数不可用";
        return false;
    }
    std::vector<uint8_t> wrapped = Sm2Encrypt(peerKey.data(), fileKey.data(), fileKey.size());
    if (wrapped.empty()) {
        error = "文件密钥包裹失败";
        return false;
    }
    const bool ok = client_.SendFileAsync(path, to, fileKey, ToStr(wrapped), error);
    SecureZero(fileKey.data(), fileKey.size());
    return ok;
}

// ---------------------------------------------------------------------------
// 工具函数
// ---------------------------------------------------------------------------
std::vector<uint8_t> SecureClient::PeerKey(const std::string& nick) const {
    AcquireSRWLockShared(&peerLock_);
    for (const PeerInfo& info : peers_) {
        if (info.nick == nick && info.pubKey.size() == kSecPubKeySize) {
            const std::vector<uint8_t> key = info.pubKey;
            ReleaseSRWLockShared(&peerLock_);
            return key;
        }
    }
    ReleaseSRWLockShared(&peerLock_);
    return std::vector<uint8_t>();
}

bool SecureClient::HasPeerKey(const std::string& nick) const {
    return PeerKey(nick).size() == kSecPubKeySize;
}

void SecureClient::Ping() { client_.Send(CMD_PING, std::string()); }

void SecureClient::QueryPeerKey(const std::string& nick) {
    if (nick.empty()) return;
    PacketWriter writer;
    writer.PutStr(nick);
    client_.Send(CMD_PUBKEY_QUERY, writer.Data());
}

std::vector<PeerInfo> SecureClient::Peers() const {
    AcquireSRWLockShared(&peerLock_);
    const std::vector<PeerInfo> copy = peers_;
    ReleaseSRWLockShared(&peerLock_);
    return copy;
}

std::string SecureClient::GroupHolder() const {
    AcquireSRWLockShared(&peerLock_);
    const std::string value = holder_;
    ReleaseSRWLockShared(&peerLock_);
    return value;
}

std::string SecureClient::MyNick() const {
    AcquireSRWLockShared(&credLock_);
    const std::string value = cred_.nick;
    ReleaseSRWLockShared(&credLock_);
    return value;
}

std::string SecureClient::MyFingerprint() const {
    AcquireSRWLockShared(&credLock_);
    std::string value;
    if (cred_.pubKey.size() == kSecPubKeySize) {
        value = Sm2PublicKeyFingerprint(cred_.pubKey.data());
    }
    ReleaseSRWLockShared(&credLock_);
    return value;
}

bool SecureClient::HasLocalKey(const std::string& nick) const { return KeyFileExists(nick); }

std::vector<uint8_t> SecureClient::StorageKeyForHistory() const {
    // 本地历史库密钥来自本机私钥文件（随机生成、用口令派生密钥加密保存）。
    // 早期版本曾用 SM3(pwdHash || 固定标签) 派生，但 pwdHash 就存在服务器数据库里，
    // 等于让"拖库者"间接拿到了历史库的钥匙——安全审查发现后改为独立随机密钥。
    AcquireSRWLockShared(&credLock_);
    const std::vector<uint8_t> key = cred_.historyKey;
    ReleaseSRWLockShared(&credLock_);
    return key;
}

std::wstring SecureClient::HistoryPath() const {
    std::string nick;
    {
        AcquireSRWLockShared(&credLock_);
        nick = cred_.nick;
        ReleaseSRWLockShared(&credLock_);
    }
    // 放在私钥同目录，便于演示"本地库是加密的"
    std::wstring keyPath = KeyFilePath(nick);
    const size_t pos = keyPath.find_last_of(L'\\');
    const std::wstring dir = pos == std::wstring::npos ? std::wstring(L".") : keyPath.substr(0, pos);
    return dir + L"\\history_" + Utf8ToWide(nick) + L".db";
}

}  // namespace pegion
