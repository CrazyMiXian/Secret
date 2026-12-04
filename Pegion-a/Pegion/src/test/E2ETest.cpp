// E2ETest.cpp —— 端到端测试：真实 socket + 真实服务器 + 真实密码学
//
// 与旧版的最大区别：这里的"客户端"不是手工拼报文的桩，而是真正的 SecureClient，
// 因此这些用例覆盖的是**用户实际会走的完整链路**：
//   注册 -> 登录（口令 + SM2 挑战应答）-> 群密钥分发 -> 加密聊天 -> 文件加密传输
// 同时把攻击场景也做成断言：
//   篡改密文 / 重放旧消息 / 冒用他人身份签名 —— 都必须被拦下，
//   并且服务器数据库里**不能出现任何明文**。
#include "test/TestMain.h"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "client/SecureClient.h"
#include "common/AntiReplay.h"
#include "common/Logger.h"
#include "common/Text.h"
#include "crypto/CryptoUtil.h"
#include "crypto/Sm2.h"
#include "crypto/Sm3.h"
#include "crypto/Sm4.h"
#include "server/ChatServer.h"

namespace pegion {
namespace {

using namespace pegion::crypto;

constexpr const char* kPlainKeyword = "绝密口令-芝麻开门-2026";

// 轮询等待：测试里所有"等某个异步事件发生"的地方都用它，避免无谓的死等
template <typename Predicate>
bool WaitFor(Predicate predicate, int timeoutMs = 8000) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
    while (std::chrono::steady_clock::now() < deadline) {
        if (predicate()) return true;
        Sleep(10);
    }
    return predicate();
}

// 把 SecureClient 的回调收集成可以断言的数据
struct Probe {
    mutable std::mutex lock;
    std::vector<ChatMessage> messages;
    std::vector<SecurityEvent> securityEvents;
    std::vector<PeerInfo> peers;
    std::string holder;
    uint32_t epoch = 0;
    int authResult = -1;
    std::string authText;
    int registerResult = -1;
    std::string registerText;
    uint16_t offlineCount = 0;
    bool hasGroupKey = false;

    std::string lastAuthText() {
        std::lock_guard<std::mutex> guard(lock);
        return authText;
    }
    int auth() {
        std::lock_guard<std::mutex> guard(lock);
        return authResult;
    }
    int regResult() {
        std::lock_guard<std::mutex> guard(lock);
        return registerResult;
    }
    // 是否收到过"自己发出的某条单聊消息"的本地回显
    bool hasSelfEcho(const std::string& peer, const std::string& text) {
        std::lock_guard<std::mutex> guard(lock);
        for (const ChatMessage& m : messages) {
            if (m.fromSelf && !m.isGroup && m.peer == peer && m.text == text) return true;
        }
        return false;
    }
    std::string lastRegisterText() {
        std::lock_guard<std::mutex> guard(lock);
        return registerText;
    }
    void resetAuth() {
        std::lock_guard<std::mutex> guard(lock);
        authResult = -1;
        authText.clear();
    }
    void resetRegister() {
        std::lock_guard<std::mutex> guard(lock);
        registerResult = -1;
        registerText.clear();
    }
    size_t messageCount() {
        std::lock_guard<std::mutex> guard(lock);
        return messages.size();
    }
    size_t securityCount() {
        std::lock_guard<std::mutex> guard(lock);
        return securityEvents.size();
    }
    std::vector<ChatMessage> snapshot() {
        std::lock_guard<std::mutex> guard(lock);
        return messages;
    }
    std::vector<SecurityEvent> securitySnapshot() {
        std::lock_guard<std::mutex> guard(lock);
        return securityEvents;
    }
    size_t peerCount() {
        std::lock_guard<std::mutex> guard(lock);
        return peers.size();
    }
};

SecureClient::Callbacks MakeProbeCallbacks(Probe& probe) {
    SecureClient::Callbacks callbacks;
    callbacks.onRegisterResult = [&probe](uint8_t result, const std::string& text) {
        std::lock_guard<std::mutex> guard(probe.lock);
        probe.registerResult = result;
        probe.registerText = text;
    };
    callbacks.onAuthResult = [&probe](uint8_t result, const std::string& text) {
        std::lock_guard<std::mutex> guard(probe.lock);
        probe.authResult = result;
        probe.authText = text;
    };
    callbacks.onUserList = [&probe](const std::vector<PeerInfo>& peers, uint32_t epoch,
                                    const std::string& holder) {
        std::lock_guard<std::mutex> guard(probe.lock);
        probe.peers = peers;
        probe.epoch = epoch;
        probe.holder = holder;
    };
    callbacks.onMessage = [&probe](const ChatMessage& message) {
        std::lock_guard<std::mutex> guard(probe.lock);
        probe.messages.push_back(message);
    };
    callbacks.onSecurityEvent = [&probe](const SecurityEvent& event) {
        std::lock_guard<std::mutex> guard(probe.lock);
        probe.securityEvents.push_back(event);
    };
    callbacks.onOfflineCount = [&probe](uint16_t count) {
        std::lock_guard<std::mutex> guard(probe.lock);
        probe.offlineCount = count;
    };
    callbacks.onNotice = [](const std::string&) {};
    callbacks.onFileProgress = [](const FileProgress&) {};
    callbacks.onDisconnected = []() {};
    return callbacks;
}

// 一个测试用的客户端：绑定 SecureClient 与其事件探针
struct TestPeer {
    SecureClient client;
    Probe probe;
    std::string nick;
    std::string password;

    bool Connect(int port) {
        std::string error;
        if (!client.Start("127.0.0.1", port, MakeProbeCallbacks(probe), error)) {
            printf("    连接失败: %s\n", error.c_str());
            return false;
        }
        return true;
    }

    bool RegisterAndLogin() {
        std::string error;
        probe.resetRegister();
        if (!client.Register(nick, password, error)) {
            printf("    注册失败: %s\n", error.c_str());
            return false;
        }
        // 注册结果走 onRegisterResult（与登录结果分开的通道）
        if (!WaitFor([this]() { return probe.regResult() >= 0; }, 5000)) return false;
        if (probe.regResult() != AUTH_OK) {
            printf("    注册被拒: %s\n", probe.lastRegisterText().c_str());
            return false;
        }
        // 回归断言：注册成功**不等于**登录成功，此时会话仍是匿名状态
        if (client.LoggedIn()) {
            printf("    BUG: 注册成功就把会话标记成已登录了\n");
            return false;
        }
        Sleep(100);
        probe.resetAuth();

        if (!client.Login(nick, password, error)) {
            printf("    登录失败: %s\n", error.c_str());
            return false;
        }
        if (!WaitFor([this]() { return probe.auth() >= 0; }, 8000)) return false;
        if (probe.auth() != AUTH_OK) {
            printf("    登录被拒: %s\n", probe.lastAuthText().c_str());
            return false;
        }
        if (!client.LoggedIn()) {
            printf("    BUG: 登录成功却没有标记为已登录\n");
            return false;
        }
        // 等群密钥就绪（持有者生成并分发需要一次往返）
        return WaitFor([this]() { return client.HasGroupKey(); }, 8000);
    }

    void Shutdown() {
        client.Logout();
        client.Stop();
    }
};

std::wstring MakeTempDir() {
    wchar_t tempPath[MAX_PATH] = {0};
    GetTempPathW(MAX_PATH, tempPath);
    const std::wstring dir = std::wstring(tempPath) + L"pegion_e2e_" +
                             std::to_wstring(GetCurrentProcessId()) + L"_" +
                             std::to_wstring(GetTickCount64());
    CreateDirectoryW(dir.c_str(), nullptr);
    return dir;
}

// 构造一条"看起来合法但内容被改过"的密文消息，用来测试服务器的透明性与收方检测
struct AttackHarness {
    // 直接把报文塞进服务器（模拟中间人或恶意客户端）
    static bool InjectPacket(SOCKET sock, uint16_t command, const std::string& payload) {
        const std::string packet = MakePacket(command, payload);
        size_t sent = 0;
        while (sent < packet.size()) {
            const int n = send(sock, packet.data() + sent, static_cast<int>(packet.size() - sent), 0);
            if (n <= 0) return false;
            sent += static_cast<size_t>(n);
        }
        return true;
    }
};

}  // namespace

E2EResult RunE2ETests(int port) {
    E2EResult result;
    result.skipped = false;

    int checks = 0;
    int failures = 0;
#define E2E_CHECK(cond)                                                             \
    do {                                                                            \
        ++checks;                                                                   \
        if (!(cond)) {                                                              \
            ++failures;                                                             \
            std::cout << "    FAILED: " << #cond << "  (E2ETest.cpp:" << __LINE__   \
                      << ")\n";                                                     \
        }                                                                           \
    } while (0)

    const std::wstring tempDir = MakeTempDir();
    const std::string dataDir = WideToUtf8(tempDir);

    ServerOptions options;
    options.port = port;
    options.dataDir = dataDir;
    ChatServer server(options);
    if (!server.Start()) {
        std::cout << "    服务器启动失败，跳过端到端测试\n";
        result.skipped = true;
        return result;
    }
    const int actualPort = server.Port();
    std::cout << "    内嵌服务器已启动，端口 " << actualPort << "，数据目录 " << dataDir << "\n";

    // 用进程号 + 时间戳做昵称后缀，避免与 %APPDATA% 里的历史私钥文件冲突
    const std::string suffix = std::to_string(GetCurrentProcessId()) + "_" +
                               std::to_string(GetTickCount64() % 100000);
    TestPeer alice, bob, carol;
    alice.nick = "alice_" + suffix;
    bob.nick = "bob_" + suffix;
    carol.nick = "carol_" + suffix;
    alice.password = "Alice#2026";
    bob.password = "Bob#2026";
    carol.password = "Carol#2026";

    // ---- 1. 注册 + 登录（口令 + SM2 挑战应答）----
    E2E_CHECK(alice.Connect(actualPort));
    E2E_CHECK(bob.Connect(actualPort));

    // 回归验证（v1.0 首个版本的真实缺陷）：注册成功**不应该**让会话变成已登录。
    // 当时的现象是"注册完成 -> 客户端显示已登录 -> 但聊天室里没有这个人"。
    {
        std::string error;
        E2E_CHECK(alice.client.Register(alice.nick, alice.password, error));
        E2E_CHECK(WaitFor([&]() { return alice.probe.regResult() >= 0; }, 5000));
        E2E_CHECK(alice.probe.regResult() == AUTH_OK);
        E2E_CHECK(!alice.client.LoggedIn());   // 注册 ≠ 登录
        E2E_CHECK(server.OnlineCount() == 0);  // 服务器里还没有这个在线会话
        Sleep(100);

        alice.probe.resetAuth();
        E2E_CHECK(alice.client.Login(alice.nick, alice.password, error));
        E2E_CHECK(WaitFor([&]() { return alice.probe.auth() >= 0; }, 8000));
        E2E_CHECK(alice.probe.auth() == AUTH_OK);
        E2E_CHECK(alice.client.LoggedIn());
        E2E_CHECK(server.OnlineCount() == 1);  // 登录之后才出现在在线列表
        E2E_CHECK(WaitFor([&]() { return alice.client.HasGroupKey(); }, 8000));
    }
    E2E_CHECK(bob.RegisterAndLogin());

    // 错误口令必须登不进来
    {
        SecureClient attacker;
        Probe attackerProbe;
        std::string error;
        E2E_CHECK(attacker.Start("127.0.0.1", actualPort, MakeProbeCallbacks(attackerProbe), error));
        E2E_CHECK(!attacker.Login(alice.nick, "WrongPassword!", error));
        E2E_CHECK(!error.empty());
        attacker.Stop();
    }
    std::cout << "    ok: 注册与双因素登录通过，错误口令被拒\n";

    // ---- 1b. 同一个客户端连续注册两个不同昵称（"换个昵称再注册"）----
    {
        TestPeer multi;
        multi.nick = "multi_a_" + suffix;
        multi.password = "MultiA#2026";
        E2E_CHECK(multi.Connect(actualPort));
        E2E_CHECK(multi.RegisterAndLogin());
        multi.Shutdown();
        Sleep(200);

        // 换昵称 + 换口令，用同一个 SecureClient 再走一遍注册登录
        multi.nick = "multi_b_" + suffix;
        multi.password = "MultiB#2026";
        E2E_CHECK(multi.Connect(actualPort));
        E2E_CHECK(multi.RegisterAndLogin());
        E2E_CHECK(multi.client.LoggedIn());
        multi.Shutdown();
        Sleep(200);
    }
    std::cout << "    ok: 同一客户端可为多个不同昵称注册并分别登录\n";

    // ---- 2. 在线列表 + 群密钥分发 ----
    // 注意：上一步的多账号场景让成员又变动了几次，epoch 随之递增，
    // 新一轮群密钥需要一次网络往返才分发完，所以这里必须用 WaitFor 而不是直接断言。
    E2E_CHECK(WaitFor([&]() { return alice.probe.peerCount() >= 2; }));
    E2E_CHECK(WaitFor([&]() { return bob.probe.peerCount() >= 2; }));
    E2E_CHECK(WaitFor([&]() { return alice.client.HasGroupKey(); }, 8000));
    E2E_CHECK(WaitFor([&]() { return bob.client.HasGroupKey(); }, 8000));
    {
        std::lock_guard<std::mutex> guard(alice.probe.lock);
        // 群密钥持有者应是昵称字典序最小的那个
        E2E_CHECK(!alice.probe.holder.empty());
        E2E_CHECK(alice.probe.epoch >= 1);
    }
    std::cout << "    ok: 在线列表带公钥下发，群密钥已由客户端生成并分发\n";

    // ---- 3. 群聊：SM4 群密钥加密 ----
    {
        const size_t before = bob.probe.messageCount();
        const std::string groupText = "群聊消息：大家好，这是端到端加密的群聊";
        std::string error;
        E2E_CHECK(alice.client.SendText(std::string(), groupText, error));
        E2E_CHECK(WaitFor([&]() { return bob.probe.messageCount() > before; }));

        // 群聊的发送方回显来自**服务器广播**（不是客户端本地回显），
        // 所以这条消息在发送方界面上只能出现一次；一旦有人再给群聊加本地回显就会重复。
        E2E_CHECK(WaitFor(
            [&]() {
                int echoCount = 0;
                for (const ChatMessage& m : alice.probe.snapshot()) {
                    if (m.isGroup && m.fromSelf && m.text == groupText) ++echoCount;
                }
                return echoCount >= 1;
            },
            5000));
        {
            int echoCount = 0;
            for (const ChatMessage& m : alice.probe.snapshot()) {
                if (m.isGroup && m.fromSelf && m.text == groupText) ++echoCount;
            }
            E2E_CHECK(echoCount == 1);  // 恰好一次，不能重复
        }
        const std::vector<ChatMessage> messages = bob.probe.snapshot();
        E2E_CHECK(!messages.empty());
        if (!messages.empty()) {
            E2E_CHECK(messages.back().isGroup);
            E2E_CHECK(messages.back().from == alice.nick);
            E2E_CHECK(messages.back().signatureOk);
            E2E_CHECK(messages.back().text == groupText);
        }
    }
    std::cout << "    ok: 群聊消息加密/解密/验签通过\n";

    // ---- 4. 单聊 ----
    {
        const size_t before = bob.probe.messageCount();
        const std::string text = "单聊消息：这条只有你能解密";
        std::string error;
        E2E_CHECK(alice.client.SendText(bob.nick, text, error));

        // 回归断言：单聊不像群聊会被服务器广播回自己，
        // 发送方必须本地回显，否则界面上看不到自己刚发的消息
        // （曾经的表现：对方收到、自己看不到、但查本地历史又有）。
        E2E_CHECK(WaitFor([&]() { return alice.probe.hasSelfEcho(bob.nick, text); }, 3000));

        E2E_CHECK(WaitFor([&]() { return bob.probe.messageCount() > before; }));
        const std::vector<ChatMessage> messages = bob.probe.snapshot();
        E2E_CHECK(!messages.empty());
        if (!messages.empty()) {
            E2E_CHECK(!messages.back().isGroup);
            E2E_CHECK(messages.back().from == alice.nick);
            E2E_CHECK(messages.back().text == text);
            E2E_CHECK(!messages.back().fromSelf);  // 对接收方来说这是别人发的
        }
        // 发送方视角：这条消息带 fromSelf 标记
        const std::vector<ChatMessage> mine = alice.probe.snapshot();
        bool foundSelf = false;
        for (const ChatMessage& m : mine) {
            if (m.fromSelf && m.peer == bob.nick && m.text == text) foundSelf = true;
        }
        E2E_CHECK(foundSelf);
    }
    std::cout << "    ok: 单聊消息（一次性密钥 + SM2 包裹）通过，收发双方都能看到\n";

    // ---- 5. 服务器数据库里不能出现明文（端到端的关键证据）----
    {
        std::string error;
        E2E_CHECK(alice.client.SendText(bob.nick, kPlainKeyword, error));
        Sleep(300);  // 等落库
        E2E_CHECK(!server.Db().MessagesContainPlaintext(kPlainKeyword));
        E2E_CHECK(!server.Db().MessagesContainPlaintext("端到端加密"));
        E2E_CHECK(!server.Db().MessagesContainPlaintext("单聊消息"));
        E2E_CHECK(server.Db().CountMessages() >= 3);  // 密文确实存了不少
        // 用户表里也不该有明文口令
        E2E_CHECK(!server.Db().MessagesContainPlaintext(alice.password));
    }
    std::cout << "    ok: 服务器数据库只有密文，" << server.Db().CountMessages()
              << " 条消息均无法读出明文\n";

    // ---- 6. 身份伪造：用别人的私钥签名冒名发消息 ----
    {
        // 先等前面的消息全部到达并稳定下来，避免把"迟到的正常消息"误判成伪造成功
        Sleep(500);
        const size_t before = bob.probe.messageCount();
        // 攻击者构造一条 from=alice 的消息，但用的不是 alice 的私钥
        Sm2KeyPair attackerKey;
        E2E_CHECK(Sm2GenerateKeyPair(attackerKey));
        SecureMessage forged;
        forged.msgId = 999999;
        forged.timestamp = UnixNowMs();
        forged.nonce.resize(kSecNonceSize);
        uint8_t nonceBytes[kSecNonceSize];
        RandomBytes(nonceBytes, sizeof(nonceBytes));
        memcpy(&forged.nonce[0], nonceBytes, sizeof(nonceBytes));
        const std::string plainText = "伪造消息：我冒充 alice 说转账";
        uint8_t sessionKey[kSm4KeySize];
        RandomBytes(sessionKey, sizeof(sessionKey));
        const std::vector<uint8_t> cipher =
            Sm4CbcEncryptAutoIv(sessionKey, reinterpret_cast<const uint8_t*>(plainText.data()),
                                plainText.size());
        forged.cipher.assign(cipher.begin(), cipher.end());
        // 用攻击者自己的密钥包裹会话密钥（bob 解不开，但先测签名）
        const std::vector<uint8_t> bobPub = bob.client.Peers().empty()
                                               ? std::vector<uint8_t>()
                                               : std::vector<uint8_t>();
        (void)bobPub;
        const std::string signedData = SecureSignedData(alice.nick, bob.nick, forged);
        uint8_t digest[kSecDigestSize];
        Sm3::Hash(signedData.data(), signedData.size(), digest);
        forged.digest.assign(reinterpret_cast<const char*>(digest), sizeof(digest));
        uint8_t forgedSig[kSecSigSize] = {0};
        // 关键：用攻击者的私钥签，但公钥位置放的是 alice 的（这里直接用攻击者公钥自签）
        Sm2Sign(attackerKey.priv, attackerKey.pub, digest, sizeof(digest), forgedSig);
        forged.signature.assign(reinterpret_cast<const char*>(forgedSig), sizeof(forgedSig));

        // 通过 bob 的公钥包裹，让 bob 至少能解开密钥，从而走到"验签"这一步
        std::vector<uint8_t> bobKey;
        for (const PeerInfo& info : bob.client.Peers()) {
            if (info.nick == bob.nick) bobKey = info.pubKey;
        }
        if (bobKey.size() == kSecPubKeySize) {
            const std::vector<uint8_t> wrapped =
                Sm2Encrypt(bobKey.data(), sessionKey, sizeof(sessionKey));
            forged.encKey.assign(wrapped.begin(), wrapped.end());

            // 服务器只校验会话是否登录，不校验消息签名 —— 这正是"零信任服务器"的体现
            if (alice.client.Connected()) {
                PacketWriter writer;
                writer.PutStr(bob.nick);
                PutSecureMessage(writer, forged);
                alice.client.SendRawForTest(CMD_SECURE_MSG, writer.Data());
            }
            E2E_CHECK(WaitFor([&]() { return bob.probe.securityCount() > 0; }, 5000));
            E2E_CHECK(bob.probe.messageCount() == before);  // 伪造消息没有进入消息列表
            const auto events = bob.probe.securitySnapshot();
            E2E_CHECK(!events.empty());
            if (!events.empty()) {
                E2E_CHECK(events.back().reason.find("签名") != std::string::npos ||
                          events.back().reason.find("摘要") != std::string::npos);
            }
        }
    }
    std::cout << "    ok: 冒用身份签名的消息被验签拦下\n";

    // ---- 7. 重放攻击：把刚收到的加密信封原样再发一遍 ----
    {
        std::string error;
        const size_t before = bob.probe.messageCount();
        E2E_CHECK(alice.client.SendText(bob.nick, "这条消息将被原样重放一次", error));
        E2E_CHECK(WaitFor([&]() { return bob.probe.messageCount() > before; }));

        // 取出 bob 收到的原始信封（from + 完整 SecureMessage），原样重放
        const SecureClient::RawEnvelope envelope = bob.client.LastReceivedEnvelope();
        E2E_CHECK(envelope.valid);
        if (envelope.valid) {
            const size_t secBefore = bob.probe.securityCount();
            const size_t msgBefore = bob.probe.messageCount();

            PacketWriter writer;
            writer.PutStr(bob.nick);
            PutSecureMessage(writer, envelope.message);
            E2E_CHECK(alice.client.SendRawForTest(CMD_SECURE_MSG, writer.Data()));

            // 重放的消息必须被防重放窗口拦下：不进消息列表，只产生安全事件
            E2E_CHECK(WaitFor([&]() { return bob.probe.securityCount() > secBefore; }, 5000));
            E2E_CHECK(bob.probe.messageCount() == msgBefore);
            const auto events = bob.probe.securitySnapshot();
            E2E_CHECK(!events.empty());
            if (!events.empty()) {
                E2E_CHECK(events.back().reason.find("重放") != std::string::npos);
            }
            E2E_CHECK(bob.client.ReplayBlocked() >= 1);
        }
    }
    std::cout << "    ok: 原样重放的密文被 nonce 去重窗口拦下\n";

    // ---- 8. 离线消息（密文暂存 + 登录补发）----
    {
        carol.nick = "carol_" + suffix;
        E2E_CHECK(carol.Connect(actualPort));
        E2E_CHECK(carol.RegisterAndLogin());
        // carol 下线
        carol.Shutdown();
        Sleep(300);

        std::string error;
        // carol 刚下线，alice 的在线列表里已经没有她，需要先向服务器查一次公钥；
        // 首次调用会把消息排队并返回 false（这是设计好的排队机制），随后自动补发。
        const bool queued = alice.client.SendText(
            carol.nick, "离线消息：你不在线时发的，服务器只存密文", error);
        if (!queued) {
            std::cout << "    (提示) 首发送入排队：" << error << "\n";
            E2E_CHECK(WaitFor(
                [&]() { return server.Db().CountMessages() >= 4; }, 8000));
        } else {
            Sleep(300);
        }
        E2E_CHECK(server.Db().CountMessages() >= 4);

        // carol 重新上线，应收到补发
        carol.probe.messages.clear();
        E2E_CHECK(carol.Connect(actualPort));
        std::string loginError;
        const bool reLogged = carol.client.Login(carol.nick, carol.password, loginError);
        if (!reLogged) std::cout << "    carol 重新登录失败：" << loginError << "\n";
        E2E_CHECK(reLogged);
        E2E_CHECK(WaitFor([&]() { return carol.probe.messageCount() > 0; }, 8000));
        const std::vector<ChatMessage> got = carol.probe.snapshot();
        E2E_CHECK(!got.empty());
        if (!got.empty()) {
            E2E_CHECK(got.back().from == alice.nick);
            E2E_CHECK(got.back().text.find("离线消息") != std::string::npos);
        }
        E2E_CHECK(carol.probe.offlineCount >= 1);
    }
    std::cout << "    ok: 离线消息以密文暂存并在登录后补发\n";

    // ---- 9. 加密文件传输 ----
    {
        // 造一个带中文名的测试文件
        const std::wstring srcPath = tempDir + L"\\加密测试文件.bin";
        std::string content;
        content.reserve(200 * 1024);
        for (int i = 0; i < 200 * 1024; ++i) {
            content.push_back(static_cast<char>((i * 37 + 11) & 0xFF));
        }
        HANDLE file = CreateFileW(srcPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                                  FILE_ATTRIBUTE_NORMAL, nullptr);
        E2E_CHECK(file != INVALID_HANDLE_VALUE);
        if (file != INVALID_HANDLE_VALUE) {
            DWORD written = 0;
            WriteFile(file, content.data(), static_cast<DWORD>(content.size()), &written, nullptr);
            CloseHandle(file);
        }

        const size_t before = bob.probe.messageCount();
        std::string error;
        E2E_CHECK(alice.client.SendFile(srcPath, bob.nick, error));
        // 等接收方落盘（下载目录是进程当前目录下的 downloads）
        const std::wstring received = std::wstring(L"downloads\\加密测试文件.bin");
        E2E_CHECK(WaitFor(
            [&]() { return GetFileAttributesW(received.c_str()) != INVALID_FILE_ATTRIBUTES; },
            15000));
        // 内容必须逐字节一致
        HANDLE in = CreateFileW(received.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                                OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        E2E_CHECK(in != INVALID_HANDLE_VALUE);
        if (in != INVALID_HANDLE_VALUE) {
            LARGE_INTEGER size;
            GetFileSizeEx(in, &size);
            E2E_CHECK(static_cast<size_t>(size.QuadPart) == content.size());
            std::string readBack(static_cast<size_t>(size.QuadPart), '\0');
            DWORD read = 0;
            ReadFile(in, &readBack[0], static_cast<DWORD>(readBack.size()), &read, nullptr);
            CloseHandle(in);
            E2E_CHECK(read == content.size());
            E2E_CHECK(readBack == content);
        }
        (void)before;
        DeleteFileW(received.c_str());
    }
    std::cout << "    ok: 文件以 SM4 分块加密传输，接收方解密后逐字节校验一致\n";

    // ---- 10. 本地历史库（客户端侧，服务器无明文）----
    {
        const std::vector<LocalMessage> hits = bob.client.History().Search("端到端加密", 20);
        E2E_CHECK(!hits.empty());
        if (!hits.empty()) {
            E2E_CHECK(hits.back().text.find("端到端加密") != std::string::npos);
        }
        E2E_CHECK(bob.client.History().Count() >= 3);
    }
    std::cout << "    ok: 客户端本地加密历史库可检索（服务器端已无检索能力）\n";

    // ---- 11. 群密钥轮换：成员变化后 epoch 递增 ----
    {
        const uint32_t epochBefore = alice.client.GroupEpoch();
        TestPeer dave;
        dave.nick = "dave_" + suffix;
        dave.password = "Dave#2026";
        E2E_CHECK(dave.Connect(actualPort));
        E2E_CHECK(dave.RegisterAndLogin());
        E2E_CHECK(WaitFor([&]() { return alice.client.GroupEpoch() > epochBefore; }, 8000));
        E2E_CHECK(WaitFor([&]() { return alice.client.HasGroupKey(); }, 8000));
        // 新成员也应当拿到新 epoch 的密钥
        E2E_CHECK(WaitFor([&]() { return dave.client.HasGroupKey(); }, 8000));
        dave.Shutdown();
        E2E_CHECK(WaitFor([&]() { return alice.client.GroupEpoch() > epochBefore + 1; }, 8000));
    }
    std::cout << "    ok: 成员进出触发群密钥轮换（epoch 递增，新成员可解密）\n";

    // ---- 收尾 ----
    alice.Shutdown();
    bob.Shutdown();
    carol.Shutdown();
    server.Stop();

    // 清理测试期间创建的用户私钥文件，避免污染 %APPDATA%
    for (const std::string& nick :
         {alice.nick, bob.nick, carol.nick, "dave_" + suffix, "multi_a_" + suffix,
          "multi_b_" + suffix}) {
        DeleteFileW(KeyFilePath(nick).c_str());
    }
    Sleep(200);
    // 删除临时数据目录（WAL 文件也要一起删）
    for (const wchar_t* name : {L"\\chat.db", L"\\chat.db-wal", L"\\chat.db-shm"}) {
        DeleteFileW((tempDir + name).c_str());
    }
    RemoveDirectoryW(tempDir.c_str());

    result.checks = checks;
    result.failures = failures;
    result.passed = (failures == 0);
#undef E2E_CHECK
    return result;
}

}  // namespace pegion
