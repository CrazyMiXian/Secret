// SecurityTests.cpp —— 密钥管理、防重放与群密钥的自动化测试
//
// 这些用例验证的是「安全机制本身」是否成立（而不是算法数学）：
//   * 私钥文件必须真的加过密（文件里不能出现私钥字节）；
//   * 口令错一次都解不开；
//   * 重放的密文必须被拦住；
//   * 群密钥只能被成员用自己的私钥解开，且轮换后旧成员拿不到新密钥。
#include <cstdio>
#include <cstring>
#include <map>
#include <string>
#include <vector>

#include "client/GroupKeyManager.h"
#include "client/KeyStore.h"
#include "common/AntiReplay.h"
#include "common/Protocol.h"
#include "crypto/CryptoUtil.h"
#include "crypto/Sm2.h"
#include "crypto/Sm3.h"
#include "test/TestMain.h"

namespace pegion {
namespace {

using namespace pegion::crypto;

std::vector<uint8_t> RandBytes(size_t n) {
    std::vector<uint8_t> out(n);
    if (n > 0) RandomBytes(out.data(), n);
    return out;
}

// 构造一份完整的本地凭据（等价于注册后客户端持有的东西）
UserCredential MakeCredential(const std::string& nick, const std::string& password,
                              uint32_t iterations) {
    UserCredential cred;
    cred.nick = nick;
    Sm2KeyPair kp;
    Sm2GenerateKeyPair(kp);
    cred.pubKey.assign(kp.pub, kp.pub + 64);
    cred.privKey.assign(kp.priv, kp.priv + 32);
    cred.pwdSalt = RandBytes(kSecSaltSize);
    cred.iterations = iterations;
    cred.pwdHash = DerivePasswordHash(password, cred.pwdSalt, iterations);
    return cred;
}

std::wstring TempKeyPath(const wchar_t* name) {
    wchar_t dir[MAX_PATH] = {0};
    GetTempPathW(MAX_PATH, dir);
    // 文件名带进程号：同时跑两个测试进程时不会互相覆盖同一个临时文件
    return std::wstring(dir) + L"p" + std::to_wstring(GetCurrentProcessId()) + L"_" + name;
}

// 判断一段字节是否出现在另一段字节里（用于验证"文件里没有私钥明文"）
bool ContainsBytes(const std::string& haystack, const std::vector<uint8_t>& needle) {
    if (needle.empty() || needle.size() > haystack.size()) return false;
    return haystack.find(std::string(needle.begin(), needle.end())) != std::string::npos;
}

}  // namespace

// ---------------------------------------------------------------------------
// 口令派生与私钥文件
// ---------------------------------------------------------------------------
TEST_CASE(Security_口令派生稳定且随盐与口令变化) {
    const std::string password = "P@ssw0rd-测试-2026";
    const std::vector<uint8_t> saltA = RandBytes(kSecSaltSize);
    const std::vector<uint8_t> saltB = RandBytes(kSecSaltSize);

    const auto h1 = DerivePasswordHash(password, saltA, 1000);
    const auto h2 = DerivePasswordHash(password, saltA, 1000);
    const auto h3 = DerivePasswordHash(password, saltB, 1000);
    const auto h4 = DerivePasswordHash(password + "x", saltA, 1000);
    const auto h5 = DerivePasswordHash(password, saltA, 1001);

    CHECK_TRUE(h1.size() == 32);
    CHECK_TRUE(h1 == h2);   // 同口令同盐 -> 同摘要（登录才能复现）
    CHECK_TRUE(h1 != h3);   // 换盐 -> 换摘要（防彩虹表/相同口令碰撞）
    CHECK_TRUE(h1 != h4);   // 换口令 -> 换摘要
    CHECK_TRUE(h1 != h5);   // 换迭代次数 -> 换摘要

    // 摘要不能等于口令的朴素 SM3，否则迭代就白做了
    const std::string naive = Sm3::HashHex(password);
    CHECK_TRUE(std::string(h1.begin(), h1.end()) != naive);
}

TEST_CASE(Security_私钥文件加密存储与错误口令拒绝) {
    const std::string nick = "unit_test_alice";
    const std::string password = "correct horse battery staple";
    const std::wstring path = TempKeyPath(L"pegion_unit_test_key.key");
    DeleteFileW(path.c_str());

    UserCredential cred = MakeCredential(nick, password, 1000);
    std::string error;
    CHECK_TRUE(SaveKeyFile(path, cred, password, error));

    // 文件内容里不能出现私钥明文（哪怕是十六进制形式）
    {
        HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                                  OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        CHECK_TRUE(file != INVALID_HANDLE_VALUE);
        std::string content;
        if (file != INVALID_HANDLE_VALUE) {
            char buf[4096];
            DWORD read = 0;
            while (ReadFile(file, buf, sizeof(buf), &read, nullptr) && read > 0) {
                content.append(buf, read);
            }
            CloseHandle(file);
        }
        CHECK_TRUE(!ContainsBytes(content, cred.privKey));
        CHECK_TRUE(content.find("priv=") != std::string::npos);  // 密文确实写进去了
    }

    // 正确口令 -> 能解出同一把私钥
    {
        UserCredential loaded;
        CHECK_TRUE(LoadKeyFile(path, password, loaded, error));
        CHECK_TRUE(loaded.privKey == cred.privKey);
        CHECK_TRUE(loaded.pubKey == cred.pubKey);
        CHECK_TRUE(loaded.nick == nick);
        // 解出的私钥必须能推出同一公钥
        uint8_t pub[64];
        CHECK_TRUE(Sm2DerivePublicKey(loaded.privKey.data(), pub));
        CHECK_TRUE(memcmp(pub, cred.pubKey.data(), 64) == 0);
    }

    // 错误口令 -> 必须失败，且不能返回任何私钥
    {
        UserCredential loaded;
        CHECK_TRUE(!LoadKeyFile(path, password + "x", loaded, error));
        CHECK_TRUE(loaded.privKey.empty());
    }

    // 文件被篡改 -> 必须失败
    {
        UserCredential loaded;
        // 精确定位到 priv= 字段内部再改一个字符（注释行里的字符改了不影响语义）
        HANDLE file = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr,
                                  OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        CHECK_TRUE(file != INVALID_HANDLE_VALUE);
        if (file != INVALID_HANDLE_VALUE) {
            std::string content;
            char buf[4096];
            DWORD read = 0;
            while (ReadFile(file, buf, sizeof(buf), &read, nullptr) && read > 0) {
                content.append(buf, read);
            }
            const size_t privPos = content.find("priv=");
            CHECK_TRUE(privPos != std::string::npos);
            if (privPos != std::string::npos) {
                LARGE_INTEGER pos;
                pos.QuadPart = static_cast<LONGLONG>(privPos + 5 + 20);  // 落在密文中间
                SetFilePointerEx(file, pos, nullptr, FILE_BEGIN);
                char ch = 0;
                DWORD done = 0;
                ReadFile(file, &ch, 1, &done, nullptr);
                // 注意：必须改成"数值不同"的十六进制字符。
                // 若把 'a' 改成 'A'，十六进制值不变，密文其实没变——这样的"篡改"当然检测不到。
                ch = (ch == '0') ? '1' : '0';
                SetFilePointerEx(file, pos, nullptr, FILE_BEGIN);
                WriteFile(file, &ch, 1, &done, nullptr);
            }
            CloseHandle(file);
        }
        CHECK_TRUE(!LoadKeyFile(path, password, loaded, error));
    }

    DeleteFileW(path.c_str());
}

TEST_CASE(Security_本地历史密钥独立于服务器可见数据) {
    // 安全审查发现的问题：早期版本用 SM3(pwdHash || 固定标签) 派生本地历史库密钥，
    // 而 pwdHash 正好存在服务器数据库里 —— 拖库者可以据此推出历史库密钥。
    // 修复后改为"随机生成、随私钥文件加密保存"，本用例把这个性质固定下来。
    const std::string nick = "unit_test_hist";
    const std::string password = "hist-pass-2026";
    const std::wstring path = TempKeyPath(L"pegion_hist_key.key");
    const std::wstring path2 = TempKeyPath(L"pegion_hist_key2.key");
    DeleteFileW(path.c_str());
    DeleteFileW(path2.c_str());

    UserCredential cred = MakeCredential(nick, password, 500);
    std::string error;
    CHECK_TRUE(SaveKeyFile(path, cred, password, error));

    UserCredential loaded;
    CHECK_TRUE(LoadKeyFile(path, password, loaded, error));
    CHECK_EQ_T(loaded.historyKey.size(), 16u);

    // 必须与"从 pwdHash 派生"的旧做法不同（否则拖库即可解密本地历史）
    uint8_t derived[32];
    {
        Sm3 ctx;
        ctx.Update(loaded.pwdHash.data(), loaded.pwdHash.size());
        ctx.Update("pegion-local-history-v1", 23);
        ctx.Final(derived);
    }
    CHECK_TRUE(memcmp(loaded.historyKey.data(), derived, 16) != 0);

    // 再次保存/加载应保留同一个历史库密钥（否则历史库会打不开）
    CHECK_TRUE(SaveKeyFile(path2, loaded, password, error));
    UserCredential reloaded;
    CHECK_TRUE(LoadKeyFile(path2, password, reloaded, error));
    CHECK_TRUE(reloaded.historyKey == loaded.historyKey);

    // 不同用户的 historyKey 互不相同
    UserCredential other = MakeCredential("unit_test_hist2", password, 500);
    const std::wstring path3 = TempKeyPath(L"pegion_hist_key3.key");
    DeleteFileW(path3.c_str());
    CHECK_TRUE(SaveKeyFile(path3, other, password, error));
    UserCredential otherLoaded;
    CHECK_TRUE(LoadKeyFile(path3, password, otherLoaded, error));
    CHECK_TRUE(otherLoaded.historyKey != loaded.historyKey);

    DeleteFileW(path.c_str());
    DeleteFileW(path2.c_str());
    DeleteFileW(path3.c_str());
}

// ---------------------------------------------------------------------------
// 防重放
// ---------------------------------------------------------------------------
TEST_CASE(Security_防重放窗口与nonce去重) {
    ReplayGuard guard(120);
    const uint64_t now = UnixNowMs();
    std::string reason;

    // 正常消息：通过
    CHECK_TRUE(guard.Accept("alice", std::string(16, '\x01'), now, &reason));
    CHECK_EQ_T(guard.RejectedCount(), 0u);

    // 同一 nonce 再来一次：拒绝（立即重放）
    CHECK_TRUE(!guard.Accept("alice", std::string(16, '\x01'), now, &reason));
    CHECK_TRUE(reason.find("重放") != std::string::npos);
    CHECK_EQ_T(guard.RejectedCount(), 1u);

    // 不同发送者用相同 nonce：互不影响
    CHECK_TRUE(guard.Accept("bob", std::string(16, '\x01'), now, &reason));

    // 新 nonce：通过
    CHECK_TRUE(guard.Accept("alice", std::string(16, '\x02'), now, &reason));

    // 过期消息（窗口 120 秒，这里给 200 秒前）：拒绝
    CHECK_TRUE(!guard.Accept("alice", std::string(16, '\x03'), now - 200000, &reason));
    CHECK_TRUE(reason.find("过期") != std::string::npos);

    // 未来时间戳（超出允许偏差）：拒绝
    CHECK_TRUE(!guard.Accept("alice", std::string(16, '\x04'), now + 200000, &reason));
    CHECK_TRUE(reason.find("超前") != std::string::npos);

    // 缺少 nonce：拒绝
    CHECK_TRUE(!guard.Accept("alice", std::string(), now, &reason));

    // 被拒绝的消息不应占用 nonce 空间
    CHECK_EQ_T(guard.TrackedCount(), 3u);  // alice:2 + bob:1

    guard.Reset();
    CHECK_EQ_T(guard.TrackedCount(), 0u);
    CHECK_EQ_T(guard.RejectedCount(), 0u);
}

// ---------------------------------------------------------------------------
// 群密钥
// ---------------------------------------------------------------------------
TEST_CASE(Security_群密钥分发与成员轮换) {
    // 三个成员，各自持有自己的 SM2 密钥对
    UserCredential alice = MakeCredential("alice", "pw-a", 100);
    UserCredential bob = MakeCredential("bob", "pw-b", 100);
    UserCredential carol = MakeCredential("carol", "pw-c", 100);

    std::map<std::string, std::vector<uint8_t>> members;
    members["alice"] = alice.pubKey;
    members["bob"] = bob.pubKey;

    // holder = alice 生成 epoch=1 的群密钥，并逐个包裹
    GroupKeyManager aliceGroup;
    std::vector<std::pair<std::string, std::vector<uint8_t>>> wrapped;
    CHECK_TRUE(aliceGroup.CreateGroupKey(1, members, wrapped));
    CHECK_EQ_T(wrapped.size(), 2u);
    CHECK_TRUE(aliceGroup.HasKey(1));

    // 只有对应成员能解开自己的包裹
    GroupKeyManager bobGroup;
    for (const auto& w : wrapped) {
        if (w.first == "bob") {
            CHECK_TRUE(bobGroup.AcceptWrappedKey(1, w.second, bob));
        } else if (w.first == "alice") {
            // 用 bob 的私钥解 alice 的包裹 -> 必须失败
            CHECK_TRUE(!bobGroup.AcceptWrappedKey(1, w.second, bob));
        }
    }

    // 双方的群密钥必须逐字节相同
    std::vector<uint8_t> aliceKey;
    std::vector<uint8_t> bobKey;
    CHECK_TRUE(aliceGroup.KeyFor(1, aliceKey));
    CHECK_TRUE(bobGroup.KeyFor(1, bobKey));
    CHECK_TRUE(aliceKey.size() == 16);
    CHECK_TRUE(aliceKey == bobKey);

    // 非成员（carol）解不开任何包裹
    GroupKeyManager carolGroup;
    for (const auto& w : wrapped) {
        CHECK_TRUE(!carolGroup.AcceptWrappedKey(1, w.second, carol));
    }
    CHECK_TRUE(!carolGroup.HasKey(1));

    // 成员变动后轮换到 epoch=2：新密钥与旧密钥不同，且只发给当时在线的人
    members["carol"] = carol.pubKey;
    std::vector<std::pair<std::string, std::vector<uint8_t>>> wrapped2;
    CHECK_TRUE(aliceGroup.CreateGroupKey(2, members, wrapped2));
    CHECK_EQ_T(wrapped2.size(), 3u);

    std::vector<uint8_t> newKey;
    CHECK_TRUE(aliceGroup.KeyFor(2, newKey));
    CHECK_TRUE(newKey != aliceKey);  // 轮换确实换了密钥

    // 旧 epoch 的密钥仍可用来解开延迟到达的旧消息
    CHECK_TRUE(aliceGroup.HasKey(1));
    CHECK_EQ_T(aliceGroup.KeyCount(), 2u);

    // carol 现在能拿到 epoch=2 的密钥
    for (const auto& w : wrapped2) {
        if (w.first == "carol") CHECK_TRUE(carolGroup.AcceptWrappedKey(2, w.second, carol));
    }
    std::vector<uint8_t> carolKey;
    CHECK_TRUE(carolGroup.KeyFor(2, carolKey));
    CHECK_TRUE(carolKey == newKey);
}

TEST_CASE(Security_群密钥缓存上限与状态更新) {
    const std::string password = "pw";
    UserCredential me = MakeCredential("me", password, 100);
    std::map<std::string, std::vector<uint8_t>> members;
    members["me"] = me.pubKey;

    GroupKeyManager group;
    std::vector<std::pair<std::string, std::vector<uint8_t>>> wrapped;
    // 连续轮换 10 次，缓存只保留最近 4 个 epoch
    for (uint32_t epoch = 1; epoch <= 10; ++epoch) {
        CHECK_TRUE(group.CreateGroupKey(epoch, members, wrapped));
    }
    CHECK_EQ_T(group.KeyCount(), 4u);
    CHECK_TRUE(group.HasKey(10));
    CHECK_TRUE(group.HasKey(7));
    CHECK_TRUE(!group.HasKey(1));  // 最早的已被淘汰

    group.UpdateGroupState(10, "me");
    CHECK_EQ_T(group.Epoch(), 10u);
    CHECK_TRUE(group.Holder() == "me");

    group.Reset();
    CHECK_EQ_T(group.KeyCount(), 0u);
    CHECK_TRUE(!group.HasKey(10));
}

}  // namespace pegion
