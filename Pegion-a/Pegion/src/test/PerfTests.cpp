// PerfTests.cpp —— 密码算法性能与协议开销测量
//
// 课设报告第 6 章要求「从通信量、计算量等方面测试系统的开销」，
// 这里的用例把关键指标全部实测出来并打印，报告里的数据表就取自本文件的输出。
//
// 测量方法：
//   * 用 QueryPerformanceCounter 计时（微秒级精度），每项都先跑一次预热；
//   * 吞吐类指标取多次重复的平均值，避免单次抖动；
//   * 开销比 = 密文长度 / 明文长度，按真实协议字段计算（含 IV、密钥包裹、签名、摘要）。
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "common/Protocol.h"
#include "crypto/CryptoUtil.h"
#include "crypto/Sm2.h"
#include "crypto/Sm3.h"
#include "crypto/Sm4.h"
#include "test/TestMain.h"

namespace pegion {
namespace {

using namespace pegion::crypto;

double NowMicros() {
    LARGE_INTEGER freq;
    LARGE_INTEGER counter;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&counter);
    return static_cast<double>(counter.QuadPart) * 1000000.0 /
           static_cast<double>(freq.QuadPart);
}

// 计时：跑 rounds 次 fn()，返回每次的平均微秒数
template <typename Fn>
double AvgMicros(int rounds, Fn fn) {
    fn();  // 预热（首次调用可能触发静态初始化）
    const double start = NowMicros();
    for (int i = 0; i < rounds; ++i) fn();
    const double elapsed = NowMicros() - start;
    return elapsed / static_cast<double>(rounds);
}

}  // namespace

TEST_CASE(Perf_密码算法性能) {
    std::printf("\n    ---- 密码算法性能实测（本机，Release x64）----\n");

    // SM3 吞吐：1 MB 数据
    {
        std::vector<uint8_t> data(1024 * 1024);
        for (size_t i = 0; i < data.size(); ++i) data[i] = static_cast<uint8_t>(i * 31 + 7);
        const double us = AvgMicros(20, [&]() {
            uint8_t digest[32];
            Sm3::Hash(data.data(), data.size(), digest);
        });
        const double mbps = 1.0 / (us / 1000000.0);
        std::printf("    SM3  : %8.2f us/MB  → %7.1f MB/s\n", us, mbps);
        CHECK_TRUE(us > 0.0);
    }

    // SM4 吞吐：CBC 加密 1 MB
    {
        uint8_t key[16] = {0};
        uint8_t iv[16] = {0};
        for (int i = 0; i < 16; ++i) {
            key[i] = static_cast<uint8_t>(i + 1);
            iv[i] = static_cast<uint8_t>(255 - i);
        }
        std::vector<uint8_t> data(1024 * 1024, 0x5A);
        const double us = AvgMicros(20, [&]() {
            std::vector<uint8_t> cipher = Sm4CbcEncrypt(key, iv, data.data(), data.size());
            (void)cipher;
        });
        std::printf("    SM4  : %8.2f us/MB  → %7.1f MB/s（CBC 加密）\n", us,
                    1.0 / (us / 1000000.0));
        CHECK_TRUE(us > 0.0);
    }

    // SM2 密钥生成 / 签名 / 验签 / 加密 / 解密
    {
        Sm2KeyPair kp;
        CHECK_TRUE(Sm2GenerateKeyPair(kp));
        const std::string message = "SM2 性能测试消息：安全即时通信课程设计";
        uint8_t sig[64];

        const double keygenUs = AvgMicros(20, [&]() {
            Sm2KeyPair tmp;
            Sm2GenerateKeyPair(tmp);
        });
        const double signUs = AvgMicros(30, [&]() {
            Sm2Sign(kp.priv, kp.pub, reinterpret_cast<const uint8_t*>(message.data()),
                    message.size(), sig);
        });
        const double verifyUs = AvgMicros(30, [&]() {
            Sm2Verify(kp.pub, reinterpret_cast<const uint8_t*>(message.data()), message.size(), sig);
        });
        std::vector<uint8_t> cipher;
        const double encUs = AvgMicros(30, [&]() {
            cipher = Sm2Encrypt(kp.pub, reinterpret_cast<const uint8_t*>(message.data()),
                                message.size());
        });
        std::vector<uint8_t> plain;
        const double decUs = AvgMicros(30, [&]() {
            Sm2Decrypt(kp.priv, cipher.data(), cipher.size(), plain);
        });

        std::printf("    SM2  : 密钥生成 %.2f us | 签名 %.2f us | 验签 %.2f us | "
                    "加密 %.2f us | 解密 %.2f us\n",
                    keygenUs, signUs, verifyUs, encUs, decUs);
        std::printf("    SM2  : 签名吞吐约 %.0f 次/秒，验签约 %.0f 次/秒\n", 1e6 / signUs,
                    1e6 / verifyUs);
        CHECK_TRUE(signUs > 0.0 && verifyUs > 0.0);
    }

    // 协议开销：一条中文测试消息（UTF-8 共 84 字节，与报告 6.4 节数据对应）经完整加密链路后的体积
    {
        uint8_t key[16];
        for (int i = 0; i < 16; ++i) key[i] = static_cast<uint8_t>(i * 3 + 1);
        Sm2KeyPair kp;
        CHECK_TRUE(Sm2GenerateKeyPair(kp));

        const std::string text = "你好，这是一条用于测量通信量开销的测试消息，约六十字节。";  // UTF-8 共 84 字节
        const std::vector<uint8_t> cipher =
            Sm4CbcEncryptAutoIv(key, reinterpret_cast<const uint8_t*>(text.data()), text.size());
        const std::vector<uint8_t> wrappedKey = Sm2Encrypt(kp.pub, key, sizeof(key));

        SecureMessage message;
        message.msgId = 1;
        message.timestamp = 1700000000000ULL;
        message.epoch = 0;
        message.nonce.assign(16, 'n');
        message.encKey.assign(wrappedKey.begin(), wrappedKey.end());
        message.cipher.assign(cipher.begin(), cipher.end());
        message.signature.assign(64, 's');  // SM2 签名固定 64 字节
        message.digest.assign(32, 'd');     // SM3 摘要固定 32 字节

        PacketWriter writer;
        writer.PutStr("bob");
        PutSecureMessage(writer, message);
        const size_t packed = writer.Size();
        const double ratio = static_cast<double>(packed) / static_cast<double>(text.size());

        std::printf("    ---- 通信量开销 ----\n");
        std::printf("    明文 %zu 字节 → SM4 密文 %zu 字节（含 16 字节 IV）\n", text.size(),
                    cipher.size());
        std::printf("    SM2 密钥包裹 %zu 字节（C1 65 + C3 32 + C2 16）\n", wrappedKey.size());
        std::printf("    完整报文 %zu 字节（含 nonce/签名/摘要/字段长度前缀）\n", packed);
        std::printf("    开销比 %.2f 倍；每条约固定多出 %zu 字节\n", ratio, packed - text.size());
        CHECK_TRUE(packed > text.size());
        // 单条消息的固定开销主要由 SM2 包裹(113)、签名(64)、摘要(32) 构成
        CHECK_TRUE(packed - text.size() > 200);
    }

    // 群聊消息的开销（不需要 SM2 包裹会话密钥，只多出签名与摘要）
    {
        uint8_t key[16] = {0};
        const std::string text = "群聊消息开销测量：这条消息使用共享群密钥加密。";
        const std::vector<uint8_t> cipher =
            Sm4CbcEncryptAutoIv(key, reinterpret_cast<const uint8_t*>(text.data()), text.size());
        SecureMessage message;
        message.nonce.assign(16, 'n');
        message.cipher.assign(cipher.begin(), cipher.end());
        message.signature.assign(64, 's');
        message.digest.assign(32, 'd');
        PacketWriter writer;
        PutSecureMessage(writer, message);
        std::printf("    群聊：明文 %zu 字节 → 报文 %zu 字节（省掉了 SM2 密钥包裹）\n", text.size(),
                    writer.Size());
        CHECK_TRUE(writer.Size() > text.size());
    }
}

}  // namespace pegion
