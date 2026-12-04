// CryptoTests.cpp —— 国密算法与安全机制的自动化测试
//
// 测试策略（对应课设报告 6.1 节「测试方法与用例」）：
//   1. 优先使用国家标准给出的测试向量（GB/T 32905 的 SM3、GB/T 32907 的 SM4、
//      GB/T 32918.2 的 SM2 签名示例）——只要实现与标准向量逐字节一致，
//      就说明算法在数学上没有偏差，而不是「自己和自己对得上」；
//   2. 其次验证安全性质：篡改必须被发现、重放必须被拒绝、伪造必须失败；
//   3. 所有用例都无需人工输入，结果可自动判定。
#include <cstring>
#include <string>
#include <vector>

#include "crypto/BigNum.h"
#include "crypto/CryptoUtil.h"
#include "crypto/Sm2.h"
#include "crypto/Sm3.h"
#include "crypto/Sm4.h"
#include "test/TestMain.h"

namespace pegion {
namespace {

using namespace pegion::crypto;

std::vector<uint8_t> HexToBytes(const char* hex) {
    std::vector<uint8_t> v;
    FromHex(hex, v);
    return v;
}

std::string BytesToHex(const uint8_t* p, size_t n) { return ToHex(p, n); }

}  // namespace

// ---------------------------------------------------------------------------
// SM3 摘要
// ---------------------------------------------------------------------------
TEST_CASE(Crypto_SM3_标准测试向量) {
    // GB/T 32905-2016 附录 A 的三组示例
    CHECK_TRUE(Sm3::HashHex("") ==
               "1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b");
    CHECK_TRUE(Sm3::HashHex("abc") ==
               "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0");

    std::string abcd;
    for (int i = 0; i < 16; ++i) abcd += "abcd";
    CHECK_TRUE(Sm3::HashHex(abcd) ==
               "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732");

    // 中文 UTF-8 输入（验证多字节与长度填充的正确性）
    CHECK_TRUE(Sm3::HashHex("安全即时通信") ==
               "87cb253244ddd6f505a3b25dadb6561225f79cb5d3d6a3f0bc8575d2be7caa62");
}

TEST_CASE(Crypto_SM3_分段更新与一次性结果一致) {
    // 流式计算必须与一次性计算等价（报文/文件分块哈希都依赖这一点）
    std::string data;
    for (int i = 0; i < 1000; ++i) data.push_back(static_cast<char>(i * 7 + 3));

    uint8_t whole[32];
    Sm3::Hash(data.data(), data.size(), whole);

    uint8_t piecewise[32];
    Sm3 ctx;
    size_t off = 0;
    size_t step = 1;
    while (off < data.size()) {
        const size_t n = (off + step) <= data.size() ? step : (data.size() - off);
        ctx.Update(data.data() + off, n);
        off += n;
        step = step * 2 + 1;  // 故意用不规则的块长
    }
    ctx.Final(piecewise);

    CHECK_TRUE(memcmp(whole, piecewise, 32) == 0);
}

// ---------------------------------------------------------------------------
// SM4 分组密码
// ---------------------------------------------------------------------------
TEST_CASE(Crypto_SM4_标准测试向量) {
    // GB/T 32907-2016 附录 A.1：密钥与明文相同
    const auto keyBytes = HexToBytes("0123456789abcdeffedcba9876543210");
    uint8_t key[16];
    memcpy(key, keyBytes.data(), 16);
    uint8_t buf[16];
    memcpy(buf, keyBytes.data(), 16);

    Sm4 sm4(key);
    uint8_t ct[16];
    sm4.EncryptBlock(buf, ct);
    CHECK_TRUE(BytesToHex(ct, 16) == "681edf34d206965e86b3e94f536e4246");

    uint8_t back[16];
    sm4.DecryptBlock(ct, back);
    CHECK_TRUE(memcmp(back, key, 16) == 0);

    // GB/T 32907-2016 附录 A.2：同一明文连续加密 100 万次的中间值
    memcpy(buf, key, 16);
    for (int i = 0; i < 1000000; ++i) sm4.EncryptBlock(buf, buf);
    CHECK_TRUE(BytesToHex(buf, 16) == "595298c7c6fd271f0402f804c33d3f66");
}

TEST_CASE(Crypto_SM4_CBC往返与填充) {
    uint8_t key[16];
    uint8_t iv[16];
    for (int i = 0; i < 16; ++i) {
        key[i] = static_cast<uint8_t>(i * 11 + 1);
        iv[i] = static_cast<uint8_t>(255 - i);
    }

    // 覆盖三种长度：空、整除 16、非整除
    const size_t lens[] = {0, 16, 21, 64, 200};
    for (size_t len : lens) {
        std::vector<uint8_t> plain(len);
        for (size_t i = 0; i < len; ++i) plain[i] = static_cast<uint8_t>(i * 13 + 7);

        std::vector<uint8_t> cipher = Sm4CbcEncrypt(key, iv, plain.data(), plain.size());
        // PKCS#7 一定比明文长，且是 16 的整数倍
        CHECK_TRUE(cipher.size() > plain.size());
        CHECK_TRUE(cipher.size() % 16 == 0);

        std::vector<uint8_t> out;
        CHECK_TRUE(Sm4CbcDecrypt(key, iv, cipher.data(), cipher.size(), out));
        CHECK_TRUE(out == plain);
    }
}

TEST_CASE(Crypto_SM4_CBC篡改与错误密钥必须失败) {
    uint8_t key[16];
    uint8_t iv[16];
    for (int i = 0; i < 16; ++i) {
        key[i] = static_cast<uint8_t>(i + 1);
        iv[i] = static_cast<uint8_t>(i * 3);
    }
    std::vector<uint8_t> plain(40, 0x5A);
    auto cipher = Sm4CbcEncrypt(key, iv, plain.data(), plain.size());

    // 篡改最后一个密文块 -> 填充校验必然失败
    auto tampered = cipher;
    tampered.back() ^= 0xFF;
    std::vector<uint8_t> out;
    CHECK_TRUE(!Sm4CbcDecrypt(key, iv, tampered.data(), tampered.size(), out));

    // 错误密钥 -> 填充校验大概率失败（这里选取的密钥一定失败）
    uint8_t wrongKey[16];
    memcpy(wrongKey, key, 16);
    wrongKey[0] ^= 0x80;
    CHECK_TRUE(!Sm4CbcDecrypt(wrongKey, iv, cipher.data(), cipher.size(), out));

    // 长度不是 16 的倍数 -> 直接拒绝
    CHECK_TRUE(!Sm4CbcDecrypt(key, iv, cipher.data(), cipher.size() - 1, out));
}

TEST_CASE(Crypto_SM4_CTR加解密可逆且长度不变) {
    uint8_t key[16];
    uint8_t ctr[16] = {0};
    for (int i = 0; i < 16; ++i) key[i] = static_cast<uint8_t>(i * 5 + 1);

    std::vector<uint8_t> plain(1000);
    for (size_t i = 0; i < plain.size(); ++i) plain[i] = static_cast<uint8_t>(i);

    std::vector<uint8_t> cipher(plain.size());
    Sm4CtrCrypt(key, ctr, plain.data(), plain.size(), cipher.data());
    CHECK_TRUE(cipher != plain);  // 确实被加密

    std::vector<uint8_t> back(plain.size());
    Sm4CtrCrypt(key, ctr, cipher.data(), cipher.size(), back.data());
    CHECK_TRUE(back == plain);  // 同一计数器可还原
}

// ---------------------------------------------------------------------------
// 大整数模运算
// ---------------------------------------------------------------------------
TEST_CASE(Crypto_BigNum_模运算自检) {
    U256 p;
    U256_FromHex("FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF", p);
    ModArith mp;
    CHECK_TRUE(mp.Init(p));

    const auto aBytes = HexToBytes("3B8C6A1D2E5F4079A1B2C3D4E5F60718293A4B5C6D7E8F9012345678");
    U256 a = U256_FromBytes(aBytes.data());
    U256 b;
    U256_FromHex("7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", b);

    // (a * b) / b == a
    const U256 product = mp.MulMod(a, b);
    const U256 invB = mp.InvMod(b);
    CHECK_TRUE(U256_Cmp(mp.MulMod(product, invB), a) == 0);

    // (a + b) - b == a
    CHECK_TRUE(U256_Cmp(mp.SubMod(mp.AddMod(a, b), b), a) == 0);

    // a^(p-1) == 1（费马小定理，验证模幂实现）
    U256 e = p;
    e.w[0] -= 1;  // p-1，p 的末字远大于 1，不会借位
    U256 one;
    one.w[0] = 1;
    CHECK_TRUE(U256_Cmp(mp.ExpMod(a, e), one) == 0);

    // ToMont / FromMont 往返
    CHECK_TRUE(U256_Cmp(mp.FromMont(mp.ToMont(a)), a) == 0);

    // 十六进制与字节序往返
    uint8_t be[32];
    U256_ToBytes(a, be);
    CHECK_TRUE(memcmp(be, aBytes.data(), 32) == 0);
}

// ---------------------------------------------------------------------------
// SM2 椭圆曲线
// ---------------------------------------------------------------------------
TEST_CASE(Crypto_SM2_标量乘与标准示例公钥一致) {
    // GB/T 32918.5 给出的示例私钥及其公钥
    const auto priv = HexToBytes("3945208F7B2144B13F36E38AC6D39F95889393692860B51A42FB81EF4DF7C5B8");
    uint8_t pub[64];
    CHECK_TRUE(Sm2DerivePublicKey(priv.data(), pub));
    CHECK_TRUE(BytesToHex(pub, 64) ==
               "09f9df311e5421a150dd7d161e4bc5c672179fad1833fc076bb08ff356f35020"
               "ccea490ce26775a52dc6ea718cc1aa600aed05fbf35e084a6632f6072da9ad13");
    CHECK_TRUE(Sm2ValidatePublicKey(pub));

    // 小标量也逐一核对（1G = 基点本身）
    struct Case {
        const char* k;
        const char* xy;
    } cases[] = {
        {"1",
         "32c4ae2c1f1981195f9904466a39c9948fe30bbff2660be1715a4589334c74c7"
         "bc3736a2f4f6779c59bdcee36b692153d0a9877cc62a474002df32e52139f0a0"},
        {"2",
         "56cefd60d7c87c000d58ef57fa73ba4d9c0dfa08c08a7331495c2e1da3f2bd52"
         "31b7e7e6cc8189f668535ce0f8eaf1bd6de84c182f6c8e716f780d3a970a23c3"},
        {"3",
         "a97f7cd4b3c993b4be2daa8cdb41e24ca13f6bd945302244e26918f1d0509ebf"
         "530b5dd88c688ef5ccc5cec08a72150f7c400ee5cd045292aaacdd037458f6e6"},
    };
    for (const auto& c : cases) {
        U256 k;
        U256_FromHex(c.k, k);
        uint8_t d[32];
        U256_ToBytes(k, d);
        uint8_t q[64];
        CHECK_TRUE(Sm2DerivePublicKey(d, q));
        CHECK_TRUE(BytesToHex(q, 64) == std::string(c.xy));
    }
}

TEST_CASE(Crypto_SM2_标准签名测试向量) {
    // GB/T 32918.2-2016 附录 A.2：固定 d、k 与消息后，r、s 必须与标准完全一致
    const auto priv = HexToBytes("3945208F7B2144B13F36E38AC6D39F95889393692860B51A42FB81EF4DF7C5B8");
    const auto pub = HexToBytes(
        "09F9DF311E5421A150DD7D161E4BC5C672179FAD1833FC076BB08FF356F35020"
        "CCEA490CE26775A52DC6EA718CC1AA600AED05FBF35E084A6632F6072DA9AD13");
    const auto k = HexToBytes("59276E27D506861A16680F3AD9C02DCCEF3CC1FA3CDBE4CE6D54B80DEAC1BC21");
    const std::string msg = "message digest";

    uint8_t sig[64];
    CHECK_TRUE(Sm2SignWithK(priv.data(), pub.data(), reinterpret_cast<const uint8_t*>(msg.data()),
                            msg.size(), k.data(), sig));
    CHECK_TRUE(BytesToHex(sig, 32) ==
               "f5a03b0648d2c4630eeac513e1bb81a15944da3827d5b74143ac7eaceee720b3");
    CHECK_TRUE(BytesToHex(sig + 32, 32) ==
               "b1b6aa29df212fd8763182bc0d421ca1bb9038fd1f7f42d4840b69c485bbc1aa");

    // 用同一签名值验签必须通过
    CHECK_TRUE(Sm2Verify(pub.data(), reinterpret_cast<const uint8_t*>(msg.data()), msg.size(),
                         sig));
}

TEST_CASE(Crypto_SM2_签名验签与篡改检测) {
    Sm2KeyPair kp;
    CHECK_TRUE(Sm2GenerateKeyPair(kp));
    CHECK_TRUE(Sm2ValidatePublicKey(kp.pub));

    const std::string msg = "转账 100 元给 Bob（示例消息）";
    uint8_t sig[64];
    CHECK_TRUE(Sm2Sign(kp.priv, kp.pub, reinterpret_cast<const uint8_t*>(msg.data()), msg.size(),
                       sig));
    CHECK_TRUE(Sm2Verify(kp.pub, reinterpret_cast<const uint8_t*>(msg.data()), msg.size(), sig));

    // 篡改消息 -> 验签失败
    std::string tampered = msg;
    tampered[0] = 'X';
    CHECK_TRUE(!Sm2Verify(kp.pub, reinterpret_cast<const uint8_t*>(tampered.data()),
                          tampered.size(), sig));

    // 篡改签名 -> 验签失败
    uint8_t badSig[64];
    memcpy(badSig, sig, 64);
    badSig[20] ^= 0x01;
    CHECK_TRUE(!Sm2Verify(kp.pub, reinterpret_cast<const uint8_t*>(msg.data()), msg.size(),
                          badSig));

    // 用别人的公钥验签 -> 失败（身份伪造）
    Sm2KeyPair other;
    CHECK_TRUE(Sm2GenerateKeyPair(other));
    CHECK_TRUE(!Sm2Verify(other.pub, reinterpret_cast<const uint8_t*>(msg.data()), msg.size(),
                          sig));

    // r = 0 的非法签名必须被拒绝，而不是当成有效
    uint8_t zeroSig[64] = {0};
    CHECK_TRUE(!Sm2Verify(kp.pub, reinterpret_cast<const uint8_t*>(msg.data()), msg.size(),
                          zeroSig));
}

TEST_CASE(Crypto_SM2_加密解密与篡改检测) {
    Sm2KeyPair kp;
    CHECK_TRUE(Sm2GenerateKeyPair(kp));

    const std::string secret = "this-is-a-16b-key";  // 模拟待包裹的 SM4 会话密钥
    const auto cipher = Sm2Encrypt(kp.pub, reinterpret_cast<const uint8_t*>(secret.data()),
                                   secret.size());
    CHECK_TRUE(cipher.size() == secret.size() + kSm2CipherOverhead);
    CHECK_TRUE(cipher[0] == 0x04);  // 未压缩点前缀

    std::vector<uint8_t> plain;
    CHECK_TRUE(Sm2Decrypt(kp.priv, cipher.data(), cipher.size(), plain));
    CHECK_TRUE(std::string(plain.begin(), plain.end()) == secret);

    // 篡改 C2（正文）-> C3 校验失败
    auto tampered = cipher;
    tampered.back() ^= 0x01;
    CHECK_TRUE(!Sm2Decrypt(kp.priv, tampered.data(), tampered.size(), plain));

    // 篡改 C3（摘要）-> 校验失败
    auto tampered2 = cipher;
    tampered2[kSm2C1Size] ^= 0x01;
    CHECK_TRUE(!Sm2Decrypt(kp.priv, tampered2.data(), tampered2.size(), plain));

    // 篡改 C1 -> C1 不在曲线上，直接拒绝（防无效曲线攻击）
    auto tampered3 = cipher;
    tampered3[1] ^= 0x01;
    CHECK_TRUE(!Sm2Decrypt(kp.priv, tampered3.data(), tampered3.size(), plain));

    // 用别人的私钥解密 -> 失败
    Sm2KeyPair other;
    CHECK_TRUE(Sm2GenerateKeyPair(other));
    CHECK_TRUE(!Sm2Decrypt(other.priv, cipher.data(), cipher.size(), plain));
}

TEST_CASE(Crypto_SM2_公钥指纹稳定且随公钥变化) {
    Sm2KeyPair a;
    Sm2KeyPair b;
    CHECK_TRUE(Sm2GenerateKeyPair(a));
    CHECK_TRUE(Sm2GenerateKeyPair(b));

    const std::string fa1 = Sm2PublicKeyFingerprint(a.pub);
    const std::string fa2 = Sm2PublicKeyFingerprint(a.pub);
    const std::string fb = Sm2PublicKeyFingerprint(b.pub);

    CHECK_TRUE(fa1.size() == 16);  // 8 字节 = 16 个十六进制字符
    CHECK_TRUE(fa1 == fa2);        // 同一公钥指纹稳定
    CHECK_TRUE(fa1 != fb);         // 不同公钥指纹不同
}

// ---------------------------------------------------------------------------
// 随机数
// ---------------------------------------------------------------------------
TEST_CASE(Crypto_随机数质量) {
    uint8_t buf[32] = {0};
    uint8_t prev[32] = {0};
    int duplicates = 0;
    for (int i = 0; i < 200; ++i) {
        CHECK_TRUE(RandomBytes(buf, sizeof(buf)));
        if (i > 0 && memcmp(buf, prev, sizeof(buf)) == 0) ++duplicates;
        memcpy(prev, buf, sizeof(buf));
    }
    CHECK_EQ_T(duplicates, 0);

    // 不该出现全 0（概率 2^-256，实际上意味着随机源失效）
    uint8_t zero[32] = {0};
    CHECK_TRUE(memcmp(buf, zero, 32) != 0);

    // 区间随机数必须落在 [0, upper)
    U256 upper;
    U256_FromHex("1000", upper);
    for (int i = 0; i < 50; ++i) {
        U256 v;
        CHECK_TRUE(RandomU256Below(upper, v));
        CHECK_TRUE(U256_Cmp(v, upper) < 0);
    }
}

}  // namespace pegion
