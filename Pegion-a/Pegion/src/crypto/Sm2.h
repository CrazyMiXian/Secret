// Sm2.h —— SM2 椭圆曲线公钥密码算法（GB/T 32918 / GM/T 0003）
//
// 本工程用到它的三个能力：
//   * 数字签名/验签 —— 登录挑战响应（证明私钥持有）、消息不可否认性；
//   * 公钥加密     —— 包裹 SM4 会话密钥/群密钥/文件密钥（SM2 只加密短数据）；
//   * 公钥指纹     —— 界面上展示 SM3(公钥) 前 8 字节，供用户核对对端身份。
//
// 实现要点（对应课设报告 5.2 节）：
//   * 曲线采用 GM/T 0003.5 推荐参数，签名前按标准计算 Z_A（用户标识默认
//     "1234567812345678"）；
//   * 点运算在 Jacobian 投影坐标 + Montgomery 域中完成，一次标量乘只需一次
//     模逆（转仿射时），256 位标量乘约 5000 次模乘；
//   * 密文格式为 C1 || C3 || C2（新标准格式），C1 为未压缩点 0x04||x||y。
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace pegion {
namespace crypto {

constexpr size_t kSm2PrivKeySize = 32;
constexpr size_t kSm2PubKeySize = 64;     // x || y（不含 0x04 前缀）
constexpr size_t kSm2SignatureSize = 64;  // r || s
constexpr size_t kSm2C1Size = 65;         // 0x04 || x || y
// 密文相对明文的固定开销：C1(65) + C3(32)
constexpr size_t kSm2CipherOverhead = kSm2C1Size + 32;

struct Sm2KeyPair {
    uint8_t priv[kSm2PrivKeySize];
    uint8_t pub[kSm2PubKeySize];
};

// 生成密钥对（私钥取自 [1, n-2]，用系统 CSPRNG）
bool Sm2GenerateKeyPair(Sm2KeyPair& out);

// 由私钥推导公钥
bool Sm2DerivePublicKey(const uint8_t priv[kSm2PrivKeySize], uint8_t pub[kSm2PubKeySize]);

// 校验公钥是否为曲线上的合法点（收到对端公钥时必须先校验，否则可能被
// 无效曲线攻击）
bool Sm2ValidatePublicKey(const uint8_t pub[kSm2PubKeySize]);

// 签名/验签（签名值 64 字节 = r || s，大端）
bool Sm2Sign(const uint8_t priv[kSm2PrivKeySize], const uint8_t pub[kSm2PubKeySize],
             const uint8_t* msg, size_t len, uint8_t sig[kSm2SignatureSize]);
bool Sm2Verify(const uint8_t pub[kSm2PubKeySize], const uint8_t* msg, size_t len,
               const uint8_t sig[kSm2SignatureSize]);

// 用指定随机数 k 签名：仅供标准测试向量验证使用（生产代码必须用 Sm2Sign 内部
// 生成的随机 k，否则重用 k 会直接泄露私钥）
bool Sm2SignWithK(const uint8_t priv[kSm2PrivKeySize], const uint8_t pub[kSm2PubKeySize],
                  const uint8_t* msg, size_t len, const uint8_t k[kSm2PrivKeySize],
                  uint8_t sig[kSm2SignatureSize]);

// 计算 e = SM3(Z_A || M)，供测试与交叉验证使用
void Sm2ComputeE(const uint8_t pub[kSm2PubKeySize], const uint8_t* msg, size_t len,
                 uint8_t out[32]);

// 公钥加密/私钥解密
std::vector<uint8_t> Sm2Encrypt(const uint8_t pub[kSm2PubKeySize], const uint8_t* msg, size_t len);
bool Sm2Decrypt(const uint8_t priv[kSm2PrivKeySize], const uint8_t* cipher, size_t len,
                std::vector<uint8_t>& out);

// 公钥指纹（SM3(公钥) 前 8 字节的十六进制，16 个字符）
std::string Sm2PublicKeyFingerprint(const uint8_t pub[kSm2PubKeySize]);

}  // namespace crypto
}  // namespace pegion
