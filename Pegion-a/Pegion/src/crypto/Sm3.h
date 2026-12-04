// Sm3.h —— SM3 密码杂凑算法（GB/T 32905-2016 / GM/T 0004-2012）
//
// 输出 256 位摘要，用于：
//   * 口令加盐摘要与私钥保护密钥的派生（迭代 SM3 充当 PBKDF）；
//   * 消息/文件完整性校验值；
//   * SM2 签名前的消息杂凑（Z_A || M）以及密钥派生函数 KDF。
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace pegion {
namespace crypto {

constexpr size_t kSm3DigestSize = 32;

class Sm3 {
public:
    Sm3() { Reset(); }

    void Reset();
    void Update(const void* data, size_t len);
    // 取摘要（自动做填充），可继续 Update 前需 Reset
    void Final(uint8_t out[kSm3DigestSize]);

    // 一次性摘要便捷函数
    static void Hash(const void* data, size_t len, uint8_t out[kSm3DigestSize]);
    static std::string HashHex(const std::string& text);

private:
    void Compress(const uint8_t block[64]);

    uint32_t v_[8];
    uint8_t buf_[64];
    size_t bufLen_;
    uint64_t totalBits_;
};

// HMAC-SM3：用 SM3 做密钥化消息认证码（GB/T 15852.2 的国密 HMAC）
// 用于保护「不含签名的静态数据」的完整性，例如加密后的私钥文件。
void HmacSm3(const void* key, size_t keyLen, const void* data, size_t len,
             uint8_t out[kSm3DigestSize]);

}  // namespace crypto
}  // namespace pegion
