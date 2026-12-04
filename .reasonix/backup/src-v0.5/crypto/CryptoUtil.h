// CryptoUtil.h —— 密码学公共工具：安全随机数、十六进制编解码、常量时间比较
//
// 随机数来源是 Windows 内核 CSPRNG（BCryptGenRandom），
// 绝不能用 rand()/GetTickCount()——后者可预测，会让 SM2 私钥与 IV 完全失效。
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "crypto/BigNum.h"

namespace pegion {
namespace crypto {

// 填充 len 字节密码学安全随机数；失败返回 false（此时调用方必须放弃本次操作）
bool RandomBytes(uint8_t* out, size_t len);

// 生成 [1, upperExclusive) 区间的随机数（SM2 私钥/临时密钥都用它）
bool RandomU256Below(const U256& upperExclusive, U256& out);

// 安全清零：避免编译器把 memset 优化掉
void SecureZero(void* p, size_t n);

// 十六进制编解码
std::string ToHex(const uint8_t* data, size_t len);
std::string ToHex(const std::vector<uint8_t>& data);
bool FromHex(const std::string& hex, std::vector<uint8_t>& out);

// 常量时间比较（防时序侧信道）；长度不同直接返回 false
bool ConstantTimeEqual(const uint8_t* a, const uint8_t* b, size_t len);

}  // namespace crypto
}  // namespace pegion
