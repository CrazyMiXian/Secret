// BigNum.h —— 256 位大整数与模运算（SM2 的算术底座）
//
// 设计说明（对应课设报告 5.2 节「密码算法实现」）：
//   * 用 8 个 32 位字（小端）表示一个 256 位无符号整数，中间结果一律用
//     uint64_t 承载，因此**不依赖任何编译器内建函数**（_umul128 之类），
//     Win32 / x64 两种配置都能编译；
//   * 模乘采用 Montgomery 算法（CIOS，Coarsely Integrated Operand Scanning），
//     把「除法约减」换成「移位 + 乘加」，比教科书里的移位减法快两个数量级；
//   * SM2 用到的两个模数 p、n 都是奇素数，因此可复用同一套
//     ModArith 上下文：模逆直接由 a^(m-2) 求出（费马小定理）。
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace pegion {
namespace crypto {

// 256 位无符号整数，w[0] 是最低 32 位（小端字序）
struct U256 {
    uint32_t w[8] = {0, 0, 0, 0, 0, 0, 0, 0};
};

constexpr size_t kU256Bytes = 32;

bool U256_IsZero(const U256& a);
bool U256_IsOne(const U256& a);
int U256_Cmp(const U256& a, const U256& b);  // a<b 返回 -1，相等 0，a>b 返回 1

// 大端（网络序）字节序与 U256 互转：密码算法里所有外部数据都是大端
U256 U256_FromBytes(const uint8_t be[kU256Bytes]);
void U256_ToBytes(const U256& a, uint8_t be[kU256Bytes]);

// 十六进制字符串互转（便于标准测试向量与日志阅读）
bool U256_FromHex(const std::string& hex, U256& out);
std::string U256_ToHex(const U256& a);

// 判断是否为 0 或 >= modulus 的辅助（SM2 校验私钥、坐标合法性时用）
bool U256_IsZeroOrGE(const U256& a, const U256& modulus);

// ---------------------------------------------------------------------------
// 模运算上下文：绑定一个 256 位奇数模数
// ---------------------------------------------------------------------------
// 典型用法（SM2）：
//   ModArith mp; mp.Init(SM2_P);
//   U256 xm = mp.ToMont(x);                       // 转到 Montgomery 域
//   U256 r  = mp.MulMont(xm, ym);                 // 域内乘法
//   U256 x  = mp.FromMont(r);                     // 转回普通域
class ModArith {
public:
    ModArith() = default;

    // 初始化模数；要求 modulus 为奇数且 >= 2^255（SM2 的 p、n 均满足）。
    // 返回 false 表示模数不合法，此后所有运算结果都不可信。
    bool Init(const U256& modulus);

    bool Valid() const { return valid_; }
    const U256& Modulus() const { return n_; }

    // 普通域加/减（自动环绕到 [0, n)）
    U256 AddMod(const U256& a, const U256& b) const;
    U256 SubMod(const U256& a, const U256& b) const;
    // 普通域乘（内部做一次 Montgomery 域往返，仅供少量非热点路径使用）
    U256 MulMod(const U256& a, const U256& b) const;

    // Montgomery 域转换与乘法（曲线点运算的热点路径）
    // 注意：FromMont 必须乘「普通域的 1」而不是「Montgomery 域的 1」——
    // MulMont(x, 1) = x·1·R^{-1}，正好把 x 从 Montgomery 域还原回普通域。
    U256 ToMont(const U256& a) const { return MulMont(a, r2_); }
    U256 FromMont(const U256& a) const;
    U256 MulMont(const U256& aMont, const U256& bMont) const;

    // 模幂：e 为普通域大整数，返回 Montgomery 域结果（调用方自行 FromMont）
    U256 ExpMont(const U256& baseMont, const U256& e) const;

    // 模逆（普通域进出）：a^(n-2) mod n，要求 n 为素数且 a != 0
    U256 InvMod(const U256& a) const;

    // 模幂便捷入口：返回普通域结果
    U256 ExpMod(const U256& base, const U256& e) const;

private:
    // 9 字（288 位）临时值的一位条件减去模数，专供 AddMod/CIOS 收尾使用
    void ReduceOnce(uint32_t t[9]) const;

    U256 n_;
    U256 r2_;      // R^2 mod n，用于普通域 -> Montgomery 域
    U256 montOne_;  // Montgomery 域的 1，即 R mod n（ExpMont 的初值）
    uint32_t n0inv_ = 0;  // -n^{-1} mod 2^32
    bool valid_ = false;
};

}  // namespace crypto
}  // namespace pegion
