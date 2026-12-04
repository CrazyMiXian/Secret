// BigNum.cpp —— 256 位大整数与 Montgomery 模运算实现
#include "crypto/BigNum.h"

#include <cstring>

namespace pegion {
namespace crypto {
namespace {

constexpr int kLimbs = 8;  // 8 × 32 位 = 256 位

U256 MakeU32(uint32_t v) {
    U256 r;
    r.w[0] = v;
    return r;
}

}  // namespace

bool U256_IsZero(const U256& a) {
    uint32_t acc = 0;
    for (int i = 0; i < kLimbs; ++i) acc |= a.w[i];
    return acc == 0;
}

bool U256_IsOne(const U256& a) {
    if (a.w[0] != 1) return false;
    for (int i = 1; i < kLimbs; ++i) {
        if (a.w[i] != 0) return false;
    }
    return true;
}

int U256_Cmp(const U256& a, const U256& b) {
    for (int i = kLimbs - 1; i >= 0; --i) {
        if (a.w[i] != b.w[i]) return a.w[i] > b.w[i] ? 1 : -1;
    }
    return 0;
}

U256 U256_FromBytes(const uint8_t be[kU256Bytes]) {
    U256 r;
    for (int i = 0; i < kLimbs; ++i) {
        const uint8_t* p = be + (kLimbs - 1 - i) * 4;
        r.w[i] = (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
                 (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
    }
    return r;
}

void U256_ToBytes(const U256& a, uint8_t be[kU256Bytes]) {
    for (int i = 0; i < kLimbs; ++i) {
        uint8_t* p = be + (kLimbs - 1 - i) * 4;
        p[0] = static_cast<uint8_t>(a.w[i] >> 24);
        p[1] = static_cast<uint8_t>(a.w[i] >> 16);
        p[2] = static_cast<uint8_t>(a.w[i] >> 8);
        p[3] = static_cast<uint8_t>(a.w[i]);
    }
}

bool U256_FromHex(const std::string& hexIn, U256& out) {
    std::string hex = hexIn;
    if (hex.size() >= 2 && hex[0] == '0' && (hex[1] == 'x' || hex[1] == 'X')) hex = hex.substr(2);
    if (hex.empty() || hex.size() > 64) return false;
    U256 r;
    int limb = 0;
    int shift = 0;
    // 从最低位（字符串末尾）开始每 8 个十六进制字符填一个 32 位字
    for (int i = static_cast<int>(hex.size()) - 1; i >= 0; --i) {
        const char c = hex[static_cast<size_t>(i)];
        uint32_t nibble;
        if (c >= '0' && c <= '9') {
            nibble = static_cast<uint32_t>(c - '0');
        } else if (c >= 'a' && c <= 'f') {
            nibble = static_cast<uint32_t>(c - 'a' + 10);
        } else if (c >= 'A' && c <= 'F') {
            nibble = static_cast<uint32_t>(c - 'A' + 10);
        } else {
            return false;
        }
        r.w[limb] |= nibble << shift;
        shift += 4;
        if (shift == 32) {
            shift = 0;
            ++limb;
        }
    }
    out = r;
    return true;
}

std::string U256_ToHex(const U256& a) {
    static const char* kDigits = "0123456789abcdef";
    std::string out;
    out.resize(64);
    for (int i = 0; i < 64; ++i) {
        const int limb = (63 - i) / 8;
        const int shift = ((63 - i) % 8) * 4;
        out[static_cast<size_t>(i)] = kDigits[(a.w[limb] >> shift) & 0xF];
    }
    return out;
}

bool U256_IsZeroOrGE(const U256& a, const U256& modulus) {
    return U256_IsZero(a) || U256_Cmp(a, modulus) >= 0;
}

// ---------------------------------------------------------------------------
// ModArith
// ---------------------------------------------------------------------------

bool ModArith::Init(const U256& modulus) {
    n_ = modulus;
    valid_ = false;
    if (U256_IsZero(n_)) return false;
    if ((n_.w[0] & 1u) == 0) return false;  // Montgomery 要求模数为奇数
    if (U256_IsOne(n_)) return false;       // 模数为 1 时无意义

    // n0inv = -n^{-1} mod 2^32：Newton 迭代，每轮把正确位数翻倍（1→2→4→8→16→32）
    uint32_t inv = 1;
    for (int i = 0; i < 5; ++i) {
        inv *= 2u - n_.w[0] * inv;  // uint32 自然回绕即 mod 2^32
    }
    n0inv_ = static_cast<uint32_t>(0u - inv);

    // R mod n 与 R^2 mod n：从 1 出发连续倍增得到，避免手写分步取模
    U256 x = MakeU32(1);
    for (int i = 0; i < 256; ++i) x = AddMod(x, x);
    montOne_ = x;
    for (int i = 0; i < 256; ++i) x = AddMod(x, x);
    r2_ = x;

    valid_ = true;
    return true;
}

void ModArith::ReduceOnce(uint32_t t[9]) const {
    // 判断 t（9 字）是否 >= n；是则减去一次 n。
    // CIOS 保证结果 < 2n，因此一次条件减足够。
    bool ge = t[8] != 0;
    if (!ge) {
        for (int i = kLimbs - 1; i >= 0; --i) {
            if (t[i] != n_.w[i]) {
                ge = t[i] > n_.w[i];
                break;
            }
        }
    }
    if (!ge) return;

    int64_t borrow = 0;
    for (int i = 0; i < kLimbs; ++i) {
        int64_t diff = static_cast<int64_t>(t[i]) - static_cast<int64_t>(n_.w[i]) - borrow;
        if (diff < 0) {
            diff += (static_cast<int64_t>(1) << 32);
            borrow = 1;
        } else {
            borrow = 0;
        }
        t[i] = static_cast<uint32_t>(diff);
    }
    t[8] = static_cast<uint32_t>(static_cast<int64_t>(t[8]) - borrow);
}

U256 ModArith::AddMod(const U256& a, const U256& b) const {
    uint32_t t[9] = {0};
    uint64_t carry = 0;
    for (int i = 0; i < kLimbs; ++i) {
        const uint64_t s = static_cast<uint64_t>(a.w[i]) + b.w[i] + carry;
        t[i] = static_cast<uint32_t>(s);
        carry = s >> 32;
    }
    t[8] = static_cast<uint32_t>(carry);
    ReduceOnce(t);
    U256 r;
    for (int i = 0; i < kLimbs; ++i) r.w[i] = t[i];
    return r;
}

U256 ModArith::SubMod(const U256& a, const U256& b) const {
    U256 r;
    int64_t borrow = 0;
    for (int i = 0; i < kLimbs; ++i) {
        int64_t diff = static_cast<int64_t>(a.w[i]) - static_cast<int64_t>(b.w[i]) - borrow;
        if (diff < 0) {
            diff += (static_cast<int64_t>(1) << 32);
            borrow = 1;
        } else {
            borrow = 0;
        }
        r.w[i] = static_cast<uint32_t>(diff);
    }
    if (borrow != 0) {
        // 结果为负：加上模数回到 [0, n)
        uint64_t carry = 0;
        for (int i = 0; i < kLimbs; ++i) {
            const uint64_t s = static_cast<uint64_t>(r.w[i]) + n_.w[i] + carry;
            r.w[i] = static_cast<uint32_t>(s);
            carry = s >> 32;
        }
    }
    return r;
}

U256 ModArith::MulMont(const U256& a, const U256& b) const {
    // CIOS：每轮先做一次 256×32 乘加，再整体右移一个字（除以 W = 2^32）
    uint32_t t[10] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    for (int i = 0; i < kLimbs; ++i) {
        uint64_t carry = 0;
        for (int j = 0; j < kLimbs; ++j) {
            const uint64_t sum = static_cast<uint64_t>(a.w[j]) * b.w[i] + t[j] + carry;
            t[j] = static_cast<uint32_t>(sum);
            carry = sum >> 32;
        }
        {
            const uint64_t sum = static_cast<uint64_t>(t[8]) + carry;
            t[8] = static_cast<uint32_t>(sum);
            t[9] = static_cast<uint32_t>(sum >> 32);
        }

        const uint32_t m = static_cast<uint32_t>(static_cast<uint64_t>(t[0]) * n0inv_);
        uint64_t c = (static_cast<uint64_t>(t[0]) + static_cast<uint64_t>(m) * n_.w[0]) >> 32;
        for (int j = 1; j < kLimbs; ++j) {
            const uint64_t s = static_cast<uint64_t>(m) * n_.w[j] + t[j] + c;
            t[j - 1] = static_cast<uint32_t>(s);
            c = s >> 32;
        }
        {
            const uint64_t s = static_cast<uint64_t>(t[8]) + c;
            t[7] = static_cast<uint32_t>(s);
            t[8] = static_cast<uint32_t>(t[9] + static_cast<uint32_t>(s >> 32));
        }
    }

    uint32_t res[9];
    for (int i = 0; i < kLimbs; ++i) res[i] = t[i];
    res[8] = t[8];
    ReduceOnce(res);

    U256 r;
    for (int i = 0; i < kLimbs; ++i) r.w[i] = res[i];
    return r;
}

U256 ModArith::MulMod(const U256& a, const U256& b) const {
    return FromMont(MulMont(ToMont(a), ToMont(b)));
}

U256 ModArith::FromMont(const U256& a) const {
    // 乘普通域的 1：MulMont(a, 1) = a·1·R^{-1} = a·R^{-1}
    U256 plainOne;
    plainOne.w[0] = 1;
    return MulMont(a, plainOne);
}

U256 ModArith::ExpMont(const U256& baseMont, const U256& e) const {
    // 平方-乘法：从指数最高位往低位扫，先平方，再按位决定是否乘底数
    U256 result = montOne_;
    for (int i = 255; i >= 0; --i) {
        result = MulMont(result, result);
        if (((e.w[i / 32] >> (i % 32)) & 1u) != 0) {
            result = MulMont(result, baseMont);
        }
    }
    return result;
}

U256 ModArith::ExpMod(const U256& base, const U256& e) const {
    return FromMont(ExpMont(ToMont(base), e));
}

U256 ModArith::InvMod(const U256& a) const {
    // n 为素数，故 a^(n-2) ≡ a^{-1} (mod n)
    U256 e = n_;
    int64_t borrow = 2;
    for (int i = 0; i < kLimbs; ++i) {
        int64_t diff = static_cast<int64_t>(e.w[i]) - borrow;
        if (diff < 0) {
            diff += (static_cast<int64_t>(1) << 32);
            borrow = 1;
        } else {
            borrow = 0;
        }
        e.w[i] = static_cast<uint32_t>(diff);
        if (borrow == 0) break;
    }
    return ExpMod(a, e);
}

}  // namespace crypto
}  // namespace pegion
