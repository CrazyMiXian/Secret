// CryptoUtil.cpp —— 安全随机数、编码与常量时间比较
#include "crypto/CryptoUtil.h"

#include <windows.h>
#include <bcrypt.h>

#include <cstring>

#pragma comment(lib, "bcrypt.lib")

namespace pegion {
namespace crypto {

bool RandomBytes(uint8_t* out, size_t len) {
    if (len == 0) return true;
    const NTSTATUS status =
        BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(out), static_cast<ULONG>(len),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    return status == 0;
}

bool RandomU256Below(const U256& upperExclusive, U256& out) {
    if (U256_IsZero(upperExclusive) || U256_IsOne(upperExclusive)) return false;
    // 取 upper 的位长，只生成这么多位的随机数，再用拒绝采样保证均匀分布。
    // （若直接生成 256 位再比较，当 upper 很小时几乎永远命中不了）
    int bits = 0;
    for (int i = 255; i >= 0; --i) {
        if (((upperExclusive.w[i / 32] >> (i % 32)) & 1u) != 0) {
            bits = i + 1;
            break;
        }
    }
    const int fullWords = bits / 32;
    const int remBits = bits % 32;

    for (int attempt = 0; attempt < 256; ++attempt) {
        uint8_t buf[kU256Bytes];
        if (!RandomBytes(buf, sizeof(buf))) return false;
        U256 candidate = U256_FromBytes(buf);
        // 清掉超出 bits 的高位
        if (remBits == 0) {
            for (int i = fullWords; i < 8; ++i) candidate.w[i] = 0;
        } else {
            candidate.w[fullWords] &= (1u << remBits) - 1u;
            for (int i = fullWords + 1; i < 8; ++i) candidate.w[i] = 0;
        }
        if (U256_Cmp(candidate, upperExclusive) < 0) {
            out = candidate;
            return true;
        }
    }
    return false;
}

void SecureZero(void* p, size_t n) {
    volatile uint8_t* v = static_cast<volatile uint8_t*>(p);
    while (n-- > 0) *v++ = 0;
}

std::string ToHex(const uint8_t* data, size_t len) {
    static const char* kDigits = "0123456789abcdef";
    std::string out;
    out.resize(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out[i * 2] = kDigits[data[i] >> 4];
        out[i * 2 + 1] = kDigits[data[i] & 0x0F];
    }
    return out;
}

std::string ToHex(const std::vector<uint8_t>& data) {
    return ToHex(data.empty() ? nullptr : data.data(), data.size());
}

bool FromHex(const std::string& hexIn, std::vector<uint8_t>& out) {
    std::string hex = hexIn;
    if (hex.size() >= 2 && hex[0] == '0' && (hex[1] == 'x' || hex[1] == 'X')) hex = hex.substr(2);
    if (hex.size() % 2 != 0) return false;
    out.clear();
    out.reserve(hex.size() / 2);
    auto nibble = [](char c, uint8_t& v) -> bool {
        if (c >= '0' && c <= '9') {
            v = static_cast<uint8_t>(c - '0');
        } else if (c >= 'a' && c <= 'f') {
            v = static_cast<uint8_t>(c - 'a' + 10);
        } else if (c >= 'A' && c <= 'F') {
            v = static_cast<uint8_t>(c - 'A' + 10);
        } else {
            return false;
        }
        return true;
    };
    for (size_t i = 0; i + 1 < hex.size(); i += 2) {
        uint8_t hi = 0;
        uint8_t lo = 0;
        if (!nibble(hex[i], hi) || !nibble(hex[i + 1], lo)) return false;
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return true;
}

bool ConstantTimeEqual(const uint8_t* a, const uint8_t* b, size_t len) {
    if (a == nullptr || b == nullptr) return false;
    uint8_t diff = 0;
    for (size_t i = 0; i < len; ++i) diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    return diff == 0;
}

}  // namespace crypto
}  // namespace pegion
