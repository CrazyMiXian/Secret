// Sm3.cpp —— SM3 压缩函数与填充实现
#include "crypto/Sm3.h"

#include <cstring>

namespace pegion {
namespace crypto {
namespace {

inline uint32_t Rotl32(uint32_t x, int n) {
    n &= 31;
    return n == 0 ? x : ((x << n) | (x >> (32 - n)));
}

inline uint32_t P0(uint32_t x) { return x ^ Rotl32(x, 9) ^ Rotl32(x, 17); }
inline uint32_t P1(uint32_t x) { return x ^ Rotl32(x, 15) ^ Rotl32(x, 23); }

inline uint32_t FF(uint32_t x, uint32_t y, uint32_t z, int j) {
    return j < 16 ? (x ^ y ^ z) : ((x & y) | (x & z) | (y & z));
}

inline uint32_t GG(uint32_t x, uint32_t y, uint32_t z, int j) {
    return j < 16 ? (x ^ y ^ z) : ((x & y) | (~x & z));
}

constexpr uint32_t kT0 = 0x79cc4519u;  // 0 <= j <= 15
constexpr uint32_t kT1 = 0x7a879d8au;  // 16 <= j <= 63

inline uint32_t LoadBe32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

inline void StoreBe32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v >> 24);
    p[1] = static_cast<uint8_t>(v >> 16);
    p[2] = static_cast<uint8_t>(v >> 8);
    p[3] = static_cast<uint8_t>(v);
}

}  // namespace

void Sm3::Reset() {
    // GB/T 32905 规定的初始值 IV
    v_[0] = 0x7380166fu;
    v_[1] = 0x4914b2b9u;
    v_[2] = 0x172442d7u;
    v_[3] = 0xda8a0600u;
    v_[4] = 0xa96f30bcu;
    v_[5] = 0x163138aau;
    v_[6] = 0xe38dee4du;
    v_[7] = 0xb0fb0e4eu;
    bufLen_ = 0;
    totalBits_ = 0;
}

void Sm3::Compress(const uint8_t block[64]) {
    uint32_t w[68];
    uint32_t w1[64];
    for (int i = 0; i < 16; ++i) w[i] = LoadBe32(block + i * 4);
    for (int i = 16; i < 68; ++i) {
        w[i] = P1(w[i - 16] ^ w[i - 9] ^ Rotl32(w[i - 3], 15)) ^ Rotl32(w[i - 13], 7) ^
               w[i - 6];
    }
    for (int i = 0; i < 64; ++i) w1[i] = w[i] ^ w[i + 4];

    uint32_t a = v_[0], b = v_[1], c = v_[2], d = v_[3];
    uint32_t e = v_[4], f = v_[5], g = v_[6], h = v_[7];

    for (int j = 0; j < 64; ++j) {
        const uint32_t tj = j < 16 ? kT0 : kT1;
        const uint32_t ss1 = Rotl32(Rotl32(a, 12) + e + Rotl32(tj, j), 7);
        const uint32_t ss2 = ss1 ^ Rotl32(a, 12);
        const uint32_t tt1 = FF(a, b, c, j) + d + ss2 + w1[j];
        const uint32_t tt2 = GG(e, f, g, j) + h + ss1 + w[j];
        d = c;
        c = Rotl32(b, 9);
        b = a;
        a = tt1;
        h = g;
        g = Rotl32(f, 19);
        f = e;
        e = P0(tt2);
    }

    v_[0] ^= a;
    v_[1] ^= b;
    v_[2] ^= c;
    v_[3] ^= d;
    v_[4] ^= e;
    v_[5] ^= f;
    v_[6] ^= g;
    v_[7] ^= h;
}

void Sm3::Update(const void* data, size_t len) {
    const uint8_t* p = static_cast<const uint8_t*>(data);
    totalBits_ += static_cast<uint64_t>(len) * 8;

    if (bufLen_ > 0) {
        const size_t need = 64 - bufLen_;
        const size_t take = len < need ? len : need;
        memcpy(buf_ + bufLen_, p, take);
        bufLen_ += take;
        p += take;
        len -= take;
        if (bufLen_ == 64) {
            Compress(buf_);
            bufLen_ = 0;
        }
    }
    while (len >= 64) {
        Compress(p);
        p += 64;
        len -= 64;
    }
    if (len > 0) {
        memcpy(buf_, p, len);
        bufLen_ = len;
    }
}

void Sm3::Final(uint8_t out[kSm3DigestSize]) {
    // 填充：先补 0x80，再补 0 到 56 字节（mod 64），最后 8 字节为比特长度（大端）
    const uint64_t bits = totalBits_;
    uint8_t pad[72];
    size_t padLen = 64 - bufLen_;
    if (padLen < 9) padLen += 64;  // 留不出 8 字节长度域时多加一个分组
    memset(pad, 0, sizeof(pad));
    pad[0] = 0x80;
    for (int i = 0; i < 8; ++i) {
        pad[padLen - 1 - i] = static_cast<uint8_t>(bits >> (8 * i));
    }
    // Update 会累加 totalBits_，这里 Final 之后不再使用，故直接拼接
    Update(pad, padLen);

    for (int i = 0; i < 8; ++i) StoreBe32(out + i * 4, v_[i]);
    Reset();
}

void Sm3::Hash(const void* data, size_t len, uint8_t out[kSm3DigestSize]) {
    Sm3 ctx;
    ctx.Update(data, len);
    ctx.Final(out);
}

std::string Sm3::HashHex(const std::string& text) {
    uint8_t digest[kSm3DigestSize];
    Hash(text.data(), text.size(), digest);
    static const char* kDigits = "0123456789abcdef";
    std::string out;
    out.resize(kSm3DigestSize * 2);
    for (size_t i = 0; i < kSm3DigestSize; ++i) {
        out[i * 2] = kDigits[digest[i] >> 4];
        out[i * 2 + 1] = kDigits[digest[i] & 0xF];
    }
    return out;
}

void HmacSm3(const void* key, size_t keyLen, const void* data, size_t len,
             uint8_t out[kSm3DigestSize]) {
    // 标准 HMAC 构造：H((K ^ opad) || H((K ^ ipad) || M))
    constexpr size_t kBlockSize = 64;
    uint8_t k0[kBlockSize] = {0};
    const uint8_t* keyBytes = static_cast<const uint8_t*>(key);
    if (keyLen > kBlockSize) {
        // 超长密钥先压缩成 32 字节摘要
        Sm3::Hash(key, keyLen, k0);
    } else if (keyLen > 0) {
        memcpy(k0, keyBytes, keyLen);
    }

    uint8_t ipad[kBlockSize];
    uint8_t opad[kBlockSize];
    for (size_t i = 0; i < kBlockSize; ++i) {
        ipad[i] = static_cast<uint8_t>(k0[i] ^ 0x36);
        opad[i] = static_cast<uint8_t>(k0[i] ^ 0x5C);
    }

    uint8_t inner[kSm3DigestSize];
    {
        Sm3 ctx;
        ctx.Update(ipad, kBlockSize);
        if (len > 0) ctx.Update(data, len);
        ctx.Final(inner);
    }
    {
        Sm3 ctx;
        ctx.Update(opad, kBlockSize);
        ctx.Update(inner, sizeof(inner));
        ctx.Final(out);
    }
    memset(k0, 0, sizeof(k0));
    memset(ipad, 0, sizeof(ipad));
    memset(opad, 0, sizeof(opad));
}

}  // namespace crypto
}  // namespace pegion
