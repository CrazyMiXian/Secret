// Sm4.cpp —— SM4 分组密码实现（标准 S 盒 + 32 轮迭代 + CBC/CTR 模式）
#include "crypto/Sm4.h"

#include <cstring>

#include "crypto/CryptoUtil.h"

namespace pegion {
namespace crypto {
namespace {

// GB/T 32907-2016 规定的 8×8 S 盒
const uint8_t kSbox[256] = {
    0xd6, 0x90, 0xe9, 0xfe, 0xcc, 0xe1, 0x3d, 0xb7, 0x16, 0xb6, 0x14, 0xc2, 0x28, 0xfb, 0x2c, 0x05,
    0x2b, 0x67, 0x9a, 0x76, 0x2a, 0xbe, 0x04, 0xc3, 0xaa, 0x44, 0x13, 0x26, 0x49, 0x86, 0x06, 0x99,
    0x9c, 0x42, 0x50, 0xf4, 0x91, 0xef, 0x98, 0x7a, 0x33, 0x54, 0x0b, 0x43, 0xed, 0xcf, 0xac, 0x62,
    0xe4, 0xb3, 0x1c, 0xa9, 0xc9, 0x08, 0xe8, 0x95, 0x80, 0xdf, 0x94, 0xfa, 0x75, 0x8f, 0x3f, 0xa6,
    0x47, 0x07, 0xa7, 0xfc, 0xf3, 0x73, 0x17, 0xba, 0x83, 0x59, 0x3c, 0x19, 0xe6, 0x85, 0x4f, 0xa8,
    0x68, 0x6b, 0x81, 0xb2, 0x71, 0x64, 0xda, 0x8b, 0xf8, 0xeb, 0x0f, 0x4b, 0x70, 0x56, 0x9d, 0x35,
    0x1e, 0x24, 0x0e, 0x5e, 0x63, 0x58, 0xd1, 0xa2, 0x25, 0x22, 0x7c, 0x3b, 0x01, 0x21, 0x78, 0x87,
    0xd4, 0x00, 0x46, 0x57, 0x9f, 0xd3, 0x27, 0x52, 0x4c, 0x36, 0x02, 0xe7, 0xa0, 0xc4, 0xc8, 0x9e,
    0xea, 0xbf, 0x8a, 0xd2, 0x40, 0xc7, 0x38, 0xb5, 0xa3, 0xf7, 0xf2, 0xce, 0xf9, 0x61, 0x15, 0xa1,
    0xe0, 0xae, 0x5d, 0xa4, 0x9b, 0x34, 0x1a, 0x55, 0xad, 0x93, 0x32, 0x30, 0xf5, 0x8c, 0xb1, 0xe3,
    0x1d, 0xf6, 0xe2, 0x2e, 0x82, 0x66, 0xca, 0x60, 0xc0, 0x29, 0x23, 0xab, 0x0d, 0x53, 0x4e, 0x6f,
    0xd5, 0xdb, 0x37, 0x45, 0xde, 0xfd, 0x8e, 0x2f, 0x03, 0xff, 0x6a, 0x72, 0x6d, 0x6c, 0x5b, 0x51,
    0x8d, 0x1b, 0xaf, 0x92, 0xbb, 0xdd, 0xbc, 0x7f, 0x11, 0xd9, 0x5c, 0x41, 0x1f, 0x10, 0x5a, 0xd8,
    0x0a, 0xc1, 0x31, 0x88, 0xa5, 0xcd, 0x7b, 0xbd, 0x2d, 0x74, 0xd0, 0x12, 0xb8, 0xe5, 0xb4, 0xb0,
    0x89, 0x69, 0x97, 0x4a, 0x0c, 0x96, 0x77, 0x7e, 0x65, 0xb9, 0xf1, 0x09, 0xc5, 0x6e, 0xc6, 0x84,
    0x18, 0xf0, 0x7d, 0xec, 0x3a, 0xdc, 0x4d, 0x20, 0x79, 0xee, 0x5f, 0x3e, 0xd7, 0xcb, 0x39, 0x48};

const uint32_t kFk[4] = {0xa3b1bac6u, 0x56aa3350u, 0x677d9197u, 0xb27022dcu};

inline uint32_t Rotl32(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }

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

// 非线性变换 τ：逐字节过 S 盒
inline uint32_t Tau(uint32_t a) {
    return (static_cast<uint32_t>(kSbox[(a >> 24) & 0xFF]) << 24) |
           (static_cast<uint32_t>(kSbox[(a >> 16) & 0xFF]) << 16) |
           (static_cast<uint32_t>(kSbox[(a >> 8) & 0xFF]) << 8) |
           static_cast<uint32_t>(kSbox[a & 0xFF]);
}

// 轮函数用线性变换 L
inline uint32_t L(uint32_t b) {
    return b ^ Rotl32(b, 2) ^ Rotl32(b, 10) ^ Rotl32(b, 18) ^ Rotl32(b, 24);
}

// 密钥扩展用线性变换 L'
inline uint32_t LPrime(uint32_t b) { return b ^ Rotl32(b, 13) ^ Rotl32(b, 23); }

// 固定参数 CK[i]：ck_{4i+j} = (4i+j) * 7 mod 256
uint32_t Ck(int i) {
    uint8_t b[4];
    for (int j = 0; j < 4; ++j) b[j] = static_cast<uint8_t>(((4 * i + j) * 7) % 256);
    return LoadBe32(b);
}

}  // namespace

void Sm4::SetKey(const uint8_t key[kSm4KeySize]) {
    uint32_t k[36];
    for (int i = 0; i < 4; ++i) k[i] = LoadBe32(key + i * 4) ^ kFk[i];
    for (int i = 0; i < 32; ++i) {
        k[i + 4] = k[i] ^ LPrime(Tau(k[i + 1] ^ k[i + 2] ^ k[i + 3] ^ Ck(i)));
        rk_[i] = k[i + 4];
    }
    keySet_ = true;
}

void Sm4::EncryptBlock(const uint8_t in[kSm4BlockSize], uint8_t out[kSm4BlockSize]) const {
    uint32_t x[36];
    for (int i = 0; i < 4; ++i) x[i] = LoadBe32(in + i * 4);
    for (int i = 0; i < 32; ++i) {
        x[i + 4] = x[i] ^ L(Tau(x[i + 1] ^ x[i + 2] ^ x[i + 3] ^ rk_[i]));
    }
    // 反序变换 R
    for (int i = 0; i < 4; ++i) StoreBe32(out + i * 4, x[35 - i]);
}

void Sm4::DecryptBlock(const uint8_t in[kSm4BlockSize], uint8_t out[kSm4BlockSize]) const {
    uint32_t x[36];
    for (int i = 0; i < 4; ++i) x[i] = LoadBe32(in + i * 4);
    for (int i = 0; i < 32; ++i) {
        // 解密轮密钥顺序与加密相反
        x[i + 4] = x[i] ^ L(Tau(x[i + 1] ^ x[i + 2] ^ x[i + 3] ^ rk_[31 - i]));
    }
    for (int i = 0; i < 4; ++i) StoreBe32(out + i * 4, x[35 - i]);
}

std::vector<uint8_t> Sm4CbcEncrypt(const uint8_t key[kSm4KeySize], const uint8_t iv[kSm4BlockSize],
                                   const uint8_t* data, size_t len) {
    Sm4 sm4(key);
    // PKCS#7：即使明文长度正好是 16 的倍数也要补一整块
    const size_t padLen = kSm4BlockSize - (len % kSm4BlockSize);
    std::vector<uint8_t> out;
    out.resize(len + padLen);
    if (len > 0) memcpy(out.data(), data, len);
    memset(out.data() + len, static_cast<int>(padLen), padLen);

    uint8_t prev[kSm4BlockSize];
    memcpy(prev, iv, kSm4BlockSize);
    for (size_t off = 0; off < out.size(); off += kSm4BlockSize) {
        for (size_t i = 0; i < kSm4BlockSize; ++i) out[off + i] ^= prev[i];
        sm4.EncryptBlock(out.data() + off, out.data() + off);
        memcpy(prev, out.data() + off, kSm4BlockSize);
    }
    return out;
}

bool Sm4CbcDecrypt(const uint8_t key[kSm4KeySize], const uint8_t iv[kSm4BlockSize],
                   const uint8_t* data, size_t len, std::vector<uint8_t>& out) {
    if (len == 0 || len % kSm4BlockSize != 0) return false;
    Sm4 sm4(key);
    out.resize(len);
    uint8_t prev[kSm4BlockSize];
    memcpy(prev, iv, kSm4BlockSize);
    uint8_t cipherBlock[kSm4BlockSize];
    for (size_t off = 0; off < len; off += kSm4BlockSize) {
        memcpy(cipherBlock, data + off, kSm4BlockSize);
        sm4.DecryptBlock(data + off, out.data() + off);
        for (size_t i = 0; i < kSm4BlockSize; ++i) out[off + i] ^= prev[i];
        memcpy(prev, cipherBlock, kSm4BlockSize);
    }
    // 校验 PKCS#7 填充：末字节必须在 1..16 且整段填充一致
    const uint8_t padLen = out.back();
    if (padLen == 0 || padLen > kSm4BlockSize) {
        out.clear();
        return false;
    }
    for (size_t i = 0; i < padLen; ++i) {
        if (out[out.size() - 1 - i] != padLen) {
            out.clear();
            return false;
        }
    }
    out.resize(out.size() - padLen);
    return true;
}

std::vector<uint8_t> Sm4CbcEncryptAutoIv(const uint8_t key[kSm4KeySize], const uint8_t* data,
                                         size_t len) {
    uint8_t iv[kSm4BlockSize];
    if (!RandomBytes(iv, sizeof(iv))) return std::vector<uint8_t>();
    std::vector<uint8_t> body = Sm4CbcEncrypt(key, iv, data, len);
    std::vector<uint8_t> out;
    out.reserve(kSm4BlockSize + body.size());
    out.insert(out.end(), iv, iv + kSm4BlockSize);
    out.insert(out.end(), body.begin(), body.end());
    return out;
}

bool Sm4CbcDecryptAutoIv(const uint8_t key[kSm4KeySize], const uint8_t* data, size_t len,
                         std::vector<uint8_t>& out) {
    if (len < kSm4BlockSize * 2) return false;
    return Sm4CbcDecrypt(key, data, data + kSm4BlockSize, len - kSm4BlockSize, out);
}

void Sm4CtrCrypt(const uint8_t key[kSm4KeySize], const uint8_t counter[kSm4BlockSize],
                 const uint8_t* data, size_t len, uint8_t* out) {
    Sm4 sm4(key);
    uint8_t ctr[kSm4BlockSize];
    memcpy(ctr, counter, kSm4BlockSize);
    uint8_t stream[kSm4BlockSize];
    for (size_t off = 0; off < len; off += kSm4BlockSize) {
        sm4.EncryptBlock(ctr, stream);
        // 计数器按大端加一
        for (int i = static_cast<int>(kSm4BlockSize) - 1; i >= 0; --i) {
            if (++ctr[i] != 0) break;
        }
        const size_t n = (len - off) < kSm4BlockSize ? (len - off) : kSm4BlockSize;
        for (size_t i = 0; i < n; ++i) out[off + i] = static_cast<uint8_t>(data[off + i] ^ stream[i]);
    }
}

}  // namespace crypto
}  // namespace pegion
