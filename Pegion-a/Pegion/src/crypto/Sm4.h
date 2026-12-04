// Sm4.h —— SM4 分组密码（GB/T 32907-2016 / GM/T 0002-2012）
//
// 128 位分组、128 位密钥、32 轮非平衡 Feistel 结构。
// 本工程用它加密聊天正文、文件分块与本地历史库，工作模式提供：
//   * CBC + PKCS#7 填充（默认，自带随机 IV）
//   * CTR 流式模式（文件分块加密用，无需填充、可并行）
#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace pegion {
namespace crypto {

constexpr size_t kSm4BlockSize = 16;
constexpr size_t kSm4KeySize = 16;

class Sm4 {
public:
    Sm4() = default;
    explicit Sm4(const uint8_t key[kSm4KeySize]) { SetKey(key); }

    void SetKey(const uint8_t key[kSm4KeySize]);
    void EncryptBlock(const uint8_t in[kSm4BlockSize], uint8_t out[kSm4BlockSize]) const;
    void DecryptBlock(const uint8_t in[kSm4BlockSize], uint8_t out[kSm4BlockSize]) const;

private:
    uint32_t rk_[32] = {0};
    bool keySet_ = false;
};

// CBC + PKCS#7：返回 IV(16B) || 密文，填充后长度一定是 16 的整数倍
std::vector<uint8_t> Sm4CbcEncrypt(const uint8_t key[kSm4KeySize], const uint8_t iv[kSm4BlockSize],
                                  const uint8_t* data, size_t len);

// CBC + PKCS#7 解密：输入为 CBC 密文（不含 IV），失败返回 false（密文被篡改/长度非法）
bool Sm4CbcDecrypt(const uint8_t key[kSm4KeySize], const uint8_t iv[kSm4BlockSize],
                   const uint8_t* data, size_t len, std::vector<uint8_t>& out);

// 便捷版本：自带随机 IV 并前缀在返回值里
std::vector<uint8_t> Sm4CbcEncryptAutoIv(const uint8_t key[kSm4KeySize], const uint8_t* data,
                                         size_t len);
// 对应解密：入参是「IV || 密文」
bool Sm4CbcDecryptAutoIv(const uint8_t key[kSm4KeySize], const uint8_t* data, size_t len,
                         std::vector<uint8_t>& out);

// CTR 模式：xor 到输出，长度不变（data/out 长度都是 len，允许同一缓冲）
void Sm4CtrCrypt(const uint8_t key[kSm4KeySize], const uint8_t counter[kSm4BlockSize],
                 const uint8_t* data, size_t len, uint8_t* out);

}  // namespace crypto
}  // namespace pegion
