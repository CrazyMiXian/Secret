// KeyStore.h —— 客户端身份凭据与私钥文件的加密存储
//
// 设计目标（对应课设报告 5.4 节「密钥管理与用户身份」）：
//   * 私钥**绝不能明文落盘**。私钥文件用「口令派生密钥 + SM4-CBC」加密，
//     派生过程是加盐迭代 SM3（简化 PBKDF），迭代次数写在文件里以便日后调整；
//   * 口令本身也以同样的加盐迭代摘要形式上送服务器，服务器只存摘要，
//     即使数据库被拿走也拿不到明文口令；
//   * 文件格式是 UTF-8 文本（key=value），方便答辩时用记事本直接展示
//     「文件里看不到私钥明文」这一事实。
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace pegion {

// 口令派生的默认迭代次数（约 20 ms，兼顾安全与登录体验）
constexpr uint32_t kDefaultPwdIterations = 20000;

// 用户身份凭据：登录后常驻内存，退出时清零
struct UserCredential {
    std::string nick;
    std::vector<uint8_t> pubKey;    // SM2 公钥（64 字节 x||y）
    std::vector<uint8_t> privKey;   // SM2 私钥（32 字节）——只在内存里
    std::vector<uint8_t> pwdSalt;   // 口令盐（16 字节）
    std::vector<uint8_t> pwdHash;   // 服务器端存的 SM3 口令摘要（32 字节）
    // 本地历史库的存储密钥（16 字节）：**必须独立随机生成**，不能用 pwdHash 派生。
    // 原因：pwdHash 就存在服务器数据库里，一旦服务器被拖库，攻击者就能算出派生密钥；
    // 而 historyKey 只存在本机私钥文件里（用口令派生密钥加密），与服务器数据无关。
    std::vector<uint8_t> historyKey;
    uint32_t iterations = kDefaultPwdIterations;

    bool Valid() const {
        return !nick.empty() && pubKey.size() == 64 && privKey.size() == 32;
    }
    void ClearSecrets();
};

// 口令派生：加盐 + 迭代 SM3，输出 16 字节 SM4 密钥
std::vector<uint8_t> DerivePasswordHash(const std::string& password,
                                        const std::vector<uint8_t>& salt,
                                        uint32_t iterations);

// 把 32 字节口令摘要压缩成 16 字节 SM4 密钥（用于加密私钥文件）
std::vector<uint8_t> PasswordHashToKey(const std::vector<uint8_t>& pwdHash);

// 私钥文件路径：%APPDATA%\Pegion\keys\<昵称>.key
std::wstring KeyFilePath(const std::string& nick);

// 保存/读取私钥文件；失败时 error 给出中文原因
bool SaveKeyFile(const std::wstring& path, const UserCredential& credential,
                 const std::string& password, std::string& errorUtf8);
bool LoadKeyFile(const std::wstring& path, const std::string& password, UserCredential& out,
                 std::string& errorUtf8);

// 判断某个昵称是否已有本地私钥文件（登录界面上提示「首次使用请先注册」）
bool KeyFileExists(const std::string& nick);

}  // namespace pegion
