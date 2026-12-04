// KeyStore.cpp —— 口令派生、私钥文件加解密与文件读写
#include "client/KeyStore.h"

#include "common/WindowsHeader.h"  // 必须先于 shlobj.h：它负责定义 WIN32_LEAN_AND_MEAN
#include <shlobj.h>

#include <cstdio>
#include <cstring>

#include "common/Protocol.h"
#include "common/Text.h"
#include "crypto/CryptoUtil.h"
#include "crypto/Sm3.h"
#include "crypto/Sm4.h"

namespace pegion {
namespace {

using namespace pegion::crypto;

// 迭代哈希的一轮：SM3(prev || salt || counter)
void IterateOnce(uint8_t hash[32], const std::vector<uint8_t>& salt, uint32_t counter) {
    Sm3 ctx;
    ctx.Update(hash, 32);
    if (!salt.empty()) ctx.Update(salt.data(), salt.size());
    const uint8_t cb[4] = {static_cast<uint8_t>(counter >> 24), static_cast<uint8_t>(counter >> 16),
                           static_cast<uint8_t>(counter >> 8), static_cast<uint8_t>(counter)};
    ctx.Update(cb, sizeof(cb));
    ctx.Final(hash);
}

std::wstring AppDataPegionDir() {
    wchar_t* appData = nullptr;
    std::wstring base;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_RoamingAppData, 0, nullptr, &appData)) &&
        appData != nullptr) {
        base = appData;
        CoTaskMemFree(appData);
    } else {
        // 极端情况下退回到当前目录，保证功能可用而不是直接崩溃
        return L"Pegion";
    }
    return base + L"\\Pegion";
}

bool EnsureDirectory(const std::wstring& dir) {
    if (CreateDirectoryW(dir.c_str(), nullptr)) return true;
    return GetLastError() == ERROR_ALREADY_EXISTS;
}

// 昵称里可能带中文，但斜杠、冒号等会让路径非法，这里统一替换成下划线
std::wstring SanitizeNickForPath(const std::wstring& nick) {
    std::wstring out = nick;
    for (wchar_t& ch : out) {
        if (ch == L'\\' || ch == L'/' || ch == L':' || ch == L'*' || ch == L'?' || ch == L'"' ||
            ch == L'<' || ch == L'>' || ch == L'|') {
            ch = L'_';
        }
    }
    return out;
}

bool WriteTextFileUtf8(const std::wstring& path, const std::string& content) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    const BOOL ok =
        WriteFile(file, content.data(), static_cast<DWORD>(content.size()), &written, nullptr);
    CloseHandle(file);
    return ok && written == content.size();
}

bool ReadTextFileUtf8(const std::wstring& path, std::string& out) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER size;
    if (!GetFileSizeEx(file, &size) || size.QuadPart > 64 * 1024) {
        CloseHandle(file);
        return false;
    }
    out.resize(static_cast<size_t>(size.QuadPart));
    DWORD read = 0;
    const BOOL ok = out.empty() ? TRUE : ReadFile(file, &out[0], static_cast<DWORD>(out.size()),
                                                  &read, nullptr);
    CloseHandle(file);
    return ok && read == out.size();
}

// 在 "key=value" 文本里取某个字段
bool GetField(const std::string& content, const std::string& key, std::string& value) {    const std::string prefix = key + "=";
    size_t pos = 0;
    while (pos < content.size()) {
        const size_t end = content.find('\n', pos);
        const size_t lineEnd = (end == std::string::npos) ? content.size() : end;
        if (content.compare(pos, prefix.size(), prefix) == 0) {
            value = content.substr(pos + prefix.size(), lineEnd - pos - prefix.size());
            while (!value.empty() && (value.back() == '\r' || value.back() == ' ')) value.pop_back();
            return true;
        }
        if (end == std::string::npos) break;
        pos = end + 1;
    }
    return false;
}

}  // namespace

std::vector<uint8_t> ConcatBytes(const std::vector<uint8_t>& a, const std::vector<uint8_t>& b) {
    std::vector<uint8_t> out;
    out.reserve(a.size() + b.size());
    out.insert(out.end(), a.begin(), a.end());
    out.insert(out.end(), b.begin(), b.end());
    return out;
}

// 私钥文件的完整性校验值：HMAC-SM3(口令摘要, 盐 || 密文)
// CBC 本身不提供完整性：少了这一步，「改掉密文里一个字节」仍然能"解密成功"，
// 只是得到一把错误的私钥——这属于必须堵上的漏洞。
std::vector<uint8_t> ComputeFileMac(const std::vector<uint8_t>& pwdHash,
                                    const std::vector<uint8_t>& salt,
                                    const std::vector<uint8_t>& encrypted,
                                    const std::string& nick, const std::vector<uint8_t>& pubKey,
                                    uint32_t iterations) {
    // 把 nick / pub / iter 也纳入 MAC：否则本地改这几项不会被发现
    PacketWriter writer;
    writer.PutStr(nick);
    writer.PutBytes(pubKey.empty() ? "" : reinterpret_cast<const char*>(pubKey.data()),
                    pubKey.size());
    writer.PutU32(iterations);
    std::vector<uint8_t> macInput(salt.begin(), salt.end());
    macInput.insert(macInput.end(), encrypted.begin(), encrypted.end());
    writer.PutBytes(macInput.data(), macInput.size());

    std::vector<uint8_t> mac(32);
    HmacSm3(pwdHash.data(), pwdHash.size(), writer.Data().data(), writer.Data().size(), mac.data());
    return mac;
}

void UserCredential::ClearSecrets() {
    if (!privKey.empty()) SecureZero(privKey.data(), privKey.size());
    if (!pwdHash.empty()) SecureZero(pwdHash.data(), pwdHash.size());
    if (!historyKey.empty()) SecureZero(historyKey.data(), historyKey.size());
}

std::vector<uint8_t> DerivePasswordHash(const std::string& password,
                                        const std::vector<uint8_t>& salt, uint32_t iterations) {
    // 第一轮：SM3(salt || password)
    uint8_t hash[32];
    {
        Sm3 ctx;
        if (!salt.empty()) ctx.Update(salt.data(), salt.size());
        ctx.Update(password.data(), password.size());
        ctx.Final(hash);
    }
    if (iterations < 1) iterations = 1;
    // 后续轮：SM3(prev || salt || counter)，counter 让每轮输入互不相同
    for (uint32_t i = 1; i < iterations; ++i) IterateOnce(hash, salt, i);

    std::vector<uint8_t> out(hash, hash + 32);
    SecureZero(hash, sizeof(hash));
    return out;
}

std::vector<uint8_t> PasswordHashToKey(const std::vector<uint8_t>& pwdHash) {
    // 口令摘要 32 字节 -> SM4 密钥 16 字节，再混一次盐（这里用摘要自身）避免直接截断
    uint8_t out[16];
    Sm3 ctx;
    ctx.Update(pwdHash.data(), pwdHash.size());
    uint8_t digest[32];
    ctx.Final(digest);
    memcpy(out, digest, 16);
    SecureZero(digest, sizeof(digest));
    return std::vector<uint8_t>(out, out + 16);
}

std::wstring KeyFilePath(const std::string& nick) {
    std::wstring dir = AppDataPegionDir() + L"\\keys";
    EnsureDirectory(AppDataPegionDir());
    EnsureDirectory(dir);
    return dir + L"\\" + SanitizeNickForPath(Utf8ToWide(nick)) + L".key";
}

bool KeyFileExists(const std::string& nick) {
    const std::wstring path = KeyFilePath(nick);
    return GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES;
}

bool SaveKeyFile(const std::wstring& path, const UserCredential& credential,
                 const std::string& password, std::string& errorUtf8) {
    if (!credential.Valid()) {
        errorUtf8 = "凭据不完整，无法保存私钥文件";
        return false;
    }
    // 用「口令 + 盐」派生密钥把私钥加密；口令变了会导致文件无法解开
    const std::vector<uint8_t> pwdHash =
        DerivePasswordHash(password, credential.pwdSalt, credential.iterations);
    const std::vector<uint8_t> fileKey = PasswordHashToKey(pwdHash);
    if (fileKey.size() != kSecSm4KeySize) {
        errorUtf8 = "派生密钥失败";
        return false;
    }
    const std::vector<uint8_t> encrypted =
        Sm4CbcEncryptAutoIv(fileKey.data(), credential.privKey.data(), credential.privKey.size());
    if (encrypted.empty()) {
        errorUtf8 = "加密私钥失败（随机数不可用）";
        return false;
    }

    // 本地历史库密钥：随机生成，随私钥文件一起加密保存（与服务器数据完全无关）
    std::vector<uint8_t> historyKey = credential.historyKey;
    if (historyKey.size() != 16) {
        historyKey.resize(16);
        if (!RandomBytes(historyKey.data(), historyKey.size())) {
            errorUtf8 = "生成历史库密钥失败（随机数不可用）";
            return false;
        }
    }
    const std::vector<uint8_t> encryptedHistory =
        Sm4CbcEncryptAutoIv(fileKey.data(), historyKey.data(), historyKey.size());
    SecureZero(historyKey.data(), historyKey.size());  // 明文副本用完即清
    if (encryptedHistory.empty()) {
        errorUtf8 = "加密历史库密钥失败";
        return false;
    }

    // 校验值：口令正确时才能算出同样的值，用于区分「口令错」和「文件损坏」
    uint8_t check[32];
    {
        Sm3 ctx;
        ctx.Update(credential.pwdSalt.data(), credential.pwdSalt.size());
        ctx.Update(pwdHash.data(), pwdHash.size());
        ctx.Final(check);
    }

    std::string content;
    content += "PEGION-KEY-1\n";
    content += "nick=" + credential.nick + "\n";
    content += "iter=" + std::to_string(credential.iterations) + "\n";
    content += "salt=" + ToHex(credential.pwdSalt) + "\n";
    content += "pub=" + ToHex(credential.pubKey) + "\n";
    content += "check=" + ToHex(check, sizeof(check)) + "\n";
    content += "priv=" + ToHex(encrypted) + "\n";
    content += "hist=" + ToHex(encryptedHistory) + "\n";
    content += "mac=" + ToHex(ComputeFileMac(pwdHash, credential.pwdSalt,
                                            ConcatBytes(encrypted, encryptedHistory),
                                            credential.nick, credential.pubKey,
                                            credential.iterations)) + "\n";
    content += "# 私钥已用口令派生的 SM4 密钥加密，切勿手动修改本文件\n";

    if (!WriteTextFileUtf8(path, content)) {
        errorUtf8 = "无法写入私钥文件（路径：" + WideToUtf8(path) + "）";
        return false;
    }
    return true;
}

bool LoadKeyFile(const std::wstring& path, const std::string& password, UserCredential& out,
                 std::string& errorUtf8) {
    std::string content;
    if (!ReadTextFileUtf8(path, content)) {
        errorUtf8 = "找不到或无法读取私钥文件：首次使用该昵称请先注册";
        return false;
    }
    if (content.rfind("PEGION-KEY-1", 0) != 0) {
        errorUtf8 = "私钥文件格式不正确（可能已损坏）";
        return false;
    }

    std::string nick;
    std::string iterText;
    std::string saltHex;
    std::string pubHex;
    std::string checkHex;
    std::string privHex;
    std::string macHex;
    std::string histHex;
    if (!GetField(content, "nick", nick) || !GetField(content, "iter", iterText) ||
        !GetField(content, "salt", saltHex) || !GetField(content, "pub", pubHex) ||
        !GetField(content, "check", checkHex) || !GetField(content, "priv", privHex) ||
        !GetField(content, "hist", histHex) || !GetField(content, "mac", macHex)) {
        errorUtf8 = "私钥文件缺少必要字段（可能已损坏）";
        return false;
    }

    UserCredential cred;
    cred.nick = nick;
    cred.iterations = static_cast<uint32_t>(strtoul(iterText.c_str(), nullptr, 10));
    if (cred.iterations < 1 || cred.iterations > 10000000) {
        errorUtf8 = "私钥文件中的迭代次数非法";
        return false;
    }
    if (!FromHex(saltHex, cred.pwdSalt) || cred.pwdSalt.size() != kSecSaltSize) {
        errorUtf8 = "私钥文件中的盐字段损坏";
        return false;
    }
    if (!FromHex(pubHex, cred.pubKey) || cred.pubKey.size() != kSecPubKeySize) {
        errorUtf8 = "私钥文件中的公钥字段损坏";
        return false;
    }
    std::vector<uint8_t> checkBytes;
    if (!FromHex(checkHex, checkBytes) || checkBytes.size() != 32) {
        errorUtf8 = "私钥文件中的校验字段损坏";
        return false;
    }
    std::vector<uint8_t> encrypted;
    if (!FromHex(privHex, encrypted) || encrypted.size() < 32) {
        errorUtf8 = "私钥文件中的密文字段损坏";
        return false;
    }

    cred.pwdHash = DerivePasswordHash(password, cred.pwdSalt, cred.iterations);
    uint8_t check[32];
    {
        Sm3 ctx;
        ctx.Update(cred.pwdSalt.data(), cred.pwdSalt.size());
        ctx.Update(cred.pwdHash.data(), cred.pwdHash.size());
        ctx.Final(check);
    }
    if (!ConstantTimeEqual(check, checkBytes.data(), 32)) {
        cred.ClearSecrets();
        errorUtf8 = "口令错误：无法解开本地私钥文件";
        return false;
    }

    // 完整性校验必须在解密之前：CBC 没有认证能力，被改过的密文也可能"解密成功"
    std::vector<uint8_t> macBytes;
    if (!FromHex(macHex, macBytes) || macBytes.size() != 32) {
        cred.ClearSecrets();
        errorUtf8 = "私钥文件中的完整性校验值损坏";
        return false;
    }
    std::vector<uint8_t> encryptedHistory;
    if (!FromHex(histHex, encryptedHistory) || encryptedHistory.size() < 32) {
        cred.ClearSecrets();
        errorUtf8 = "私钥文件中的历史库密钥字段损坏";
        return false;
    }
    const std::vector<uint8_t> expectMac =
        ComputeFileMac(cred.pwdHash, cred.pwdSalt, ConcatBytes(encrypted, encryptedHistory),
                       cred.nick, cred.pubKey, cred.iterations);
    if (!ConstantTimeEqual(expectMac.data(), macBytes.data(), 32)) {
        cred.ClearSecrets();
        errorUtf8 = "私钥文件已被篡改（完整性校验失败）";
        return false;
    }

    const std::vector<uint8_t> fileKey = PasswordHashToKey(cred.pwdHash);
    std::vector<uint8_t> priv;
    if (!Sm4CbcDecryptAutoIv(fileKey.data(), encrypted.data(), encrypted.size(), priv) ||
        priv.size() != 32) {
        cred.ClearSecrets();
        errorUtf8 = "私钥解密失败（文件可能已损坏）";
        return false;
    }
    cred.privKey = priv;
    SecureZero(priv.data(), priv.size());

    std::vector<uint8_t> historyKey;
    if (!Sm4CbcDecryptAutoIv(fileKey.data(), encryptedHistory.data(), encryptedHistory.size(),
                             historyKey) ||
        historyKey.size() != 16) {
        cred.ClearSecrets();
        errorUtf8 = "历史库密钥解密失败（文件可能已损坏）";
        return false;
    }
    cred.historyKey = historyKey;
    SecureZero(historyKey.data(), historyKey.size());

    out = cred;
    return true;
}

}  // namespace pegion
