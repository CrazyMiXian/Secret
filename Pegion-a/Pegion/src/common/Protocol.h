// Protocol.h —— 应用层协议：定长报文头、命令字、报文体读写工具
//
// 设计要点（对应选题报告 3.1 节）：
//   所有报文 = 8 字节定长头部 + 变长报文体。
//   头部中的 length 字段使接收端可以从 TCP 字节流中切出完整报文，
//   从而正确处理“粘包”（一次收到多条）与“半包”（一条都没收全）。
#pragma once

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "common/WindowsHeader.h"  // htons / htonl / ntohs / ntohl

namespace pegion {

// ---------------------------------------------------------------------------
// 定长报文头
// ---------------------------------------------------------------------------
#pragma pack(push, 1)
struct PacketHeader {
    uint32_t length;   // 含头部的报文总长度，网络字节序
    uint16_t command;  // 命令字，网络字节序
    uint16_t seq;      // 序号：请求/应答配对、文件块编号
};
#pragma pack(pop)

static_assert(sizeof(PacketHeader) == 8, "报文头必须是 8 字节");

// ---------------------------------------------------------------------------
// 命令字
// ---------------------------------------------------------------------------
enum Command : uint16_t {
    CMD_LOGIN = 1,           // C->S  登录请求（v1.0 起只带昵称，随后走挑战应答）
                             //   [str nick]
    CMD_LOGIN_ACK,           // S->C  登录应答        [u8 result][str text]
    CMD_LOGIN_NOTIFY,        // S->C  上下线通知      [u8 event(1=join,2=leave)][str nick]
    CMD_GROUP_MSG,           // C->S  （已废弃）明文群聊，保留命令字以兼容旧日志
    CMD_GROUP_MSG_BC,        // S->C  （已废弃）
    CMD_PRIVATE_MSG,         // C->S  （已废弃）明文单聊
    CMD_PRIVATE_MSG_BC,      // S->C  （已废弃）
    CMD_USER_LIST,           // C->S  请求在线列表    []
    CMD_USER_LIST_ACK,       // S->C  在线列表应答（同时下发群密钥状态）
                             //   [u32 epoch][str holder][u16 count]{[str nick][bytes pubKey]}...
    CMD_PING,                // C->S  心跳            []
    CMD_PONG,                // S->C  心跳应答        []
    CMD_FILE_REQ,            // C->S / S->C 加密文件传输请求
                             //   C->S: [str to][u32 fileId][str fileName][u64 fileSize]
                             //         [u32 chunkSize][bytes encKey][bytes fileHash]
                             //   S->C: [str from][u32 fileId][str fileName][u64 fileSize]
                             //         [u32 chunkSize][bytes encKey][bytes fileHash]
    CMD_FILE_CHUNK,          // C->S / S->C 文件数据块（SM4-CTR 密文）
                             //   [u32 fileId][u32 chunkIndex][u32 nBytes][bytes data]
    CMD_FILE_DONE,           // C->S / S->C 文件结束   [u32 fileId][u32 totalChunks]
    CMD_FILE_RESULT,         // S->C / C->S 接收结果   [u32 fileId][u8 ok][str text]
    CMD_HISTORY_QUERY,       // （已废弃）服务端不再做明文检索
    CMD_HISTORY_ACK,         // （已废弃）
    CMD_SYSTEM_NOTICE,       // S->C  系统提示        [str text]
    CMD_RECENT_HISTORY,      // （已废弃）旧群密钥无法解密历史消息

    // ---- v1.0 安全即时通信新增 ----
    CMD_REGISTER = 40,       // C->S  注册
                             //   [str nick][bytes pwdSalt][bytes pwdHash][bytes pubKey]
    CMD_REGISTER_ACK,        // S->C  注册应答        [u8 result][str text]
    CMD_CHALLENGE,           // S->C  登录挑战        [bytes nonce][bytes pwdSalt]
    CMD_LOGIN_RESPONSE,      // C->S  挑战应答        [bytes pwdHash][bytes signature]
    CMD_PUBKEY_QUERY,        // C->S  查询指定用户公钥 [str nick]
    CMD_PUBKEY_ACK,          // S->C  公钥应答        [str nick][bytes pubKey]
    CMD_SECURE_MSG,          // C->S  加密单聊        [str to][SecureMessage]
    CMD_SECURE_MSG_BC,       // S->C  加密单聊转发    [str from][SecureMessage]
    CMD_GROUP_SECURE_MSG,    // C->S  加密群聊        [SecureMessage]
    CMD_GROUP_SECURE_MSG_BC, // S->C  加密群聊广播    [str from][SecureMessage]
    CMD_GROUP_KEY_DIST,      // C->S  群密钥分发      [u32 epoch][u16 count]{[str to][bytes encKey]}...
    CMD_GROUP_KEY_FWD,       // S->C  群密钥包裹转发  [str from][u32 epoch][bytes encKey]
    CMD_MEMBER_CHANGE,       // S->C  成员变更通知    [u8 event][str nick][u32 epoch][str holder]
    CMD_OFFLINE_COUNT        // S->C  离线消息条数    [u16 count]
};

// 注册/登录结果码
enum AuthResult : uint8_t {
    AUTH_OK = 0,
    AUTH_USER_EXISTS = 1,     // 昵称已被注册
    AUTH_NO_SUCH_USER = 2,    // 登录时用户不存在
    AUTH_BAD_PASSWORD = 3,    // 口令摘要不匹配
    AUTH_BAD_SIGNATURE = 4,   // SM2 挑战签名验证失败
    AUTH_BAD_NICK = 5,        // 昵称格式非法
    AUTH_SERVER_FULL = 6,     // 在线人数已满
    AUTH_ALREADY_ONLINE = 7,  // 该账号已在线
    AUTH_INTERNAL_ERROR = 8
};


// 文件传输结果码
enum FileResult : uint8_t {
    FILE_OK = 0,
    FILE_MISSING_CHUNK = 1,
    FILE_TARGET_OFFLINE = 2,
    FILE_IO_ERROR = 3
};

// 报文体上限，防止恶意长度字段导致超大内存分配
constexpr uint32_t kMaxPacketSize = 4 * 1024 * 1024;
// 文件分块大小：64 KB
constexpr uint32_t kFileChunkSize = 64 * 1024;

// ---- 安全协议常量 ----
constexpr size_t kSecNonceSize = 16;        // 防重放随机数长度
constexpr size_t kSecSaltSize = 16;      // 口令盐长度
constexpr size_t kSecPwdHashSize = 32;      // SM3 口令摘要长度
constexpr size_t kSecPubKeySize = 64;       // SM2 公钥（x||y）
constexpr size_t kSecSigSize = 64;       // SM2 签名（r||s）
constexpr size_t kSecDigestSize = 32;    // SM3 摘要
constexpr size_t kSecSm4KeySize = 16;       // SM4 密钥
constexpr size_t kSecMaxTextSize = 64 * 1024;  // 单条聊天文本上限（明文）
// 防重放允许的时钟偏差（秒）
constexpr int kReplayWindowSeconds = 120;

// ---------------------------------------------------------------------------
// 报文体写入器：把字段按固定顺序追加到 byte buffer
// ---------------------------------------------------------------------------
class PacketWriter {
public:
    void PutU8(uint8_t v) { buf_.push_back(static_cast<char>(v)); }

    void PutU16(uint16_t v) {
        v = htons(v);
        Append(&v, sizeof(v));
    }

    void PutU32(uint32_t v) {
        v = htonl(v);
        Append(&v, sizeof(v));
    }

    void PutU64(uint64_t v) {
        uint32_t hi = htonl(static_cast<uint32_t>(v >> 32));
        uint32_t lo = htonl(static_cast<uint32_t>(v & 0xFFFFFFFFu));
        Append(&hi, sizeof(hi));
        Append(&lo, sizeof(lo));
    }

    // 变长字符串：4 字节长度 + 内容（UTF-8）
    void PutStr(const std::string& s) {
        PutU32(static_cast<uint32_t>(s.size()));
        Append(s.data(), s.size());
    }

    void PutBytes(const void* data, size_t n) { Append(data, n); }

    const std::string& Data() const { return buf_; }
    std::string& MutableData() { return buf_; }
    size_t Size() const { return buf_.size(); }

private:
    void Append(const void* p, size_t n) {
        buf_.append(static_cast<const char*>(p), n);
    }

    std::string buf_;
};

// ---------------------------------------------------------------------------
// 报文体读取器：按写入顺序还原字段；越界时置错误位而不是抛异常
// ---------------------------------------------------------------------------
class PacketReader {
public:
    PacketReader(const char* data, size_t size) : data_(data), size_(size) {}

    bool Ok() const { return ok_; }

    uint8_t GetU8() {
        if (!Need(1)) return 0;
        return static_cast<uint8_t>(data_[pos_++]);
    }

    uint16_t GetU16() {
        if (!Need(2)) return 0;
        uint16_t v = 0;
        memcpy(&v, data_ + pos_, 2);
        pos_ += 2;
        return ntohs(v);
    }

    uint32_t GetU32() {
        if (!Need(4)) return 0;
        uint32_t v = 0;
        memcpy(&v, data_ + pos_, 4);
        pos_ += 4;
        return ntohl(v);
    }

    uint64_t GetU64() {
        uint32_t hi = GetU32();
        uint32_t lo = GetU32();
        return (static_cast<uint64_t>(hi) << 32) | lo;
    }

    std::string GetStr() {
        uint32_t n = GetU32();
        if (!ok_ || !Need(n)) return std::string();
        std::string s(data_ + pos_, n);
        pos_ += n;
        return s;
    }

    bool GetBytes(void* out, size_t n) {
        if (!Need(n)) return false;
        memcpy(out, data_ + pos_, n);
        pos_ += n;
        return true;
    }

    size_t Remaining() const { return size_ - pos_; }

private:
    bool Need(size_t n) {
        if (!ok_ || pos_ + n > size_) {
            ok_ = false;
            return false;
        }
        return true;
    }

    const char* data_;
    size_t size_;
    size_t pos_ = 0;
    bool ok_ = true;
};

// ---------------------------------------------------------------------------
// 报文封装 / 拆包
// ---------------------------------------------------------------------------
// 把命令字与报文体封装成一条可直接 send 的报文（长度字段与命令字已转网络序）
std::string MakePacket(uint16_t command, const std::string& payload, uint16_t seq = 0);

// 流式拆包器：每个连接一个实例，把 TCP 字节流切成一条条完整报文。
// 对应报告 4.1 节的 ExtractPacket 逻辑。
class PacketSplitter {
public:
    // 追加新收到的字节
    void Append(const char* data, size_t n) { buf_.append(data, n); }

    // 尝试切出一条完整报文；返回 false 表示数据还不够（半包），需继续接收。
    // 若报文长度字段非法，返回 false 并置 Fatal() 为 true，调用方应断开连接。
    bool Next(uint16_t& command, uint16_t& seq, std::string& payload);

    bool Fatal() const { return fatal_; }
    size_t Buffered() const { return buf_.size(); }
    void Clear() { buf_.clear(); }

private:
    std::string buf_;
    bool fatal_ = false;
};

// ---------------------------------------------------------------------------
// 加密消息信封：单聊与群聊共用
// ---------------------------------------------------------------------------
// 字段含义：
//   msgId     发送方的消息编号（本地单调递增）
//   timestamp unix 毫秒，接收方据此判断是否超出重放窗口
//   epoch     群密钥版本（单聊固定为 0）
//   nonce     16 字节随机数，接收方维护已用集合做去重
//   encKey    SM2 加密后的 SM4 密钥包裹（单聊必填；群聊用共享的群密钥，因此为空）
//   cipher    SM4-CBC 密文，前 16 字节是随机 IV
//   signature SM2 签名（对 SignedData 签名）
//   digest    SM3(SignedData)，用于快速完整性校验与日志展示
struct SecureMessage {
    uint32_t msgId = 0;
    uint64_t timestamp = 0;
    uint32_t epoch = 0;
    std::string nonce;
    std::string encKey;
    std::string cipher;
    std::string signature;
    std::string digest;
};

// 报文体内嵌的信封：先写各字段长度再写内容，长度非法时读取器置错误位
void PutSecureMessage(PacketWriter& writer, const SecureMessage& message);
bool GetSecureMessage(PacketReader& reader, SecureMessage& message);

// 签名与摘要覆盖的原始数据（长度前缀拼接，避免字段间歧义）
std::string SecureSignedData(const std::string& from, const std::string& to,
                             const SecureMessage& message);

// 登录挑战应答时被签名的数据：SM2_Sign("PEGION-LOGIN-v1" || nick || nonce)
std::string SecureLoginData(const std::string& nick, const std::string& nonce);

}  // namespace pegion
