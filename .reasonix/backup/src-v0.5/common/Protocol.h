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
    CMD_LOGIN = 1,           // C->S  登录            [str nick]
    CMD_LOGIN_ACK,           // S->C  登录应答        [u8 result][str text]
    CMD_LOGIN_NOTIFY,        // S->C  上下线通知      [u8 event(1=join,2=leave)][str nick]
    CMD_GROUP_MSG,           // C->S  群聊发送        [str text]
    CMD_GROUP_MSG_BC,        // S->C  群聊广播        [str from][u64 time][str text]
    CMD_PRIVATE_MSG,         // C->S  单聊发送        [str to][str text]
    CMD_PRIVATE_MSG_BC,      // S->C  单聊转发        [str from][u64 time][str text]
    CMD_USER_LIST,           // C->S  请求在线列表    []
    CMD_USER_LIST_ACK,       // S->C  在线列表应答    [u16 count][str nick]...
    CMD_PING,                // C->S  心跳            []
    CMD_PONG,                // S->C  心跳应答        []
    CMD_FILE_REQ,            // C->S / S->C 文件传输请求
                             //   C->S: [str to][u32 fileId][str fileName][u64 fileSize][u32 chunkSize]
                             //   S->C: [str from][u32 fileId][str fileName][u64 fileSize][u32 chunkSize]
    CMD_FILE_CHUNK,          // C->S / S->C 文件数据块 [u32 fileId][u32 chunkIndex][u32 nBytes][bytes]
    CMD_FILE_DONE,           // C->S / S->C 文件结束   [u32 fileId][u32 totalChunks]
    CMD_FILE_RESULT,         // S->C / S->C 接收结果   [u32 fileId][u8 ok][str text]
    CMD_HISTORY_QUERY,       // C->S  历史查询        [str keyword]
    CMD_HISTORY_ACK,         // S->C  历史应答        [u16 count]{[u64 time][str from][str to][str text]}...
    CMD_SYSTEM_NOTICE,       // S->C  系统提示        [str text]
    CMD_RECENT_HISTORY       // S->C  加入前的公开消息（登录后自动推送，格式同 CMD_HISTORY_ACK）
};

// 登录结果码
enum LoginResult : uint8_t {
    LOGIN_OK = 0,
    LOGIN_NICK_TAKEN = 1,
    LOGIN_BAD_NICK = 2,
    LOGIN_SERVER_FULL = 3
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

}  // namespace pegion
