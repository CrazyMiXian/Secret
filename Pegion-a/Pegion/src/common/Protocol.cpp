// Protocol.cpp
#include "common/Protocol.h"

namespace pegion {

std::string MakePacket(uint16_t command, const std::string& payload, uint16_t seq) {
    PacketHeader header;
    header.length = htonl(static_cast<uint32_t>(sizeof(PacketHeader) + payload.size()));
    header.command = htons(command);
    header.seq = htons(seq);

    std::string packet;
    packet.reserve(sizeof(PacketHeader) + payload.size());
    packet.append(reinterpret_cast<const char*>(&header), sizeof(PacketHeader));
    packet.append(payload);
    return packet;
}

bool PacketSplitter::Next(uint16_t& command, uint16_t& seq, std::string& payload) {    if (buf_.size() < sizeof(PacketHeader)) {
        return false;  // 连头部都不够：半包
    }

    PacketHeader header;
    memcpy(&header, buf_.data(), sizeof(PacketHeader));
    const uint32_t total = ntohl(header.length);

    if (total < sizeof(PacketHeader) || total > kMaxPacketSize) {
        fatal_ = true;  // 长度字段非法：字节流已失步，必须断开
        return false;
    }
    if (buf_.size() < total) {
        return false;  // 报文体还没收全：半包
    }

    command = ntohs(header.command);
    seq = ntohs(header.seq);
    payload.assign(buf_.data() + sizeof(PacketHeader), total - sizeof(PacketHeader));
    buf_.erase(0, total);  // 粘包：剩余字节留待下次
    return true;
}

// ---------------------------------------------------------------------------
// 加密消息信封编解码
// ---------------------------------------------------------------------------
void PutSecureMessage(PacketWriter& writer, const SecureMessage& message) {
    writer.PutU32(message.msgId);
    writer.PutU64(message.timestamp);
    writer.PutU32(message.epoch);
    writer.PutStr(message.nonce);
    writer.PutStr(message.encKey);
    writer.PutStr(message.cipher);
    writer.PutStr(message.signature);
    writer.PutStr(message.digest);
}

bool GetSecureMessage(PacketReader& reader, SecureMessage& message) {
    message.msgId = reader.GetU32();
    message.timestamp = reader.GetU64();
    message.epoch = reader.GetU32();
    message.nonce = reader.GetStr();
    message.encKey = reader.GetStr();
    message.cipher = reader.GetStr();
    message.signature = reader.GetStr();
    message.digest = reader.GetStr();
    if (!reader.Ok()) return false;
    // 长度上限校验：防止对端用超长字段把接收端内存撑爆
    if (message.nonce.size() > 64) return false;
    if (message.encKey.size() > 512) return false;
    if (message.cipher.size() > kSecMaxTextSize + 256) return false;
    if (message.signature.size() > 128) return false;
    if (message.digest.size() > 64) return false;
    return true;
}

std::string SecureSignedData(const std::string& from, const std::string& to,
                             const SecureMessage& message) {
    // 所有字段都带长度前缀，单纯拼接无法伪造出另一个合法解释
    PacketWriter writer;
    writer.PutStr("PEGION-MSG-v1");
    writer.PutStr(from);
    writer.PutStr(to);
    writer.PutU32(message.epoch);
    writer.PutU32(message.msgId);
    writer.PutU64(message.timestamp);
    writer.PutStr(message.nonce);
    writer.PutStr(message.encKey);
    writer.PutStr(message.cipher);
    return writer.Data();
}

std::string SecureLoginData(const std::string& nick, const std::string& nonce) {
    PacketWriter writer;
    writer.PutStr("PEGION-LOGIN-v1");
    writer.PutStr(nick);
    writer.PutStr(nonce);
    return writer.Data();
}

}  // namespace pegion
