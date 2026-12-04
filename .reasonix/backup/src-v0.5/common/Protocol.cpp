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

bool PacketSplitter::Next(uint16_t& command, uint16_t& seq, std::string& payload) {
    if (buf_.size() < sizeof(PacketHeader)) {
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

}  // namespace pegion
