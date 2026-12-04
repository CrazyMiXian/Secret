import io
p = "Protocol.h"
s = io.open(p, encoding="utf-8-sig").read()
s = s.replace('''    CMD_USER_LIST_ACK,       // S->C  在线列表应答    [u16 count]{[str nick][bytes pubKey]}...''',
'''    CMD_USER_LIST_ACK,       // S->C  在线列表应答（同时下发群密钥状态）
                             //   [u32 epoch][str holder][u16 count]{[str nick][bytes pubKey]}...''')
io.open(p, "w", encoding="utf-8").write(s)

p = "Protocol.cpp"
s = io.open(p, encoding="utf-8-sig").read()
s = s.replace('''}  // namespace pegion''','''std::string SecureLoginData(const std::string& nick, const std::string& nonce) {
    PacketWriter writer;
    writer.PutStr("PEGION-LOGIN-v1");
    writer.PutStr(nick);
    writer.PutStr(nonce);
    return writer.Data();
}

}  // namespace pegion''',1)
io.open(p, "w", encoding="utf-8").write(s)
print("ok")
