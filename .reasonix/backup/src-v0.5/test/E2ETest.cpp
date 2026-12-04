// E2ETest.cpp —— 端到端测试
//
// 在测试进程内启动一个真实的 ChatServer（端口由系统分配，避免冲突），
// 再用多个模拟客户端走真实 TCP 协议验证：
//   登录 / 在线列表 / 群聊 / 单聊 / 心跳 / 文件分块传输 / 历史关键词查询 / 离线消息补发
#include "test/TestMain.h"

#include <deque>
#include <iostream>
#include <string>
#include <vector>

#include "common/Protocol.h"
#include "common/Text.h"
#include "common/WinSockUtil.h"
#include "client/ChatClient.h"
#include "server/ChatServer.h"
#include "server/ServerMain.h"

namespace pegion {
namespace {

// ---------------------------------------------------------------------------
// 模拟客户端：同步收发，内部用 PacketSplitter 处理粘包/半包
// ---------------------------------------------------------------------------
struct MockClient {
    SOCKET sock = INVALID_SOCKET;
    PacketSplitter splitter;
    std::deque<std::pair<uint16_t, std::string>> inbox;

    ~MockClient() { Close(); }

    bool Connect(int port) {
        sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (sock == INVALID_SOCKET) return false;
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(static_cast<u_short>(port));
        inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
        if (connect(sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == SOCKET_ERROR) {
            Close();
            return false;
        }
        return true;
    }

    void Close() {
        if (sock != INVALID_SOCKET) {
            closesocket(sock);
            sock = INVALID_SOCKET;
        }
    }

    bool Send(uint16_t command, const std::string& payload, uint16_t seq = 0) {
        const std::string packet = MakePacket(command, payload, seq);
        return SendPacket(sock, packet);
    }

    // 收一次数据并切包；返回是否有新报文入队
    bool Poll(int timeoutMs) {
        fd_set readSet;
        FD_ZERO(&readSet);
        FD_SET(sock, &readSet);
        timeval tv{timeoutMs / 1000, (timeoutMs % 1000) * 1000};
        const int ready = select(0, &readSet, nullptr, nullptr, &tv);
        if (ready <= 0) return false;

        char buffer[64 * 1024];
        const int n = RecvSome(sock, buffer, sizeof(buffer));
        if (n <= 0) {
            Close();
            return false;
        }
        splitter.Append(buffer, static_cast<size_t>(n));
        uint16_t command = 0, seq = 0;
        std::string payload;
        bool any = false;
        while (splitter.Next(command, seq, payload)) {
            inbox.emplace_back(command, payload);
            any = true;
        }
        return any;
    }

    // 从已收到的报文里取一条指定命令；不存在返回 false
    bool Take(uint16_t command, std::string& payload) {
        for (auto it = inbox.begin(); it != inbox.end(); ++it) {
            if (it->first == command) {
                payload = it->second;
                inbox.erase(it);
                return true;
            }
        }
        return false;
    }

    // 等待指定命令（必要时继续接收），超时返回 false。
    // 注意：内部把超时放宽 50%——整套测试里前面有 4 万次插入 + 千万次并发读，
    // 紧挨着跑端到端时机器可能仍在高负载，严格按原值会偶发假失败。
    bool WaitFor(uint16_t command, std::string& payload, int timeoutMs) {
        const ULONGLONG deadline = GetTickCount64() + static_cast<ULONGLONG>(timeoutMs) * 3 / 2;
        for (;;) {
            if (Take(command, payload)) return true;
            if (GetTickCount64() >= deadline) return false;
            Poll(50);
        }
    }

    // 收集一段时间内的所有报文
    std::vector<std::pair<uint16_t, std::string>> Drain(int timeoutMs) {
        const ULONGLONG deadline = GetTickCount64() + static_cast<ULONGLONG>(timeoutMs);
        while (GetTickCount64() < deadline) {
            Poll(50);
        }
        std::vector<std::pair<uint16_t, std::string>> all(inbox.begin(), inbox.end());
        inbox.clear();
        return all;
    }

    bool TakeLoginAck(uint8_t& result, std::string& text, int timeoutMs = 2000) {
        std::string payload;
        if (!WaitFor(CMD_LOGIN_ACK, payload, timeoutMs)) return false;
        PacketReader reader(payload.data(), payload.size());
        result = reader.GetU8();
        text = reader.GetStr();
        return reader.Ok();
    }
};

// ---------------------------------------------------------------------------
// 测试辅助
// ---------------------------------------------------------------------------
void WaitMs(int ms) { Sleep(static_cast<DWORD>(ms)); }

struct Reporter {
    int checks = 0;
    int failures = 0;

    void Check(bool cond, const std::string& what) {
        ++checks;
        if (!cond) {
            ++failures;
            std::cout << "    FAILED: " << what << "\n";
        } else {
            std::cout << "    ok: " << what << "\n";
        }
    }
};

void RemoveDirContents(const std::string& dir) {    WIN32_FIND_DATAA data;
    const std::string pattern = dir + "\\*";
    HANDLE h = FindFirstFileA(pattern.c_str(), &data);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (strcmp(data.cFileName, ".") == 0 || strcmp(data.cFileName, "..") == 0) continue;
        const std::string path = dir + "\\" + data.cFileName;
        DeleteFileA(path.c_str());
    } while (FindNextFileA(h, &data));
    FindClose(h);
}

std::string LoginPayload(const std::string& nick) {
    PacketWriter writer;
    writer.PutStr(nick);
    return writer.Data();
}

std::string GroupPayload(const std::string& text) {
    PacketWriter writer;
    writer.PutStr(text);
    return writer.Data();
}

std::string PrivatePayload(const std::string& to, const std::string& text) {
    PacketWriter writer;
    writer.PutStr(to);
    writer.PutStr(text);
    return writer.Data();
}

}  // namespace

// ---------------------------------------------------------------------------
// 端到端测试主体
// ---------------------------------------------------------------------------
E2EResult RunE2ETests(int /*port*/) {
    E2EResult result;
    Reporter report;

    // 数据目录用独立名字，开始前清理
    ServerOptions options;
    options.port = 0;  // 交给系统分配，避免端口被占用
    options.dataDir = "data_e2e";
    options.idleTimeoutSec = 3;
    options.heartbeatScanMs = 400;
    options.maxClients = 16;

    CreateDirectoryA(options.dataDir.c_str(), nullptr);
    CreateDirectoryA((options.dataDir + "\\offline").c_str(), nullptr);
    DeleteFileA((options.dataDir + "\\history.log").c_str());
    RemoveDirContents(options.dataDir + "\\offline");
    RemoveDirectoryA((options.dataDir + "\\offline").c_str());
    RemoveDirectoryA(options.dataDir.c_str());

    ChatServer server(options);
    if (!server.Start()) {
        std::cout << "    服务端启动失败，跳过端到端测试\n";
        result.skipped = true;
        return result;
    }
    const int port = server.Port();
    std::cout << "    服务端已启动，端口 " << port << "\n";

    // ---- 1. 登录与在线列表 ----
    MockClient alice, bob, carol;
    report.Check(alice.Connect(port), "alice 连接成功");
    report.Check(bob.Connect(port), "bob 连接成功");

    alice.Send(CMD_LOGIN, LoginPayload("alice"));
    uint8_t loginResult = 255;
    std::string loginText;
    report.Check(alice.TakeLoginAck(loginResult, loginText), "alice 收到登录应答");
    report.Check(loginResult == LOGIN_OK, "alice 登录成功（结果码 0）");

    bob.Send(CMD_LOGIN, LoginPayload("bob"));
    report.Check(bob.TakeLoginAck(loginResult, loginText), "bob 收到登录应答");
    report.Check(loginResult == LOGIN_OK, "bob 登录成功");

    // 第三个同名连接应被判为昵称冲突
    {
        MockClient dup;
        report.Check(dup.Connect(port), "第四条连接建立");
        dup.Send(CMD_LOGIN, LoginPayload("alice"));
        uint8_t dupResult = 255;
        std::string dupText;
        report.Check(dup.TakeLoginAck(dupResult, dupText), "重名连接收到登录应答");
        report.Check(dupResult == LOGIN_NICK_TAKEN, "重名登录被拒绝（结果码 1）");
    }

    // alice 应能看到 2 人在线
    {
        std::string payload;
        bool sawTwoUsers = false;
        const ULONGLONG deadline = GetTickCount64() + 2000;
        while (GetTickCount64() < deadline && !sawTwoUsers) {
            if (!alice.WaitFor(CMD_USER_LIST_ACK, payload, 200)) continue;
            PacketReader reader(payload.data(), payload.size());
            const uint16_t count = reader.GetU16();
            if (count == 2) sawTwoUsers = true;
        }
        report.Check(sawTwoUsers, "在线列表显示 2 人");
    }

    // ---- 2. 群聊 ----
    alice.Send(CMD_GROUP_MSG, GroupPayload("大家好，这是群聊消息"));
    {
        std::string payload;
        report.Check(bob.WaitFor(CMD_GROUP_MSG_BC, payload, 2000), "bob 收到群聊广播");
        PacketReader reader(payload.data(), payload.size());
        const std::string from = reader.GetStr();
        reader.GetU64();
        const std::string text = reader.GetStr();
        report.Check(from == "alice", "群聊广播的发送者是 alice");
        report.Check(text == "大家好，这是群聊消息", "群聊内容一致");

        std::string selfPayload;
        report.Check(alice.WaitFor(CMD_GROUP_MSG_BC, selfPayload, 2000),
                     "发送者自己也能收到群聊广播");
    }

    // ---- 3. 单聊 ----
    alice.Send(CMD_PRIVATE_MSG, PrivatePayload("bob", "这是私聊消息"));
    {
        std::string payload;
        report.Check(bob.WaitFor(CMD_PRIVATE_MSG_BC, payload, 2000), "bob 收到单聊消息");
        PacketReader reader(payload.data(), payload.size());
        const std::string from = reader.GetStr();
        reader.GetU64();
        const std::string text = reader.GetStr();
        report.Check(from == "alice" && text == "这是私聊消息", "单聊内容与发送者正确");
    }

    // ---- 4. 心跳 ----
    alice.Send(CMD_PING, std::string(), 42);
    {
        std::string payload;
        bool gotPong = false;
        const ULONGLONG deadline = GetTickCount64() + 2000;
        while (GetTickCount64() < deadline && !gotPong) {
            if (alice.WaitFor(CMD_PONG, payload, 200)) gotPong = true;
        }
        report.Check(gotPong, "心跳 PING 收到 PONG 应答");
    }

    // ---- 5. 文件分块传输 ----
    {
        // 造一个跨多个分块、2 MB 的文件；文件名故意带中文与空格
        std::string fileData;
        fileData.reserve(2 * 1024 * 1024);
        for (int i = 0; i < 2 * 1024 * 1024; ++i) {
            fileData.push_back(static_cast<char>('A' + (i * 7 + 3) % 26));
        }
        const std::string fileName = "中文文件名 测试.bin";
        const uint32_t fileId = 20250101;
        const uint32_t chunkSize = kFileChunkSize;

        PacketWriter req;
        req.PutStr("bob");
        req.PutU32(fileId);
        req.PutStr(fileName);
        req.PutU64(fileData.size());
        req.PutU32(chunkSize);
        alice.Send(CMD_FILE_REQ, req.Data());

        std::string payload;
        report.Check(bob.WaitFor(CMD_FILE_REQ, payload, 3000), "bob 收到文件传输请求");
        PacketReader reader(payload.data(), payload.size());
        const std::string from = reader.GetStr();
        const uint32_t recvFileId = reader.GetU32();
        const std::string recvFileName = reader.GetStr();
        const uint64_t fileSize = reader.GetU64();
        const uint32_t recvChunkSize = reader.GetU32();
        report.Check(from == "alice" && recvFileId == fileId, "文件请求的发送者与编号正确");
        report.Check(fileSize == fileData.size(), "文件大小正确（2 MB）");
        report.Check(recvFileName == fileName, "文件名含中文与空格也能原样送达");

        // 分块发送
        const uint32_t totalChunks =
            static_cast<uint32_t>((fileData.size() + recvChunkSize - 1) / recvChunkSize);
        for (uint32_t i = 0; i < totalChunks; ++i) {
            const size_t offset = static_cast<size_t>(i) * recvChunkSize;
            const size_t len = (std::min)(static_cast<size_t>(recvChunkSize),
                                          fileData.size() - offset);
            PacketWriter chunk;
            chunk.PutU32(fileId);
            chunk.PutU32(i);
            chunk.PutU32(static_cast<uint32_t>(len));
            chunk.PutBytes(fileData.data() + offset, len);
            alice.Send(CMD_FILE_CHUNK, chunk.Data());
        }
        PacketWriter done;
        done.PutU32(fileId);
        done.PutU32(totalChunks);
        alice.Send(CMD_FILE_DONE, done.Data());

        // bob 接收并重组
        std::vector<std::string> parts(totalChunks);
        std::vector<bool> received(totalChunks, false);
        size_t receivedCount = 0;
        bool sawDone = false;
        const ULONGLONG deadline = GetTickCount64() + 5000;
        while (GetTickCount64() < deadline && !sawDone) {
            std::string packetPayload;
            if (!bob.WaitFor(CMD_FILE_CHUNK, packetPayload, 200)) {
                if (bob.Take(CMD_FILE_DONE, packetPayload)) {
                    sawDone = true;
                    break;
                }
                continue;
            }
            PacketReader cr(packetPayload.data(), packetPayload.size());
            const uint32_t fid = cr.GetU32();
            const uint32_t index = cr.GetU32();
            const uint32_t nBytes = cr.GetU32();
            std::string data(nBytes, '\0');
            cr.GetBytes(&data[0], nBytes);
            if (fid == fileId && index < totalChunks && !received[index]) {
                parts[index] = data;
                received[index] = true;
                ++receivedCount;
            }
        }
        // 收尾：确认 DONE
        if (!sawDone) {
            std::string packetPayload;
            sawDone = bob.WaitFor(CMD_FILE_DONE, packetPayload, 2000);
        }
        report.Check(sawDone, "bob 收到文件结束标记");
        report.Check(receivedCount == totalChunks,
                     "分块全部到达（" + std::to_string(receivedCount) + "/" +
                         std::to_string(totalChunks) + " 块）");

        std::string assembled;
        for (const std::string& part : parts) assembled += part;
        report.Check(assembled == fileData, "重组后的文件内容与原文件一致");

        // bob 回报接收结果，alice 应收到转发
        PacketWriter res;
        res.PutStr("alice");
        res.PutU32(fileId);
        res.PutU8(FILE_OK);
        res.PutStr("文件接收完成");
        bob.Send(CMD_FILE_RESULT, res.Data());
        std::string resultPayload;
        report.Check(alice.WaitFor(CMD_FILE_RESULT, resultPayload, 3000),
                     "alice 收到文件接收结果");
    }

    // ---- 6. 历史关键词查询（含隐私过滤） ----
    {
        PacketWriter query;
        query.PutStr("群聊消息");
        alice.Send(CMD_HISTORY_QUERY, query.Data());
        std::string payload;
        report.Check(alice.WaitFor(CMD_HISTORY_ACK, payload, 3000), "历史查询收到应答");
        PacketReader reader(payload.data(), payload.size());
        const uint16_t count = reader.GetU16();
        report.Check(count >= 1, "关键词“群聊消息”命中 " + std::to_string(count) + " 条记录");
        bool matched = false;
        for (uint16_t i = 0; i < count; ++i) {
            reader.GetU64();
            const std::string from = reader.GetStr();
            const std::string to = reader.GetStr();
            const std::string text = reader.GetStr();
            if (from == "alice" && to == "#group" && text == "大家好，这是群聊消息") {
                matched = true;
            }
        }
        report.Check(matched, "命中的记录内容与接收者字段正确");
    }

    // ---- 7. 私聊内容不应对第三方可见 ----
    carol.Connect(port);
    carol.Send(CMD_LOGIN, LoginPayload("carol"));
    {
        uint8_t carolResult = 255;
        std::string carolText;
        report.Check(carol.TakeLoginAck(carolResult, carolText), "carol 登录");
        report.Check(carolResult == LOGIN_OK, "carol 登录成功");
    }
    {
        // 加入前的公开消息：carol 应自动收到之前那条群聊，但收不到 alice↔bob 的私聊
        std::string recent;
        const bool got = carol.WaitFor(CMD_RECENT_HISTORY, recent, 3000);
        report.Check(got, "新登录用户自动收到加入前的公开消息");
        if (got) {
            PacketReader reader(recent.data(), recent.size());
            const uint16_t count = reader.GetU16();
            bool sawGroup = false;
            bool sawPrivate = false;
            for (uint16_t i = 0; i < count; ++i) {
                reader.GetU64();
                reader.GetStr();
                const std::string to = reader.GetStr();
                const std::string text = reader.GetStr();
                if (text == "大家好，这是群聊消息") sawGroup = true;
                if (text == "这是私聊消息") sawPrivate = true;
            }
            report.Check(sawGroup, "加入前的公开消息包含之前的群聊内容（" +
                                        std::to_string(count) + " 条）");
            report.Check(!sawPrivate, "加入前的公开消息不含他人私聊");
        }
    }
    {
        // carol 用关键词搜别人的私聊内容，应当一无所获
        PacketWriter query;
        query.PutStr("这是私聊消息");
        carol.Send(CMD_HISTORY_QUERY, query.Data());
        std::string payload;
        report.Check(carol.WaitFor(CMD_HISTORY_ACK, payload, 3000), "carol 历史查询收到应答");
        PacketReader reader(payload.data(), payload.size());
        const uint16_t count = reader.GetU16();
        report.Check(count == 0, "第三方搜不到别人的私聊（命中 " + std::to_string(count) + " 条）");

        // alice 是发送方，应该能搜到自己那条私聊
        alice.Send(CMD_HISTORY_QUERY, query.Data());
        std::string mine;
        report.Check(alice.WaitFor(CMD_HISTORY_ACK, mine, 3000), "alice 历史查询收到应答");
        PacketReader mineReader(mine.data(), mine.size());
        const uint16_t myCount = mineReader.GetU16();
        report.Check(myCount >= 1, "发送方自己仍能查到该私聊（命中 " +
                                       std::to_string(myCount) + " 条）");
    }

    // ---- 8. 离线消息补发 ----
    carol.Close();  // carol 掉线

    // 等服务端真正把 carol 从会话表摘除（轮询在线列表，最多 3 秒）。
    // 之前用固定 WaitMs(600)，机器负载高时会不够，导致私聊被当成“在线”转发掉。
    {
        const ULONGLONG deadline = GetTickCount64() + 3000;
        while (GetTickCount64() < deadline) {
            alice.Send(CMD_PING, std::string());  // 保活，避免 alice 自己被心跳清理
            alice.Drain(0);
            alice.Send(CMD_USER_LIST, std::string());
            std::string payload;
            if (!alice.WaitFor(CMD_USER_LIST_ACK, payload, 600)) continue;
            PacketReader reader(payload.data(), payload.size());
            const uint16_t count = reader.GetU16();
            bool hasCarol = false;
            for (uint16_t i = 0; i < count; ++i) {
                if (reader.GetStr() == "carol") hasCarol = true;
            }
            if (!hasCarol) break;
        }
    }

    alice.Send(CMD_PRIVATE_MSG, PrivatePayload("carol", "你不在线时我发的消息"));
    {
        std::string payload;
        // 服务器应回一条系统提示（说明消息已暂存）
        bool noticed = false;
        const ULONGLONG deadline = GetTickCount64() + 2000;
        while (GetTickCount64() < deadline && !noticed) {
            if (alice.WaitFor(CMD_SYSTEM_NOTICE, payload, 200)) {
                PacketReader reader(payload.data(), payload.size());
                const std::string text = reader.GetStr();
                if (text.find("暂存") != std::string::npos) noticed = true;
            }
        }
        report.Check(noticed, "发送离线消息时收到“已暂存”提示");
    }

    {
        MockClient carol2;
        report.Check(carol2.Connect(port), "carol 重新连接");
        carol2.Send(CMD_LOGIN, LoginPayload("carol"));
        uint8_t carolResult = 255;
        std::string carolText;
        report.Check(carol2.TakeLoginAck(carolResult, carolText), "carol 重新登录");
        report.Check(carolResult == LOGIN_OK, "重新登录成功");

        std::string payload;
        bool gotOffline = false;
        const ULONGLONG deadline = GetTickCount64() + 2000;
        while (GetTickCount64() < deadline && !gotOffline) {
            if (carol2.WaitFor(CMD_SYSTEM_NOTICE, payload, 200)) {
                PacketReader reader(payload.data(), payload.size());
                const std::string text = reader.GetStr();
                if (text.find("你不在线时我发的消息") != std::string::npos) gotOffline = true;
            }
        }
        report.Check(gotOffline, "上线后收到补发的离线消息");
    }

    // ---- 9. 心跳超时清理 ----
    {
        // bob 不再发心跳，服务端 idleTimeoutSec 后应把它踢掉；
        // alice 在这期间持续发心跳维持在线，以免连自己也一起超时被清理。
        bool bobGone = false;
        const ULONGLONG deadline = GetTickCount64() + 8000;
        std::string payload;
        while (GetTickCount64() < deadline && !bobGone) {
            alice.Send(CMD_PING, std::string());  // 维持 alice 在线
            WaitMs(400);
            alice.Drain(0);                       // 丢弃积压的旧列表，只看最新一次
            alice.Send(CMD_USER_LIST, std::string());
            if (!alice.WaitFor(CMD_USER_LIST_ACK, payload, 800)) continue;
            PacketReader reader(payload.data(), payload.size());
            const uint16_t count = reader.GetU16();
            bool hasBob = false;
            for (uint16_t i = 0; i < count; ++i) {
                if (reader.GetStr() == "bob") hasBob = true;
            }
            if (!hasBob) bobGone = true;
        }
        report.Check(bobGone, "心跳超时的 bob 被服务端清理出在线列表");
    }

    server.Stop();
    DeleteFileA((options.dataDir + "\\history.log").c_str());
    RemoveDirContents(options.dataDir + "\\offline");
    RemoveDirectoryA((options.dataDir + "\\offline").c_str());
    RemoveDirectoryA(options.dataDir.c_str());

    // ---- 10. ChatClient 网络层：发送进度回报 + 发送中途断开不卡死 ----
    {
        ServerOptions opt2;
        opt2.port = 0;
        opt2.dataDir = "data_e2e2";
        opt2.idleTimeoutSec = 60;
        opt2.heartbeatScanMs = 2000;
        opt2.maxClients = 8;
        CreateDirectoryA(opt2.dataDir.c_str(), nullptr);
        DeleteFileA((opt2.dataDir + "\\history.log").c_str());

        ChatServer server2(opt2);
        if (!server2.Start()) {
            report.Check(false, "第二个服务端启动（用于客户端网络层测试）");
        } else {
            const int port2 = server2.Port();

            // 接收方：模拟客户端
            MockClient peer;
            report.Check(peer.Connect(port2), "接收方连接");
            peer.Send(CMD_LOGIN, LoginPayload("peer"));
            uint8_t peerResult = 255;
            std::string peerText;
            report.Check(peer.TakeLoginAck(peerResult, peerText), "接收方登录");
            report.Check(peerResult == LOGIN_OK, "接收方登录成功");

            // 用与 GUI 完全相同的 ChatClient 作为发送方
            std::atomic<int> progressCalls{0};
            std::atomic<int> maxPercent{0};
            std::atomic<bool> finished{false};
            std::atomic<bool> failed{false};
            std::atomic<int> recvCalls{0};
            std::atomic<int> recvMaxPercent{0};
            std::atomic<bool> recvFinished{false};
            std::atomic<bool> recvFailed{false};
            ChatClient::Callbacks cb;
            cb.onPacket = [](uint16_t, const std::string&) {};
            cb.onNotice = [](const std::string&) {};
            cb.onDisconnected = []() {};
            cb.onFileProgress = [&](const FileProgress& p) {
                if (!p.outgoing) {  // 接收方向
                    recvCalls.fetch_add(1);
                    if (p.finished) {
                        recvFinished.store(true);
                        recvFailed.store(p.failed);
                    } else if (p.percent > recvMaxPercent.load()) {
                        recvMaxPercent.store(p.percent);
                    }
                    return;
                }
                progressCalls.fetch_add(1);
                if (p.finished) {
                    finished.store(true);
                    failed.store(p.failed);
                } else if (p.percent > maxPercent.load()) {
                    maxPercent.store(p.percent);
                }
            };

            ChatClient sender;
            std::string err;
            report.Check(sender.Connect("127.0.0.1", port2, cb, err),
                         "ChatClient 连接服务器（" + err + "）");
            PacketWriter login;
            login.PutStr("sender");
            sender.Send(CMD_LOGIN, login.Data());
            WaitMs(300);

            // 造一个 2 MB 文件（32 × 64 KB）
            const std::wstring smallPath = L"data_e2e2\\progress_small.bin";
            {
                HANDLE h = CreateFileW(smallPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                                       FILE_ATTRIBUTE_NORMAL, nullptr);
                std::vector<char> block(kFileChunkSize, 'Z');
                for (int i = 0; i < 32; ++i) {
                    DWORD written = 0;
                    WriteFile(h, block.data(), static_cast<DWORD>(block.size()), &written, nullptr);
                }
                CloseHandle(h);
            }

            report.Check(sender.SendFileAsync(smallPath, "peer", err), "启动 2 MB 文件发送");

            const uint32_t expectChunks = (2u * 1024 * 1024 + kFileChunkSize - 1) / kFileChunkSize;
            uint32_t gotChunks = 0;
            bool sawFileDone = false;
            const ULONGLONG fileDeadline = GetTickCount64() + 30000;
            while (GetTickCount64() < fileDeadline && !sawFileDone) {
                std::string packetPayload;
                if (peer.WaitFor(CMD_FILE_CHUNK, packetPayload, 300)) {
                    ++gotChunks;
                } else if (peer.Take(CMD_FILE_DONE, packetPayload)) {
                    sawFileDone = true;
                }
            }
            sender.WaitFileSendDone();

            report.Check(sawFileDone, "接收方收到文件结束标记");
            report.Check(gotChunks == expectChunks,
                         "接收方收齐所有分块（" + std::to_string(gotChunks) + "/" +
                             std::to_string(expectChunks) + "）");
            report.Check(progressCalls.load() >= 3,
                         "发送过程中多次回报进度（" + std::to_string(progressCalls.load()) + " 次）");
            report.Check(maxPercent.load() > 0,
                         "传输中百分比递增（峰值 " + std::to_string(maxPercent.load()) + "%）");
            report.Check(finished.load() && !failed.load(), "进度回调以成功结束");
            DeleteFileW(smallPath.c_str());

            // ---- 优先级：文件传输途中的聊天消息不能被文件块堵在最后 ----
            {
                const std::wstring bigPath2 = L"data_e2e2\\priority_big.bin";
                {
                    HANDLE h = CreateFileW(bigPath2.c_str(), GENERIC_WRITE, 0, nullptr,
                                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
                    std::vector<char> blk(kFileChunkSize, 'P');
                    for (int i = 0; i < 128; ++i) {  // 8 MB → 128 块
                        DWORD written = 0;
                        WriteFile(h, blk.data(), static_cast<DWORD>(blk.size()), &written, nullptr);
                    }
                    CloseHandle(h);
                }
                const uint32_t bigChunks = (8u * 1024 * 1024 + kFileChunkSize - 1) / kFileChunkSize;

                report.Check(sender.SendFileAsync(bigPath2, "peer", err), "启动 8 MB 文件发送");

                // 先收掉一部分块，确保文件传输正在进行中
                uint32_t chunksSeen = 0;
                const ULONGLONG startDeadline = GetTickCount64() + 15000;
                while (chunksSeen < bigChunks / 4 && GetTickCount64() < startDeadline) {
                    std::string p;
                    if (peer.WaitFor(CMD_FILE_CHUNK, p, 300)) ++chunksSeen;
                }

                // 传输途中发一条聊天消息
                PacketWriter chat;
                chat.PutStr("peer");
                chat.PutStr("文件传输途中的聊天消息");
                sender.Send(CMD_PRIVATE_MSG, chat.Data());

                uint32_t chunksWhenChatArrived = 0;
                bool chatArrived = false;
                const ULONGLONG chatDeadline = GetTickCount64() + 20000;
                while (GetTickCount64() < chatDeadline) {
                    std::string p;
                    if (peer.Take(CMD_PRIVATE_MSG_BC, p)) {
                        chatArrived = true;
                        chunksWhenChatArrived = chunksSeen;
                        break;
                    }
                    if (peer.WaitFor(CMD_FILE_CHUNK, p, 100)) ++chunksSeen;
                }

                report.Check(chatArrived, "文件传输期间聊天消息送到了");
                // 关键判定：聊天消息到达时文件远未发完 ⇒ 它插队了。
                // 若仍用单队列，聊天消息会排在全部 128 块之后，chunksWhenChatArrived 必然等于总块数。
                report.Check(chunksWhenChatArrived < bigChunks,
                             "聊天消息插队到文件块之间（收到 " +
                                 std::to_string(chunksWhenChatArrived) + "/" +
                                 std::to_string(bigChunks) + " 块时送达）");

                sender.WaitFileSendDone();
                DeleteFileW(bigPath2.c_str());
            }

            // ---- 接收方向也要有进度回报 ----
            {
                const std::wstring incomingPath = L"downloads\\接收方向测试.bin";
                DeleteFileW(incomingPath.c_str());

                std::string data(2 * 1024 * 1024, 'Q');
                const uint32_t fileId2 = 9002;
                PacketWriter req2;
                req2.PutStr("sender");  // 目标：ChatClient 登录的昵称
                req2.PutU32(fileId2);
                req2.PutStr("接收方向测试.bin");
                req2.PutU64(data.size());
                req2.PutU32(kFileChunkSize);
                peer.Send(CMD_FILE_REQ, req2.Data());

                const uint32_t chunks2 = (2u * 1024 * 1024 + kFileChunkSize - 1) / kFileChunkSize;
                for (uint32_t i = 0; i < chunks2; ++i) {
                    const size_t off = static_cast<size_t>(i) * kFileChunkSize;
                    const size_t len =
                        (std::min)(static_cast<size_t>(kFileChunkSize), data.size() - off);
                    PacketWriter chunk;
                    chunk.PutU32(fileId2);
                    chunk.PutU32(i);
                    chunk.PutU32(static_cast<uint32_t>(len));
                    chunk.PutBytes(data.data() + off, len);
                    peer.Send(CMD_FILE_CHUNK, chunk.Data());
                }
                PacketWriter done2;
                done2.PutU32(fileId2);
                done2.PutU32(chunks2);
                peer.Send(CMD_FILE_DONE, done2.Data());

                // 等接收方把文件落盘
                const ULONGLONG recvDeadline = GetTickCount64() + 20000;
                bool saved = false;
                while (GetTickCount64() < recvDeadline) {
                    HANDLE f = CreateFileW(incomingPath.c_str(), GENERIC_READ, FILE_SHARE_READ,
                                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
                    if (f != INVALID_HANDLE_VALUE) {
                        LARGE_INTEGER sz{};
                        GetFileSizeEx(f, &sz);
                        CloseHandle(f);
                        if (sz.QuadPart == static_cast<LONGLONG>(data.size())) {
                            saved = true;
                            break;
                        }
                    }
                    WaitMs(100);
                }
                report.Check(saved, "接收方落盘完成（2 MB，中文文件名）");
                report.Check(recvCalls.load() >= 2, "接收过程中也回报了进度（" +
                                                        std::to_string(recvCalls.load()) + " 次）");
                report.Check(recvMaxPercent.load() > 0, "接收进度百分比递增（峰值 " +
                                                            std::to_string(recvMaxPercent.load()) +
                                                            "%）");
                report.Check(recvFinished.load() && !recvFailed.load(), "接收进度回调以成功结束");
                DeleteFileW(incomingPath.c_str());
            }

            // ---- 发送途中连接断开：Close() 必须立刻返回 ----
            const std::wstring bigPath = L"data_e2e2\\progress_big.bin";
            {
                HANDLE h = CreateFileW(bigPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                                       FILE_ATTRIBUTE_NORMAL, nullptr);
                std::vector<char> block(kFileChunkSize, 'Y');
                for (int i = 0; i < 128; ++i) {  // 8 MB
                    DWORD written = 0;
                    WriteFile(h, block.data(), static_cast<DWORD>(block.size()), &written, nullptr);
                }
                CloseHandle(h);
            }
            report.Check(sender.SendFileAsync(bigPath, "peer", err), "启动 8 MB 文件发送");
            WaitMs(150);  // 让发送真正跑起来

            const ULONGLONG closeBegin = GetTickCount64();
            sender.CancelFileSend();
            sender.Close();
            const ULONGLONG closeCost = GetTickCount64() - closeBegin;
            report.Check(closeCost < 3000, "发送途中断开时 Close() 未卡死（耗时 " +
                                               std::to_string(closeCost) + " ms）");
            DeleteFileW(bigPath.c_str());

            server2.Stop();
        }

        DeleteFileA((opt2.dataDir + "\\history.log").c_str());
        RemoveDirContents(opt2.dataDir + "\\offline");
        RemoveDirectoryA((opt2.dataDir + "\\offline").c_str());
        RemoveDirectoryA(opt2.dataDir.c_str());
    }

    std::cout << "    端到端断言: " << report.checks << " 项，失败 " << report.failures << " 项\n";
    result.skipped = false;
    result.checks = report.checks;
    result.failures = report.failures;
    result.passed = (report.failures == 0);
    return result;
}

}  // namespace pegion

