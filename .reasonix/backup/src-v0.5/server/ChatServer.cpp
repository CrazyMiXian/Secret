// ChatServer.cpp
#include "server/ChatServer.h"

#include <algorithm>
#include <cstdio>
#include <fstream>
#include <sstream>

#include "common/Logger.h"
#include "common/Text.h"
#include "common/WinSockUtil.h"
#include "ds/ScopedSRWLock.h"

namespace pegion {

namespace {

// 当前时间（Unix 毫秒）
uint64_t NowMs() {
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER value;
    value.LowPart = ft.dwLowDateTime;
    value.HighPart = ft.dwHighDateTime;
    // FILETIME 以 1601-01-01 为起点，100ns 为单位
    return (value.QuadPart - 116444736000000000ull) / 10000ull;
}

// 昵称只允许字母、数字、下划线与常见中文，避免用于文件名或协议分隔时出问题
bool ValidNick(const std::string& nick) {
    if (nick.empty() || nick.size() > 31) return false;
    for (char c : nick) {
        const unsigned char u = static_cast<unsigned char>(c);
        if (u < 0x80) {
            const bool ok = (u >= '0' && u <= '9') || (u >= 'a' && u <= 'z') ||
                            (u >= 'A' && u <= 'Z') || u == '_' || u == '-' || u == '.';
            if (!ok) return false;
        }
    }
    return true;
}

// 路径一律走宽字符 API：数据目录或昵称里带中文时才不会因为 UTF-8↔ANSI 转换失败
void EnsureDirectoryW(const std::string& utf8Dir) {
    if (utf8Dir.empty()) return;
    CreateDirectoryW(Utf8ToWide(utf8Dir).c_str(), nullptr);
}

bool ReadWholeFile(const std::string& utf8Path, std::string& out) {
    HANDLE h = CreateFileW(Utf8ToWide(utf8Path).c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(h, &size) || size.QuadPart <= 0) {
        CloseHandle(h);
        return false;
    }
    out.resize(static_cast<size_t>(size.QuadPart));
    DWORD read = 0;
    const bool ok = ReadFile(h, &out[0], static_cast<DWORD>(out.size()), &read, nullptr) != 0;
    CloseHandle(h);
    if (ok) out.resize(read);
    return ok;
}

constexpr const char* kGroupTag = "#group";

// 会话套接字的发送超时：慢客户端导致 send 阻塞时，最多卡这么久
constexpr DWORD kSessionSendTimeoutMs = 2000;

}  // namespace

ChatServer::ChatServer(const ServerOptions& options) : options_(options) {
    InitializeSRWLock(&relayLock_);
}

ChatServer::~ChatServer() {
    Stop();
    if (stopEvent_ != nullptr) {
        CloseHandle(stopEvent_);
        stopEvent_ = nullptr;
    }
    if (exitEvent_ != nullptr) {
        CloseHandle(exitEvent_);
        exitEvent_ = nullptr;
    }
}

bool ChatServer::Start() {
    stop_ = false;
    stopEvent_ = CreateEventA(nullptr, TRUE, FALSE, nullptr);
    exitEvent_ = CreateEventA(nullptr, TRUE, FALSE, nullptr);

    listenSock_ = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listenSock_ == INVALID_SOCKET) {
        LogError("创建监听套接字失败: " + LastSocketErrorText());
        return false;
    }
    int reuse = 1;
    setsockopt(listenSock_, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse),
               sizeof(reuse));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(static_cast<u_short>(options_.port));
    if (bind(listenSock_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == SOCKET_ERROR) {
        LogError("绑定端口 " + std::to_string(options_.port) + " 失败: " + LastSocketErrorText());
        closesocket(listenSock_);
        listenSock_ = INVALID_SOCKET;
        return false;
    }
    if (listen(listenSock_, SOMAXCONN) == SOCKET_ERROR) {
        LogError("监听失败: " + LastSocketErrorText());
        closesocket(listenSock_);
        listenSock_ = INVALID_SOCKET;
        return false;
    }

    // 端口传 0 时由系统分配，这里取回实际端口
    sockaddr_in bound{};
    int boundLen = sizeof(bound);
    if (getsockname(listenSock_, reinterpret_cast<sockaddr*>(&bound), &boundLen) == 0) {
        actualPort_ = ntohs(bound.sin_port);
    } else {
        actualPort_ = options_.port;
    }

    EnsureDirectoryW(options_.dataDir);
    EnsureDirectoryW(OfflineDir());
    if (history_.Open(options_.dataDir + "\\history.log")) {
        LogInfo("历史日志: " + options_.dataDir + "\\history.log, 已加载 " +
                std::to_string(history_.Count()) + " 条记录");
    } else {
        LogWarn("历史日志打开失败，历史查询仅在内存中可用");
    }

    acceptThread_ = std::thread(&ChatServer::AcceptLoop, this);
    heartbeatThread_ = std::thread(&ChatServer::HeartbeatLoop, this);
    historyThread_ = std::thread(&ChatServer::HistoryLoop, this);

    LogInfo("服务端启动完成，监听端口 " + std::to_string(actualPort_) + "，最大在线 " +
            std::to_string(options_.maxClients) + "，心跳超时 " +
            std::to_string(options_.idleTimeoutSec) + " 秒");
    return true;
}

void ChatServer::Stop() {
    if (stop_.exchange(true)) return;  // 幂等
    LogInfo("服务端正在停止...");

    if (listenSock_ != INVALID_SOCKET) {
        closesocket(listenSock_);  // 让 select/accept 立刻返回
        listenSock_ = INVALID_SOCKET;
    }
    if (stopEvent_ != nullptr) SetEvent(stopEvent_);

    // 通知所有会话关闭（表里持有的引用由 Clear 统一释放）
    std::vector<ClientSession*> all = sessions_.Snapshot();
    for (ClientSession* s : all) {
        s->RequestClose();
        s->Release();
    }
    sessions_.Clear();

    // 等待会话的收发线程退出（最多 5 秒）
    for (int i = 0; i < 500 && workerThreads_.load() > 0; ++i) {
        if (i == 100 || i == 300) {
            LogWarn("等待会话线程退出中，剩余 " + std::to_string(workerThreads_.load()) + " 个");
        }
        Sleep(10);
    }
    if (workerThreads_.load() > 0) {
        LogWarn("仍有 " + std::to_string(workerThreads_.load()) + " 个会话线程未退出");
    }

    if (acceptThread_.joinable()) acceptThread_.join();
    if (heartbeatThread_.joinable()) heartbeatThread_.join();
    if (historyThread_.joinable()) historyThread_.join();

    history_.Flush();
    history_.Close();

    if (exitEvent_ != nullptr) SetEvent(exitEvent_);
    LogInfo("服务端已停止");
}

void ChatServer::WaitForExit() {
    if (exitEvent_ != nullptr) {
        WaitForSingleObject(exitEvent_, INFINITE);
    }
}

void ChatServer::AddWorkerThreads(int delta) { workerThreads_.fetch_add(delta); }

// ---------------------------------------------------------------------------
// 接受连接
// ---------------------------------------------------------------------------
void ChatServer::AcceptLoop() {
    while (!stop_.load()) {
        fd_set readSet;
        FD_ZERO(&readSet);
        FD_SET(listenSock_, &readSet);
        timeval timeout{0, 200000};  // 200 ms：既省 CPU，又能及时响应停机
        const int ready = select(0, &readSet, nullptr, nullptr, &timeout);
        if (ready <= 0) continue;

        sockaddr_in addr{};
        int addrLen = sizeof(addr);
        SOCKET client = accept(listenSock_, reinterpret_cast<sockaddr*>(&addr), &addrLen);
        if (client == INVALID_SOCKET) continue;

        if (sessions_.Size() >= static_cast<size_t>(options_.maxClients)) {
            LogWarn("在线人数已达上限，拒绝新连接");
            closesocket(client);
            continue;
        }

        // 给客户端套接字设发送超时：慢客户端导致 send 阻塞时，
        // 发送线程最多卡 2 秒就能回到循环顶部检查关闭标志，不会拖住停机。
        DWORD sendTimeout = kSessionSendTimeoutMs;
        setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&sendTimeout),
                   sizeof(sendTimeout));

        ClientSession* session = new ClientSession(this, client, addr);
        if (!session->Start()) {
            session->Release();
            continue;
        }
        session->Release();  // 创建者引用交给收发线程与在线会话表
        LogInfo("新连接: " + session->PeerText());
    }
}

// ---------------------------------------------------------------------------
// 心跳扫描：清理长时间无报文的会话
// ---------------------------------------------------------------------------
void ChatServer::HeartbeatLoop() {
    const ULONGLONG timeoutMs = static_cast<ULONGLONG>(options_.idleTimeoutSec) * 1000ull;
    while (WaitForSingleObject(stopEvent_, static_cast<DWORD>(options_.heartbeatScanMs)) ==
           WAIT_TIMEOUT) {
        const ULONGLONG now = GetTickCount64();
        // CollectIf 在共享锁内完成遍历并增引用，谓词里不调用其它加锁函数
        std::vector<ClientSession*> idle = sessions_.CollectIf([&](ClientSession* s) {
            return now - s->LastActive() > timeoutMs;
        });
        for (ClientSession* s : idle) {
            LogWarn("心跳超时，清理会话: " + s->Nick() + " (" + s->PeerText() + ")");
            s->RequestClose();
            OnSessionClosed(s);  // 摘表 + 广播离开
            s->Release();
        }
    }
}

// ---------------------------------------------------------------------------
// 历史落盘线程：周期性把缓冲区刷入磁盘
// ---------------------------------------------------------------------------
void ChatServer::HistoryLoop() {
    while (WaitForSingleObject(stopEvent_, 1000) == WAIT_TIMEOUT) {
        history_.Flush();
    }
}

// ---------------------------------------------------------------------------
// 报文分派
// ---------------------------------------------------------------------------
void ChatServer::HandlePacket(ClientSession* session, uint16_t command, uint16_t seq,
                              const std::string& payload) {
    switch (command) {
        case CMD_LOGIN: HandleLogin(session, payload); break;
        case CMD_GROUP_MSG: HandleGroupMessage(session, payload); break;
        case CMD_PRIVATE_MSG: HandlePrivateMessage(session, payload); break;
        case CMD_USER_LIST: HandleUserList(session); break;
        case CMD_PING: session->Touch(); session->Send(CMD_PONG, std::string(), seq); break;
        case CMD_FILE_REQ: HandleFileRequest(session, payload); break;
        case CMD_FILE_CHUNK: HandleFileChunk(session, payload); break;
        case CMD_FILE_DONE: HandleFileDone(session, payload); break;
        case CMD_FILE_RESULT: HandleFileResult(session, payload); break;
        case CMD_HISTORY_QUERY: HandleHistoryQuery(session, payload); break;
        default:
            LogWarn("未知命令字: " + std::to_string(command) + " 来自 " + session->PeerText());
            break;
    }
}

void ChatServer::HandleLogin(ClientSession* session, const std::string& payload) {
    PacketReader reader(payload.data(), payload.size());
    const std::string nick = Trim(reader.GetStr());
    if (!reader.Ok()) return;

    if (session->LoggedIn()) {
        SendLoginAck(session, LOGIN_BAD_NICK, "你已经登录过了");
        return;
    }
    if (!ValidNick(nick)) {
        SendLoginAck(session, LOGIN_BAD_NICK,
                     "昵称须为 1~31 字节，且只含字母、数字、下划线、点、横线或中文");
        return;
    }
    if (sessions_.Size() >= static_cast<size_t>(options_.maxClients)) {
        SendLoginAck(session, LOGIN_SERVER_FULL, "服务器在线人数已满，请稍后再试");
        return;
    }

    // 写者：先设置昵称（表以它为键），再插入；插入失败说明昵称已被占用
    session->SetNick(nick);
    if (!sessions_.Add(nick, session)) {
        session->SetNick("");
        SendLoginAck(session, LOGIN_NICK_TAKEN, "昵称 " + nick + " 已被占用，请换一个");
        return;
    }

    SendLoginAck(session, LOGIN_OK, "欢迎加入，当前在线 " +
                                         std::to_string(sessions_.Size()) + " 人");
    NotifyPresence(nick, 1);   // 通知其他人：有人上线
    BroadcastUserList();       // 刷新所有人的在线列表（含自己）
    // 先补发离线私聊，再推送加入前的公开消息（顺序上先私聊更符合直觉）
    DeliverOfflineMessages(session);
    SendRecentPublicMessages(session);
    LogInfo("登录成功: " + nick + " (" + session->PeerText() + ")，当前在线 " +
            std::to_string(sessions_.Size()) + " 人");
}

void ChatServer::HandleGroupMessage(ClientSession* session, const std::string& payload) {
    if (!session->LoggedIn()) {
        SendNotice(session, "请先登录");
        return;
    }
    PacketReader reader(payload.data(), payload.size());
    const std::string text = reader.GetStr();
    if (!reader.Ok() || text.empty()) return;
    if (text.size() > 8000) {
        SendNotice(session, "消息过长（上限 8000 字节）");
        return;
    }

    const std::string from = session->Nick();
    const uint64_t now = NowMs();
    PacketWriter writer;
    writer.PutStr(from);
    writer.PutU64(now);
    writer.PutStr(text);
    // 一次提交、多目标投递：广播方只负责入队，不会被慢客户端阻塞
    BroadcastPacket(CMD_GROUP_MSG_BC, writer.Data());

    history_.Append(now, from, kGroupTag, text);
}

void ChatServer::HandlePrivateMessage(ClientSession* session, const std::string& payload) {
    if (!session->LoggedIn()) {
        SendNotice(session, "请先登录");
        return;
    }
    PacketReader reader(payload.data(), payload.size());
    const std::string to = Trim(reader.GetStr());
    const std::string text = reader.GetStr();
    if (!reader.Ok() || to.empty() || text.empty()) return;
    if (text.size() > 8000) {
        SendNotice(session, "消息过长（上限 8000 字节）");
        return;
    }

    const std::string from = session->Nick();
    const uint64_t now = NowMs();

    ClientSession* target = sessions_.Find(to);  // 读者
    if (target == nullptr) {
        // 先落盘再提示：否则客户端收到「已暂存」后立刻重连，可能读到还没写完的文件
        SaveOfflineMessage(to, from, text);
        SendNotice(session, "用户 " + to + " 不在线，消息已暂存，待其上线后补发");
    } else {
        PacketWriter writer;
        writer.PutStr(from);
        writer.PutU64(now);
        writer.PutStr(text);
        target->Send(CMD_PRIVATE_MSG_BC, writer.Data());
        target->Release();
    }
    history_.Append(now, from, to, text);
}

void ChatServer::HandleUserList(ClientSession* session) { SendUserList(session); }

void ChatServer::HandleFileRequest(ClientSession* session, const std::string& payload) {
    if (!session->LoggedIn()) {
        SendNotice(session, "请先登录");
        return;
    }
    PacketReader reader(payload.data(), payload.size());
    const std::string to = Trim(reader.GetStr());
    const uint32_t fileId = reader.GetU32();
    const std::string fileName = reader.GetStr();
    const uint64_t fileSize = reader.GetU64();
    const uint32_t chunkSize = reader.GetU32();
    if (!reader.Ok() || to.empty() || chunkSize == 0) return;

    const std::string from = session->Nick();
    ClientSession* target = sessions_.Find(to);
    if (target == nullptr) {
        PacketWriter writer;
        writer.PutStr(from);           // 这条结果发给谁
        writer.PutU32(fileId);
        writer.PutU8(FILE_TARGET_OFFLINE);
        writer.PutStr("用户 " + to + " 不在线，无法接收文件");
        session->Send(CMD_FILE_RESULT, writer.Data());
        return;
    }

    const uint32_t totalChunks =
        static_cast<uint32_t>((fileSize + chunkSize - 1) / static_cast<uint64_t>(chunkSize));
    PutFileRelay(from, fileId, to, totalChunks);

    PacketWriter writer;
    writer.PutStr(from);
    writer.PutU32(fileId);
    writer.PutStr(fileName);
    writer.PutU64(fileSize);
    writer.PutU32(chunkSize);
    target->Send(CMD_FILE_REQ, writer.Data());
    target->Release();
    LogInfo(from + " 向 " + to + " 发送文件 " + fileName + "（" + std::to_string(fileSize) +
            " 字节，" + std::to_string(totalChunks) + " 块）");
}

void ChatServer::HandleFileChunk(ClientSession* session, const std::string& payload) {
    if (!session->LoggedIn()) return;
    PacketReader reader(payload.data(), payload.size());
    const uint32_t fileId = reader.GetU32();
    const uint32_t chunkIndex = reader.GetU32();
    const uint32_t nBytes = reader.GetU32();
    if (!reader.Ok() || nBytes > kFileChunkSize) return;
    std::vector<char> data(nBytes);
    if (nBytes > 0 && !reader.GetBytes(data.data(), nBytes)) return;

    std::string to;
    if (!FindFileRelay(session->Nick(), fileId, to)) {
        // 没有对应的传输登记（可能是过期块），静默丢弃
        return;
    }
    ClientSession* target = sessions_.Find(to);
    if (target == nullptr) return;

    PacketWriter writer;
    writer.PutU32(fileId);
    writer.PutU32(chunkIndex);
    writer.PutU32(nBytes);
    if (nBytes > 0) writer.PutBytes(data.data(), nBytes);
    const std::string packetPayload = writer.Data();

    // 背压：目标会话的发送队列按字节限流。队列满时短暂等待重试，
    // 让发送方的 TCP 窗口自然收紧，而不是把几十 MB 文件块全灌进服务器内存。
    bool delivered = false;
    for (int attempt = 0; attempt < 300; ++attempt) {
        if (target->Send(CMD_FILE_CHUNK, packetPayload)) {
            delivered = true;
            break;
        }
        if (target->Closing()) break;
        Sleep(10);
    }
    target->Release();

    if (!delivered) {
        LogWarn("文件块转发失败（接收方队列长期拥塞），丢弃第 " + std::to_string(chunkIndex) +
                " 块");
    }
}

void ChatServer::HandleFileDone(ClientSession* session, const std::string& payload) {
    if (!session->LoggedIn()) return;
    PacketReader reader(payload.data(), payload.size());
    const uint32_t fileId = reader.GetU32();
    const uint32_t totalChunks = reader.GetU32();
    if (!reader.Ok()) return;

    std::string to;
    uint32_t expectChunks = 0;
    if (!TakeFileRelay(session->Nick(), fileId, &expectChunks, to)) return;

    ClientSession* target = sessions_.Find(to);
    if (target == nullptr) return;
    PacketWriter writer;
    writer.PutU32(fileId);
    writer.PutU32(totalChunks > 0 ? totalChunks : expectChunks);
    target->Send(CMD_FILE_DONE, writer.Data());
    target->Release();
}

void ChatServer::HandleFileResult(ClientSession* session, const std::string& payload) {
    PacketReader reader(payload.data(), payload.size());
    const std::string to = Trim(reader.GetStr());
    const uint32_t fileId = reader.GetU32();
    const uint8_t ok = reader.GetU8();
    const std::string text = reader.GetStr();
    if (!reader.Ok() || to.empty()) return;

    ClientSession* target = sessions_.Find(to);
    if (target == nullptr) return;
    PacketWriter writer;
    writer.PutStr(to);
    writer.PutU32(fileId);
    writer.PutU8(ok);
    writer.PutStr(text);
    target->Send(CMD_FILE_RESULT, writer.Data());
    target->Release();
}

void ChatServer::HandleHistoryQuery(ClientSession* session, const std::string& payload) {
    PacketReader reader(payload.data(), payload.size());
    const std::string keyword = Trim(reader.GetStr());
    if (!reader.Ok()) return;

    std::vector<HistoryRecord> all;
    if (keyword.empty()) {
        all = history_.Recent(500);  // 空关键词：先多取一些，过滤后再截断
    } else {
        all = history_.Search(keyword);
    }

    // 隐私过滤：群聊消息所有人可见；私聊只允许收发双方查看
    const std::string me = session->Nick();
    std::vector<HistoryRecord> hits;
    hits.reserve(all.size());
    for (const HistoryRecord& rec : all) {
        const bool isGroup = (rec.to == kGroupTag);
        if (isGroup || rec.from == me || rec.to == me) {
            hits.push_back(rec);
        }
    }
    if (hits.size() > 200) hits.resize(200);

    PacketWriter writer;
    writer.PutU16(static_cast<uint16_t>(hits.size()));
    for (const HistoryRecord& rec : hits) {
        writer.PutU64(rec.time);
        writer.PutStr(rec.from);
        writer.PutStr(rec.to);
        writer.PutStr(rec.text);
    }
    session->Send(CMD_HISTORY_ACK, writer.Data());
    LogInfo(me + " 查询历史关键词 \"" + keyword + "\"，命中 " + std::to_string(hits.size()) +
            " 条（已过滤他人私聊）");
}

// ---------------------------------------------------------------------------
// 登录后自动推送最近的公开消息（让新人一进来就能看到上下文）
// ---------------------------------------------------------------------------
void ChatServer::SendRecentPublicMessages(ClientSession* session) {
    const size_t kRecentLimit = 30;
    const std::vector<HistoryRecord> recent = history_.Recent(300);
    std::vector<HistoryRecord> publicMessages;
    for (const HistoryRecord& rec : recent) {
        if (rec.to == kGroupTag) publicMessages.push_back(rec);
    }
    if (publicMessages.size() > kRecentLimit) {
        publicMessages.erase(publicMessages.begin(),
                             publicMessages.end() - static_cast<ptrdiff_t>(kRecentLimit));
    }
    if (publicMessages.empty()) return;

    PacketWriter writer;
    writer.PutU16(static_cast<uint16_t>(publicMessages.size()));
    for (const HistoryRecord& rec : publicMessages) {
        writer.PutU64(rec.time);
        writer.PutStr(rec.from);
        writer.PutStr(rec.to);
        writer.PutStr(rec.text);
    }
    session->Send(CMD_RECENT_HISTORY, writer.Data());
    LogInfo("向 " + session->Nick() + " 推送加入前的公开消息 " +
            std::to_string(publicMessages.size()) + " 条");
}

// ---------------------------------------------------------------------------
// 会话关闭
// ---------------------------------------------------------------------------
void ChatServer::OnSessionClosed(ClientSession* session) {
    const std::string nick = session->Nick();
    if (nick.empty()) return;  // 未登录的连接直接消失，无需广播
    if (sessions_.Remove(nick)) {
        LogInfo("会话离开: " + nick + "，当前在线 " + std::to_string(sessions_.Size()) + " 人");
        NotifyPresence(nick, 2);
        BroadcastUserList();
    }
}

// ---------------------------------------------------------------------------
// 广播与应答
// ---------------------------------------------------------------------------
void ChatServer::BroadcastPacket(uint16_t command, const std::string& payload,
                                 ClientSession* except) {
    std::vector<ClientSession*> targets = sessions_.Snapshot();
    for (ClientSession* s : targets) {
        if (s != except && s->LoggedIn()) {
            s->Send(command, payload);
        }
        s->Release();
    }
}

void ChatServer::BroadcastUserList() {
    std::vector<ClientSession*> targets = sessions_.Snapshot();
    if (targets.empty()) return;

    // 在线列表对所有会话都相同：只构造一次，多人复用同一份字节
    PacketWriter writer;
    const std::vector<std::string> nicks = sessions_.Nicks();
    writer.PutU16(static_cast<uint16_t>(nicks.size()));
    for (const std::string& nick : nicks) writer.PutStr(nick);
    const std::string payload = writer.Data();

    for (ClientSession* s : targets) {
        if (s->LoggedIn()) s->Send(CMD_USER_LIST_ACK, payload);
        s->Release();
    }
}

void ChatServer::BroadcastNotice(const std::string& text) {
    PacketWriter writer;
    writer.PutStr(text);
    BroadcastPacket(CMD_SYSTEM_NOTICE, writer.Data());
}

void ChatServer::NotifyPresence(const std::string& nick, uint8_t event) {
    PacketWriter writer;
    writer.PutU8(event);
    writer.PutStr(nick);
    BroadcastPacket(CMD_LOGIN_NOTIFY, writer.Data());
}

void ChatServer::SendLoginAck(ClientSession* session, uint8_t result, const std::string& text) {
    PacketWriter writer;
    writer.PutU8(result);
    writer.PutStr(text);
    session->Send(CMD_LOGIN_ACK, writer.Data());
}

void ChatServer::SendNotice(ClientSession* session, const std::string& text) {
    PacketWriter writer;
    writer.PutStr(text);
    session->Send(CMD_SYSTEM_NOTICE, writer.Data());
}

void ChatServer::SendUserList(ClientSession* session) {
    PacketWriter writer;
    const std::vector<std::string> nicks = sessions_.Nicks();
    writer.PutU16(static_cast<uint16_t>(nicks.size()));
    for (const std::string& nick : nicks) writer.PutStr(nick);
    session->Send(CMD_USER_LIST_ACK, writer.Data());
}

// ---------------------------------------------------------------------------
// 离线消息
// ---------------------------------------------------------------------------
std::string ChatServer::OfflineDir() const { return options_.dataDir + "\\offline"; }

std::string ChatServer::OfflinePath(const std::string& nick) const {
    return OfflineDir() + "\\" + nick + ".log";
}

void ChatServer::SaveOfflineMessage(const std::string& nick, const std::string& from,
                                    const std::string& text) {
    const std::string path = OfflinePath(nick);
    EnsureDirectoryW(OfflineDir());
    FILE* fp = nullptr;
    // _wfopen_s：中文昵称的离线文件名不会因为编码转换失败
    if (_wfopen_s(&fp, Utf8ToWide(path).c_str(), L"ab") != 0 || fp == nullptr) return;
    std::string line = from;
    line += '\t';
    line += text;
    line += '\n';
    fwrite(line.data(), 1, line.size(), fp);
    fclose(fp);
    LogInfo("离线消息已写入 " + path + "（" + std::to_string(line.size()) + " 字节）");
}

void ChatServer::DeliverOfflineMessages(ClientSession* session) {
    const std::string nick = session->Nick();
    const std::string path = OfflinePath(nick);

    // 大多数登录都没有离线消息，先看文件在不在，避免每次登录都刷日志
    const std::wstring widePath = Utf8ToWide(path);
    if (GetFileAttributesW(widePath.c_str()) == INVALID_FILE_ATTRIBUTES) return;

    std::string content;
    if (!ReadWholeFile(path, content) || content.empty()) {
        LogWarn("离线消息文件存在但读取失败或为空: " + path);
        return;
    }

    size_t begin = 0;
    int count = 0;
    while (begin < content.size()) {
        size_t end = content.find('\n', begin);
        if (end == std::string::npos) end = content.size();
        const std::string line = content.substr(begin, end - begin);
        begin = end + 1;
        if (line.empty()) continue;
        const size_t tab = line.find('\t');
        const std::string from = tab == std::string::npos ? std::string("?") : line.substr(0, tab);
        const std::string text = tab == std::string::npos ? line : line.substr(tab + 1);
        SendNotice(session, "[离线消息] " + from + ": " + text);
        ++count;
    }
    DeleteFileW(Utf8ToWide(path).c_str());
    if (count > 0) {
        LogInfo("已向 " + nick + " 补发 " + std::to_string(count) + " 条离线消息");
    }
}

// ---------------------------------------------------------------------------
// 文件转发登记表
// ---------------------------------------------------------------------------
namespace {
std::string RelayKey(const std::string& from, uint32_t fileId) {
    return from + "#" + std::to_string(fileId);
}
}  // namespace

void ChatServer::PutFileRelay(const std::string& from, uint32_t fileId, const std::string& to,
                              uint32_t totalChunks) {
    ExclusiveLockGuard guard(relayLock_);
    FileRelayInfo info;
    info.toNick = to;
    info.totalChunks = totalChunks;
    fileRelays_[RelayKey(from, fileId)] = info;
}

bool ChatServer::FindFileRelay(const std::string& from, uint32_t fileId, std::string& to) const {
    SharedLockGuard guard(relayLock_);
    auto it = fileRelays_.find(RelayKey(from, fileId));
    if (it == fileRelays_.end()) return false;
    to = it->second.toNick;
    return true;
}

bool ChatServer::TakeFileRelay(const std::string& from, uint32_t fileId, uint32_t* totalChunks,
                               std::string& to) {
    ExclusiveLockGuard guard(relayLock_);
    auto it = fileRelays_.find(RelayKey(from, fileId));
    if (it == fileRelays_.end()) return false;
    to = it->second.toNick;
    if (totalChunks != nullptr) *totalChunks = it->second.totalChunks;
    fileRelays_.erase(it);
    return true;
}

}  // namespace pegion
