// ChatClient.cpp
#include "client/ChatClient.h"

#include <algorithm>
#include <string>
#include <vector>

#include "common/Text.h"
#include "crypto/CryptoUtil.h"
#include "crypto/Sm3.h"
#include "crypto/Sm4.h"
#include "common/WinSockUtil.h"

namespace pegion {

namespace {

// 一次发送超时：网络极差时不能让发送线程永久阻塞在 send 上。
// 注意：Windows 的 shutdown() 未必能立刻唤醒阻塞中的 send，
// 所以关连接后 join 的最坏耗时就是这个值 —— 取小了才能保证「断开」不卡界面。
constexpr DWORD kSendTimeoutMs = 2000;
// 发送超时后对同一报文的额外重试次数（应对短暂拥塞）
constexpr int kSendTimeoutRetries = 2;
// 发送队列容量：文件块 64 KB，16 MB 大约容纳 250 块，足够平滑又不吃内存
constexpr size_t kOutboxMaxDepth = 2000;
constexpr size_t kOutboxMaxBytes = 16 * 1024 * 1024;

// 把文件名里的非法字符替换掉，避免写出到奇怪路径
std::wstring SafeFileName(const std::wstring& name) {
    std::wstring out = name;
    for (wchar_t& c : out) {
        if (c == L'\\' || c == L'/' || c == L':' || c == L'*' || c == L'?' || c == L'"' ||
            c == L'<' || c == L'>' || c == L'|') {
            c = L'_';
        }
    }
    if (out.empty()) out = L"received.bin";
    // 纯点号名字（"."、".."、"..."）在 Windows 上有特殊含义，
    // 恶意对端可以用它做路径穿越的尝试，一律替换掉
    if (out.find_first_not_of(L".") == std::wstring::npos) out = L"received.bin";

    // 结尾的点和空格在 Windows 上会被静默丢弃，必须**先**去掉：
    // 否则 "CON " 会绕过下面的保留名检查，裁剪后正好变成设备名 CON。
    while (!out.empty() && (out.back() == L'.' || out.back() == L' ')) out.pop_back();
    if (out.empty()) out = L"received.bin";

    // Windows 保留设备名（CON/PRN/AUX/NUL/COM1..9/LPT1..9，以及 CONIN$/CONOUT$）
    // 不能直接当文件名，否则写入会落到设备上；这里加前缀规避。
    std::wstring stem = out;
    const size_t dot = stem.find(L'.');
    if (dot != std::wstring::npos) stem = stem.substr(0, dot);
    while (!stem.empty() && (stem.back() == L'.' || stem.back() == L' ')) stem.pop_back();
    for (wchar_t& ch : stem) ch = static_cast<wchar_t>(towupper(ch));
    static const wchar_t* kReserved[] = {L"CON",   L"PRN",   L"AUX",   L"NUL",   L"COM1",
                                         L"COM2",  L"COM3",  L"COM4",  L"COM5",  L"COM6",
                                         L"COM7",  L"COM8",  L"COM9",  L"LPT1",  L"LPT2",
                                         L"LPT3",  L"LPT4",  L"LPT5",  L"LPT6",  L"LPT7",
                                         L"LPT8",  L"LPT9",  L"CONIN$", L"CONOUT$"};
    for (const wchar_t* reserved : kReserved) {
        if (stem == reserved) {
            out = L"_" + out;
            break;
        }
    }
    return out;
}

// 若目标文件已存在，改成 "名字(1).扩展名" 这样的名字，避免覆盖用户已有文件
std::wstring UniquePath(const std::wstring& dir, const std::wstring& fileName) {
    std::wstring candidate = dir + L"\\" + fileName;
    if (GetFileAttributesW(candidate.c_str()) == INVALID_FILE_ATTRIBUTES) return candidate;

    std::wstring stem = fileName;
    std::wstring ext;
    const size_t dot = fileName.find_last_of(L'.');
    if (dot != std::wstring::npos && dot > 0) {
        stem = fileName.substr(0, dot);
        ext = fileName.substr(dot);
    }
    for (int i = 1; i < 1000; ++i) {
        candidate = dir + L"\\" + stem + L"(" + std::to_wstring(i) + L")" + ext;
        if (GetFileAttributesW(candidate.c_str()) == INVALID_FILE_ATTRIBUTES) return candidate;
    }
    // 极端情况（同名文件上千个）也不能回退到原文件名——那会覆盖用户已有文件。
    // 用"时间戳 + 递增序号"继续找，确保返回的路径确实不存在。
    const uint64_t stamp = GetTickCount64();
    for (int i = 0; i < 1000; ++i) {
        candidate = dir + L"\\" + stem + L"_" + std::to_wstring(stamp) + L"_" +
                    std::to_wstring(i) + ext;
        if (GetFileAttributesW(candidate.c_str()) == INVALID_FILE_ATTRIBUTES) return candidate;
    }
    // 理论上到不了这里；返回一个带随机数的名字，绝不复用已有路径
    return dir + L"\\" + stem + L"_" + std::to_wstring(stamp) + L"_r" +
           std::to_wstring(GetCurrentThreadId()) + ext;
}

// 从宽字符路径里取文件名
std::wstring BaseName(const std::wstring& path) {
    const size_t pos = path.find_last_of(L"\\/");
    return pos == std::wstring::npos ? path : path.substr(pos + 1);
}

// 逐级创建目录（宽字符）
void EnsureDirectory(const std::wstring& dir) {
    if (dir.empty()) return;
    std::wstring current;
    for (size_t i = 0; i < dir.size(); ++i) {
        current.push_back(dir[i]);
        if (dir[i] == L'\\' || dir[i] == L'/' || i + 1 == dir.size()) {
            if (current.size() > 1) CreateDirectoryW(current.c_str(), nullptr);
        }
    }
}

// 文件分块的 CTR 计数器：fileId(4B) || chunkIndex(4B) || 块内计数器(8B)
// 这样每块都有独立的密钥流，分块乱序/重传都不会互相干扰。
void BuildFileCounter(uint32_t fileId, uint32_t chunkIndex, uint8_t counter[16]) {
    memset(counter, 0, 16);
    counter[0] = static_cast<uint8_t>(fileId >> 24);
    counter[1] = static_cast<uint8_t>(fileId >> 16);
    counter[2] = static_cast<uint8_t>(fileId >> 8);
    counter[3] = static_cast<uint8_t>(fileId);
    counter[4] = static_cast<uint8_t>(chunkIndex >> 24);
    counter[5] = static_cast<uint8_t>(chunkIndex >> 16);
    counter[6] = static_cast<uint8_t>(chunkIndex >> 8);
    counter[7] = static_cast<uint8_t>(chunkIndex);
}

// 流式计算整个文件的 SM3（发送前与接收后各算一次）
bool HashFile(const std::wstring& path, std::string& digestOut, uint64_t expectSize) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    pegion::crypto::Sm3 ctx;
    std::vector<char> buffer(64 * 1024);
    uint64_t total = 0;
    for (;;) {
        DWORD read = 0;
        if (!ReadFile(h, buffer.data(), static_cast<DWORD>(buffer.size()), &read, nullptr)) {
            CloseHandle(h);
            return false;
        }
        if (read == 0) break;
        ctx.Update(buffer.data(), read);
        total += read;
    }
    CloseHandle(h);
    if (total != expectSize) return false;
    uint8_t digest[32];
    ctx.Final(digest);
    digestOut.assign(reinterpret_cast<const char*>(digest), sizeof(digest));
    return true;
}

}  // namespace

ChatClient::ChatClient()
    : outboxHigh_(kOutboxMaxDepth, 4 * 1024 * 1024),  // 交互消息都很小
      outboxFile_(kOutboxMaxDepth, kOutboxMaxBytes) {}  // 文件块需要更大缓冲

ChatClient::~ChatClient() { Close(); }

std::wstring ChatClient::DownloadDir() { return L"downloads"; }

bool ChatClient::Connect(const std::string& host, int port, const Callbacks& callbacks,
                         std::string& errorUtf8) {
    if (connected_.load()) {
        errorUtf8 = "已经连接";
        return false;
    }
    callbacks_ = callbacks;

    // 用 getaddrinfo 解析：既支持 IPv4 字面量，也支持 localhost / 域名
    const std::wstring hostWide = Utf8ToWide(host);
    const std::wstring portWide = std::to_wstring(port);
    addrinfoW hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    addrinfoW* candidates = nullptr;
    const int rc = GetAddrInfoW(hostWide.c_str(), portWide.c_str(), &hints, &candidates);
    if (rc != 0 || candidates == nullptr) {
        errorUtf8 = "无法解析服务器地址 " + host + "（错误码 " + std::to_string(rc) + "）";
        return false;
    }

    SOCKET sock = INVALID_SOCKET;
    std::string lastError = "没有可用的地址";
    for (addrinfoW* it = candidates; it != nullptr; it = it->ai_next) {
        SOCKET attempt = socket(it->ai_family, it->ai_socktype, it->ai_protocol);
        if (attempt == INVALID_SOCKET) {
            lastError = LastSocketErrorText();
            continue;
        }
        if (connect(attempt, it->ai_addr, static_cast<int>(it->ai_addrlen)) == 0) {
            sock = attempt;
            break;
        }
        lastError = LastSocketErrorText();
        closesocket(attempt);
    }
    FreeAddrInfoW(candidates);

    if (sock == INVALID_SOCKET) {
        errorUtf8 = "连接 " + host + ":" + std::to_string(port) + " 失败: " + lastError;
        return false;
    }

    // 发送超时兜底：网络中断时 send 不会无限期阻塞
    DWORD sendTimeout = kSendTimeoutMs;
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&sendTimeout),
               sizeof(sendTimeout));

    sock_ = sock;
    closing_.store(false);
    fileCancel_.store(false);
    // 断线重连：Close() 会把两个发送队列 Shutdown 掉，这里必须复位，
    // 否则重连后所有 Send() 都会被拒（表现为"登录请求发送失败"）。
    outboxHigh_.Reopen();
    outboxFile_.Reopen();

    // 关键：给 std::thread 赋值前，旧线程必须已经 join（或不可 join），
    // 否则 std::thread 的赋值操作会调用 std::terminate()，进程直接闪退。
    // 典型场景：连接被服务器断开后，RecvLoop 自己退出了，但没人 join 它，
    // 此时用户再点"连接并登录"就会踩到这条规则（开发中真实踩过）。
    if (sendThread_.joinable()) sendThread_.join();
    if (recvThread_.joinable()) recvThread_.join();

    connected_.store(true);
    sendThread_ = std::thread(&ChatClient::SendLoop, this);
    recvThread_ = std::thread(&ChatClient::RecvLoop, this);
    return true;
}

void ChatClient::Close() {
    // 顺序很重要：先让 socket 与队列失效，把任何阻塞中的 send/等待唤醒，
    // 再 join 工作线程。反过来写就会在“发送大文件时断开”时卡死。
    if (!connected_.exchange(false)) {
        if (sock_ != INVALID_SOCKET) {
            closesocket(sock_);
            sock_ = INVALID_SOCKET;
        }
        return;
    }

    closing_.store(true);
    fileCancel_.store(true);
    outboxHigh_.Shutdown();              // 唤醒发送线程、拒绝新报文
    outboxFile_.Shutdown();
    if (sock_ != INVALID_SOCKET) {
        shutdown(sock_, SD_BOTH);        // 唤醒阻塞中的 recv
        // 兜底：Windows 的 shutdown() 未必能立刻打断阻塞中的 send，
        // 再用 CancelIoEx 取消该套接字上挂起的 I/O，避免关闭时要等满发送超时。
        CancelIoEx(reinterpret_cast<HANDLE>(sock_), nullptr);
    }

    if (sendThread_.joinable()) sendThread_.join();
    if (recvThread_.joinable()) recvThread_.join();
    if (fileThread_.joinable()) fileThread_.join();

    if (sock_ != INVALID_SOCKET) {
        closesocket(sock_);
        sock_ = INVALID_SOCKET;
    }
    outboxHigh_.Clear();
    outboxFile_.Clear();
}

bool ChatClient::Send(uint16_t command, const std::string& payload, uint16_t seq) {
    if (!connected_.load()) return false;
    // 文件的三类消息走低优先级队列（同时保证 REQ→CHUNK→DONE 的先后顺序），
    // 其余（聊天、心跳、登录、历史查询）走高优先级队列。
    const bool fileTraffic = (command == CMD_FILE_CHUNK || command == CMD_FILE_REQ ||
                              command == CMD_FILE_DONE);
    if (fileTraffic) return outboxFile_.Push(command, payload, seq);
    return outboxHigh_.Push(command, payload, seq);
}

// ---------------------------------------------------------------------------
// 发送线程：唯一接触阻塞式 send 的地方
// ---------------------------------------------------------------------------
void ChatClient::SendLoop() {
    OutMessage msg;
    bool hasPending = false;
    std::string pendingPacket;
    int timeoutRetries = 0;

    while (!closing_.load()) {
        if (!hasPending) {
            // 先非阻塞取高优先级（聊天/心跳/控制），取不到再等文件队列
            if (!outboxHigh_.PopWithTimeout(msg, 0)) {
                if (!outboxFile_.PopWithTimeout(msg, 200)) {
                    continue;  // 超时：回到顶部检查关闭标志
                }
            }
            pendingPacket = MakePacket(msg.command, msg.payload, msg.seq);
            hasPending = true;
            timeoutRetries = 0;
        }

        int lastError = 0;
        if (SendAll(sock_, pendingPacket.data(), static_cast<int>(pendingPacket.size()),
                    &lastError)) {
            hasPending = false;
            continue;
        }

        if (closing_.load()) break;  // 正在关闭：正常退出，不算故障

        // 发送超时通常意味着对端读得慢或链路拥塞，重试同一报文而不是直接断线
        if (lastError == WSAETIMEDOUT && timeoutRetries < kSendTimeoutRetries) {
            ++timeoutRetries;
            continue;
        }

        // 重试用尽或是连接类错误：判定连接不可用
        closing_.store(true);
        connected_.store(false);
        if (sock_ != INVALID_SOCKET) shutdown(sock_, SD_BOTH);
        break;
    }
}

void ChatClient::RecvLoop() {
    PacketSplitter splitter;
    std::vector<char> buffer(64 * 1024);

    while (!closing_.load()) {
        fd_set readSet;
        FD_ZERO(&readSet);
        FD_SET(sock_, &readSet);
        timeval timeout{0, 200000};
        const int ready = select(0, &readSet, nullptr, nullptr, &timeout);
        if (ready < 0) break;
        if (ready == 0) continue;

        const int n = RecvSome(sock_, buffer.data(), static_cast<int>(buffer.size()));
        if (n <= 0) break;
        splitter.Append(buffer.data(), static_cast<size_t>(n));

        uint16_t command = 0;
        uint16_t seq = 0;
        std::string payload;
        while (splitter.Next(command, seq, payload)) {
            HandlePacket(command, payload);
        }
        if (splitter.Fatal()) break;
    }

    // 连接断开：清掉未收完的临时文件，并唤醒可能还在阻塞的发送
    for (auto& item : incoming_) {
        ReportReceiveProgress(item.second, true, true, "连接已断开，文件接收中止");
        AbortIncomingFile(item.second);
    }
    incoming_.clear();

    closing_.store(true);
    connected_.store(false);
    fileCancel_.store(true);
    outboxHigh_.Shutdown();
    outboxFile_.Shutdown();
    if (sock_ != INVALID_SOCKET) shutdown(sock_, SD_BOTH);
    if (callbacks_.onDisconnected) callbacks_.onDisconnected();
}

void ChatClient::HandlePacket(uint16_t command, const std::string& payload) {
    switch (command) {
        case CMD_FILE_REQ:
            OpenIncomingFile(payload);
            return;
        case CMD_FILE_CHUNK:
            HandleFileChunk(payload);
            return;
        case CMD_FILE_DONE:
            HandleFileDone(payload);
            return;
        default:
            break;
    }

    if (callbacks_.onPacket) callbacks_.onPacket(command, payload);
}

// ---------------------------------------------------------------------------
// 接收文件：建立 .part 临时文件，后续分块直接定位写入磁盘
// ---------------------------------------------------------------------------
bool ChatClient::OpenIncomingFile(const std::string& payload) {
    PacketReader reader(payload.data(), payload.size());
    const std::string from = reader.GetStr();
    const uint32_t fileId = reader.GetU32();
    const std::string fileName = reader.GetStr();
    const uint64_t size = reader.GetU64();
    const uint32_t chunkSize = reader.GetU32();
    const std::string encKey = reader.GetStr();
    const std::string fileHash = reader.GetStr();
    if (!reader.Ok() || chunkSize == 0 || chunkSize > kFileChunkSize) return false;
    if (encKey.empty() || fileHash.size() != 32) {
        if (callbacks_.onNotice) {
            callbacks_.onNotice("拒绝接收明文文件：请求里缺少加密参数");
        }
        return false;
    }

    // 用本机私钥解开文件密钥（私钥只在 SecureClient 手里，这里通过回调借用）
    std::vector<uint8_t> fileKey;
    if (!callbacks_.unwrapFileKey || !callbacks_.unwrapFileKey(from, encKey, fileKey) ||
        fileKey.size() != 16) {
        if (callbacks_.onNotice) {
            callbacks_.onNotice("无法解开 " + from + " 发来的文件密钥（密钥包裹不匹配）");
        }
        return false;
    }

    IncomingFile file;
    file.fileKey = fileKey;
    file.expectedHash = fileHash;
    file.from = from;
    file.fileNameUtf8 = fileName;
    file.size = size;
    file.chunkSize = chunkSize;
    file.totalChunks = static_cast<uint32_t>((size + chunkSize - 1) / chunkSize);
    file.bitmap.Init(file.totalChunks);

    EnsureDirectory(DownloadDir());
    const std::wstring safeName = SafeFileName(Utf8ToWide(fileName));
    // 不覆盖用户已有文件：同名时自动改成 "名字(1).扩展名"
    file.finalPath = UniquePath(DownloadDir(), safeName);
    file.partPath = file.finalPath + L".part";

    file.file = CreateFileW(file.partPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                            FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file.file == INVALID_HANDLE_VALUE) {
        if (callbacks_.onNotice) {
            callbacks_.onNotice("无法创建本地文件 " + WideToUtf8(file.partPath));
        }
        return false;
    }

    file.startTick = GetTickCount64();
    file.lastReportTick = file.startTick;
    file.lastReportBytes = 0;

    if (callbacks_.onNotice) {
        callbacks_.onNotice("开始接收 " + from + " 发来的文件 " + fileName + "（" +
                            std::to_string(size) + " 字节，" +
                            std::to_string(file.totalChunks) + " 块）");
    }
    incoming_[fileId] = std::move(file);
    // 立即回报 0%，让界面先把「接收」进度条显示出来
    ReportReceiveProgress(incoming_[fileId], false, false, std::string());
    return true;
}

void ChatClient::HandleFileChunk(const std::string& payload) {
    PacketReader reader(payload.data(), payload.size());
    const uint32_t fileId = reader.GetU32();
    const uint32_t chunkIndex = reader.GetU32();
    const uint32_t nBytes = reader.GetU32();
    if (!reader.Ok() || nBytes > kFileChunkSize) return;

    auto it = incoming_.find(fileId);
    if (it == incoming_.end()) return;
    IncomingFile& file = it->second;
    if (chunkIndex >= file.totalChunks) return;

    if (file.bitmap.Has(chunkIndex)) {  // 已经收过的块（重传场景）
        if (nBytes > 0) {
            std::vector<char> skip(nBytes);
            reader.GetBytes(skip.data(), nBytes);
        }
        return;
    }

    std::vector<char> data(nBytes);
    if (nBytes > 0 && !reader.GetBytes(data.data(), nBytes)) return;

    // 解密这一块（SM4-CTR，计数器由 fileId + 分块号派生）
    if (nBytes > 0 && file.fileKey.size() == 16) {
        uint8_t counter[16];
        BuildFileCounter(fileId, chunkIndex, counter);
        std::vector<char> plain(nBytes);
        pegion::crypto::Sm4CtrCrypt(file.fileKey.data(), counter,
                                    reinterpret_cast<const uint8_t*>(data.data()), nBytes,
                                    reinterpret_cast<uint8_t*>(plain.data()));
        data.swap(plain);
    }

    // 直接定位写入 .part 文件：内存占用只有一块 64 KB，与文件大小无关
    LARGE_INTEGER offset{};
    offset.QuadPart = static_cast<LONGLONG>(chunkIndex) * file.chunkSize;
    if (SetFilePointerEx(file.file, offset, nullptr, FILE_BEGIN)) {
        DWORD written = 0;
        if (WriteFile(file.file, data.data(), nBytes, &written, nullptr) && written == nBytes) {
            if (file.bitmap.Mark(chunkIndex)) {
                file.receivedBytes += nBytes;
                // 每 8 块（512 KB）回报一次接收进度，避免 PostMessage 刷屏
                if ((file.bitmap.ArrivedCount() & 7u) == 0u) {
                    ReportReceiveProgress(file, false, false, std::string());
                }
            }
        }
    }
}

// 组装并回报一次「接收方向」的进度
void ChatClient::ReportReceiveProgress(const IncomingFile& file, bool finished, bool failed,
                                       const std::string& message) const {
    if (!callbacks_.onFileProgress) return;

    FileProgress progress;
    progress.outgoing = false;
    progress.fileName = file.fileNameUtf8;
    progress.transferredBytes = file.receivedBytes;
    progress.totalBytes = file.size;
    progress.finished = finished;
    progress.failed = failed;
    progress.message = message;

    if (file.size > 0) {
        progress.percent = static_cast<int>(file.receivedBytes * 100 / file.size);
    }
    if (finished && !failed) progress.percent = 100;

    const ULONGLONG now = GetTickCount64();
    const uint64_t deltaBytes = file.receivedBytes - file.lastReportBytes;
    const ULONGLONG deltaMs = now - file.lastReportTick;
    if (deltaMs > 0) {
        progress.speedMBps = static_cast<double>(deltaBytes) / 1024.0 / 1024.0 /
                             (static_cast<double>(deltaMs) / 1000.0);
    }
    progress.elapsedMs = static_cast<uint32_t>(now - file.startTick);
    if (progress.speedMBps > 0.01) {
        const double remainMB =
            static_cast<double>(file.size - static_cast<uint64_t>(file.receivedBytes)) /
            1024.0 / 1024.0;
        progress.etaSeconds = static_cast<uint32_t>(remainMB / progress.speedMBps);
    }
    ReportProgress(progress);
}

void ChatClient::AbortIncomingFile(IncomingFile& file) {
    if (file.file != INVALID_HANDLE_VALUE) {
        CloseHandle(file.file);
        file.file = INVALID_HANDLE_VALUE;
    }
}

void ChatClient::HandleFileDone(const std::string& payload) {
    PacketReader reader(payload.data(), payload.size());
    const uint32_t fileId = reader.GetU32();
    const uint32_t totalChunks = reader.GetU32();
    if (!reader.Ok()) return;

    auto it = incoming_.find(fileId);
    if (it == incoming_.end()) return;
    IncomingFile file = std::move(it->second);
    incoming_.erase(it);

    bool complete =
        file.bitmap.IsComplete() && file.bitmap.ArrivedCount() == totalChunks;
    std::string message;
    uint8_t ok = FILE_OK;

    if (file.file != INVALID_HANDLE_VALUE) {
        CloseHandle(file.file);
        file.file = INVALID_HANDLE_VALUE;
    }

    // 整文件完整性校验：重新读一遍 .part 算 SM3，与发送方给的摘要比对
    if (complete) {
        std::string actual;
        if (!HashFile(file.partPath, actual, file.size) ||
            actual.size() != file.expectedHash.size() ||
            memcmp(actual.data(), file.expectedHash.data(), actual.size()) != 0) {
            complete = false;
            ok = FILE_IO_ERROR;
            message = "文件完整性校验失败（SM3 不一致），已丢弃该文件";
            DeleteFileW(file.partPath.c_str());
            ReportReceiveProgress(file, true, true, message);
            if (callbacks_.onNotice) callbacks_.onNotice(message);
            PacketWriter w;
            w.PutStr(file.from);
            w.PutU32(fileId);
            w.PutU8(ok);
            w.PutStr(message);
            Send(CMD_FILE_RESULT, w.Data());
            return;
        }
    }

    if (!complete) {
        ok = FILE_MISSING_CHUNK;
        const std::vector<uint32_t> missing = file.bitmap.Missing();
        message = "缺少 " + std::to_string(missing.size()) + " 个分块（如第 " +
                  (missing.empty() ? std::string("-") : std::to_string(missing.front())) +
                  " 块），已保留临时文件 " + WideToUtf8(file.partPath);
    } else if (MoveFileExW(file.partPath.c_str(), file.finalPath.c_str(),
                           MOVEFILE_REPLACE_EXISTING)) {
        message = "文件已保存到 " + WideToUtf8(file.finalPath) + "（" +
                  std::to_string(file.size) + " 字节）";
    } else {
        ok = FILE_IO_ERROR;
        message = "保存文件失败（可能同名文件正被占用）：" + WideToUtf8(file.finalPath);
    }

    // 把结果告诉发送方（经由服务器转发）；只是入队，不会阻塞接收线程
    PacketWriter writer;
    writer.PutStr(file.from);
    writer.PutU32(fileId);
    writer.PutU8(ok);
    writer.PutStr(message);
    Send(CMD_FILE_RESULT, writer.Data());

    // 界面：进度条收尾 + 消息区提示
    ReportReceiveProgress(file, true, ok != FILE_OK, message);
    if (callbacks_.onNotice) callbacks_.onNotice(message);
}

void ChatClient::ReportProgress(const FileProgress& progress) const {
    if (callbacks_.onFileProgress) callbacks_.onFileProgress(progress);
}

// ---------------------------------------------------------------------------
// 发送文件：后台线程按块流式读取；每块入队前做背压，并回报进度
// ---------------------------------------------------------------------------
bool ChatClient::SendFileAsync(const std::wstring& path, const std::string& to,
                               const std::vector<uint8_t>& fileKey, const std::string& wrappedKey,
                               std::string& errorUtf8) {
    if (fileKey.size() != 16) {
        errorUtf8 = "文件密钥长度非法（必须是 16 字节）";
        return false;
    }
    if (!connected_.load()) {
        errorUtf8 = "尚未连接服务器";
        return false;
    }
    if (fileSending_.load()) {
        errorUtf8 = "上一个文件还在发送中，请稍候";
        return false;
    }
    if (fileThread_.joinable()) fileThread_.join();

    // 仅做一次廉价的探测：确认文件可读并取大小，真正的读写都在后台线程
    HANDLE probe = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (probe == INVALID_HANDLE_VALUE) {
        errorUtf8 = "打开文件失败：" + WideToUtf8(path);
        return false;
    }
    LARGE_INTEGER size{};
    const bool sized = GetFileSizeEx(probe, &size) != 0;
    CloseHandle(probe);
    if (!sized || size.QuadPart == 0) {
        errorUtf8 = "文件为空或无法读取大小，未发送";
        return false;
    }

    const uint32_t fileId = nextFileId_.fetch_add(1);
    const std::string fileNameUtf8 = WideToUtf8(BaseName(path));
    fileSending_.store(true);
    fileCancel_.store(false);

    fileThread_ = std::thread([this, path, fileNameUtf8, to, fileId, fileKey, wrappedKey,
                               totalSize = size.QuadPart]() {
        FileProgress progress;
        progress.fileName = fileNameUtf8;
        progress.totalBytes = static_cast<uint64_t>(totalSize);

        auto finish = [&](bool failed, const std::string& message) {
            progress.finished = true;
            progress.failed = failed;
            progress.message = message;
            progress.percent = failed ? progress.percent : 100;
            ReportProgress(progress);
            fileSending_.store(false);
        };

        HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                               FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE) {
            finish(true, "打开文件失败，发送取消");
            return;
        }

        const uint32_t chunkSize = kFileChunkSize;
        const uint32_t totalChunks = static_cast<uint32_t>(
            (static_cast<uint64_t>(totalSize) + chunkSize - 1) / chunkSize);

        // 入队一个报文；队列满（网络拥塞）时短暂等待，形成背压而不是丢数据
        auto enqueue = [this](uint16_t cmd, const std::string& payload) -> bool {
            for (int attempt = 0; attempt < 500; ++attempt) {
                if (closing_.load() || fileCancel_.load()) return false;
                if (outboxFile_.Push(cmd, payload, 0)) return true;
                Sleep(10);  // 队列满：等发送线程把数据送出去
            }
            return false;
        };

        // 先把整文件 SM3 算出来（流式读一遍，内存占用恒定 64 KB）：
        // 接收方收完后重新计算并比对，"块齐了但内容被改"也能发现
        std::string fileHash;
        if (!HashFile(path, fileHash, static_cast<uint64_t>(totalSize))) {
            CloseHandle(h);
            finish(true, "读取文件失败，无法计算 SM3 摘要");
            return;
        }

        PacketWriter request;
        request.PutStr(to);
        request.PutU32(fileId);
        request.PutStr(fileNameUtf8);
        request.PutU64(static_cast<uint64_t>(totalSize));
        request.PutU32(chunkSize);
        request.PutStr(wrappedKey);
        request.PutStr(fileHash);
        if (!enqueue(CMD_FILE_REQ, request.Data())) {
            CloseHandle(h);
            finish(true, "连接已断开，文件未发送");
            return;
        }

        ReportProgress(progress);  // 先报一个 0% 让界面把进度条显示出来

        const ULONGLONG startTick = GetTickCount64();
        ULONGLONG lastTick = startTick;
        uint64_t lastBytes = 0;
        std::vector<char> buffer(chunkSize);

        for (uint32_t i = 0; i < totalChunks; ++i) {
            if (closing_.load() || fileCancel_.load()) {
                CloseHandle(h);
                finish(true, "已中止文件发送");
                return;
            }
            DWORD read = 0;
            if (!ReadFile(h, buffer.data(), chunkSize, &read, nullptr) || read == 0) {
                CloseHandle(h);
                finish(true, "读取文件失败，传输中断");
                return;
            }

            // 分块加密：SM4-CTR，计数器由 fileId + 分块号派生，接收端可独立解密
            uint8_t counter[16];
            BuildFileCounter(fileId, i, counter);
            std::vector<char> cipher(read);
            pegion::crypto::Sm4CtrCrypt(fileKey.data(), counter,
                                        reinterpret_cast<const uint8_t*>(buffer.data()), read,
                                        reinterpret_cast<uint8_t*>(cipher.data()));

            PacketWriter chunk;
            chunk.PutU32(fileId);
            chunk.PutU32(i);
            chunk.PutU32(read);
            chunk.PutBytes(cipher.data(), read);
            if (!enqueue(CMD_FILE_CHUNK, chunk.Data())) {
                CloseHandle(h);
                finish(true, "网络拥塞或连接中断，文件发送未完成");
                return;
            }
            progress.transferredBytes += read;

            // 每 8 块（512 KB）回报一次进度，避免刷屏
            if ((i & 7) == 7 || i + 1 == totalChunks) {
                const ULONGLONG now = GetTickCount64();
                const uint64_t deltaBytes = progress.transferredBytes - lastBytes;
                const uint64_t deltaMs = now - lastTick;
                if (deltaMs > 0) {
                    progress.speedMBps = static_cast<double>(deltaBytes) / 1024.0 / 1024.0 /
                                        (static_cast<double>(deltaMs) / 1000.0);
                }
                lastTick = now;
                lastBytes = progress.transferredBytes;
                progress.percent = static_cast<int>(progress.transferredBytes * 100 / totalSize);
                progress.elapsedMs = static_cast<uint32_t>(now - startTick);
                if (progress.speedMBps > 0.01) {
                    const double remainMB =
                        static_cast<double>(totalSize - static_cast<int64_t>(progress.transferredBytes)) /
                        1024.0 / 1024.0;
                    progress.etaSeconds = static_cast<uint32_t>(remainMB / progress.speedMBps);
                }
                ReportProgress(progress);
            }
        }
        CloseHandle(h);

        PacketWriter done;
        done.PutU32(fileId);
        done.PutU32(totalChunks);
        enqueue(CMD_FILE_DONE, done.Data());
        finish(false, "文件发送完成");
    });
    return true;
}

void ChatClient::WaitFileSendDone() {
    if (fileThread_.joinable()) fileThread_.join();
}

}  // namespace pegion



