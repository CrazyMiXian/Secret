// ChatClient.h —— 客户端的网络层
//
// 与界面解耦：界面只通过回调拿到“收到的报文”，
// 从而可以在接收线程里做协议处理，再由 GUI 线程更新窗口。
//
// 发送模型（v0.3 起）：界面线程只往 outbox_ 队列里放报文，由独立的发送线程
// 从队列取包并阻塞式 send。这样网络再差、文件块再多，界面也不会卡在 send 上。
//
// 文件传输策略：
//   * 发送：后台线程按 64 KB 流式读取磁盘，绝不把整个文件读进内存；
//           每块入队前做背压（队列满就短暂等待），并回报进度与速率；
//   * 接收：分块直接定位写入 .part 临时文件，同样不在内存里累积；
//   * 路径：全部使用宽字符 Win32 API，因此中文文件名/中文目录都能正常工作。
//
// v1.0 起文件传输全程加密（课设报告 5.11 节）：
//   * 发送方生成随机 SM4 文件密钥，用接收方 SM2 公钥包裹后随 CMD_FILE_REQ 下发；
//   * 每个 64 KB 分块用 SM4-CTR 独立加密（计数器由 fileId + 分块号派生），
//     因此分块乱序到达也能各自解密；
//   * 整文件 SM3 摘要随请求下发，接收方落盘后重新计算并比对，避免"缺块但看起来完整"。
// 文件密钥的解包由 SecureClient 通过 unwrapFileKey 回调注入，本层不接触私钥。
#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <thread>
#include <vector>

#include "common/Protocol.h"
#include "common/WindowsHeader.h"
#include "ds/MsgQueue.h"
#include "ds/RecvBitmap.h"

namespace pegion {

// 文件传输进度（发送 / 接收共用一套结构，用 outgoing 区分方向）
struct FileProgress {
    std::string fileName;
    bool outgoing = true;            // true=发送，false=接收
    uint64_t transferredBytes = 0;   // 已传输字节（发送=已发出，接收=已落盘）
    uint64_t totalBytes = 0;
    int percent = 0;
    double speedMBps = 0.0;      // 近期平均速率
    uint32_t elapsedMs = 0;      // 已耗时
    uint32_t etaSeconds = 0;     // 预计剩余秒数
    bool finished = false;
    bool failed = false;
    std::string message;         // 失败原因或结束说明
};

class ChatClient {
public:
    struct Callbacks {
        // 业务报文（命令字 + 报文体），由接收线程调用
        std::function<void(uint16_t command, const std::string& payload)> onPacket;
        // 纯文本提示（如“收到文件 xxx”），由接收线程调用
        std::function<void(const std::string& utf8Text)> onNotice;
        // 连接断开
        std::function<void()> onDisconnected;
        // 文件发送进度（由发送文件的后台线程调用）
        std::function<void(const FileProgress&)> onFileProgress;
        // 收到文件请求时解开 SM4 文件密钥（由 SecureClient 用私钥实现）。
        // 返回 false 表示包裹不合法/不是发给自己的，本次传输会被拒绝。
        std::function<bool(const std::string& from, const std::string& encKey,
                           std::vector<uint8_t>& fileKey)>
            unwrapFileKey;
    };

    ChatClient();
    ~ChatClient();

    ChatClient(const ChatClient&) = delete;
    ChatClient& operator=(const ChatClient&) = delete;

    // 连接服务器并启动收发线程（支持 IPv4 / IPv6 / 域名）
    bool Connect(const std::string& host, int port, const Callbacks& callbacks,
                 std::string& errorUtf8);
    void Close();
    bool Connected() const { return connected_.load(); }

    // 只把报文放进发送队列，立即返回；返回 false 表示未连接或队列已满
    bool Send(uint16_t command, const std::string& payload, uint16_t seq = 0);

    // 后台线程流式发送加密文件；返回 false 表示尚未连接或文件打不开。
    //   path       宽字符路径，支持中文文件名与中文目录
    //   fileKey    16 字节明文 SM4 文件密钥（只在本进程内存里用于加密分块）
    //   wrappedKey 同一密钥用接收方 SM2 公钥包裹后的形态（随请求下发给对方）
    bool SendFileAsync(const std::wstring& path, const std::string& to,
                       const std::vector<uint8_t>& fileKey, const std::string& wrappedKey,
                       std::string& errorUtf8);
    bool FileSending() const { return fileSending_.load(); }
    // 请求中止正在进行的文件发送（断开连接或用户取消时用）
    void CancelFileSend() { fileCancel_.store(true); }

    // 等待后台文件发送结束
    void WaitFileSendDone();

    // 接收文件的保存目录（宽字符，默认 downloads）
    static std::wstring DownloadDir();

private:
    struct IncomingFile {
        std::string from;
        std::string fileNameUtf8;
        std::wstring finalPath;  // downloads\<原名>
        std::wstring partPath;   // downloads\<原名>.part
        uint64_t size = 0;
        uint32_t chunkSize = 0;
        uint32_t totalChunks = 0;
        std::vector<uint8_t> fileKey;  // 解开后的 SM4 文件密钥（16 字节）
        std::string expectedHash;      // 发送方给出的整文件 SM3（32 字节）
        RecvBitmap bitmap;
        HANDLE file = INVALID_HANDLE_VALUE;  // 直接写入 .part，不在内存里攒
        // 进度统计（接收方向）
        uint64_t receivedBytes = 0;
        ULONGLONG startTick = 0;
        ULONGLONG lastReportTick = 0;
        uint64_t lastReportBytes = 0;
    };

    void RecvLoop();
    void SendLoop();
    void HandlePacket(uint16_t command, const std::string& payload);
    bool OpenIncomingFile(const std::string& payload);
    void HandleFileChunk(const std::string& payload);
    void HandleFileDone(const std::string& payload);
    void AbortIncomingFile(IncomingFile& file);
    void ReportProgress(const FileProgress& progress) const;
    // 接收方向：根据已收字节与时间组装一次进度回报
    void ReportReceiveProgress(const IncomingFile& file, bool finished, bool failed,
                               const std::string& message) const;

    SOCKET sock_ = INVALID_SOCKET;
    std::thread recvThread_;
    std::thread sendThread_;
    std::thread fileThread_;
    std::atomic<bool> closing_{false};
    std::atomic<bool> connected_{false};
    std::atomic<bool> fileSending_{false};
    std::atomic<bool> fileCancel_{false};
    std::atomic<uint32_t> nextFileId_{1};
    // 双队列：界面线程入队后立即返回。聊天/心跳/控制消息走 outboxHigh_，
    // 发送线程每次先清空它，所以传大文件时聊天消息不会被几十 MB 文件块堵住；
    // 文件三类消息（REQ/CHUNK/DONE）同走 outboxFile_ 以保证先后顺序。
    MsgQueue outboxHigh_;
    MsgQueue outboxFile_;
    Callbacks callbacks_;
    std::map<uint32_t, IncomingFile> incoming_;
};

}  // namespace pegion
