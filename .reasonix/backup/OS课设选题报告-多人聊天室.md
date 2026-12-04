# “操作系统”课程设计（选题报告）

学号：\*\*\*\*\*\*\*\*\*\*\*

**题目：基于 WinSock 多线程的多人聊天室系统的设计与实现**

班　　级：\*\*\*\*\*\*\*\*\*\*\*

姓　　名：\*\*\*\*\*\*\*\*\*\*\*

指导老师：\*\*\*\*\*\*\*\*\*\*\*

完成日期：\*\*\*\* 年 \*\* 月 \*\* 日

上海海事大学信息工程学院

---

## 目录

- 1 引言
  - 1.1 动机
  - 1.2 要解决的问题
- 2 系统设计
  - 2.1 系统总体框架
  - 2.2 系统总体流程
  - 2.3 系统功能模块
- 3 数据结构设计
  - 3.1 报文头与命令字
  - 3.2 会话对象与在线会话表
  - 3.3 发送消息队列
  - 3.4 文件分块任务队列与接收位图
  - 3.5 历史消息存储与倒排索引
  - 3.6 共享数据结构的并发访问性质
- 4 关键技术与系统实现
  - 4.1 应用层协议编解码与粘包处理
  - 4.2 线程模型与 I/O 策略
  - 4.3 基于 SRW 锁的读者-写者会话表
  - 4.4 群聊广播与单聊路由
  - 4.5 心跳检测与断线清理
  - 4.6 文件分块传输与流量控制
  - 4.7 历史消息持久化与关键词查询
  - 4.8 并发正确性测试方案
- 主要参考文献

---

## 1 引言

### 1.1 动机

多人聊天室的服务端是一个天然的多线程并发程序：一个进程同时服务于数十乃至上千个客户端连接，监听线程、每个会话的接收线程与发送线程、心跳扫描线程、文件传输线程、历史落盘线程并行运行，而它们必须共同访问同一批共享数据——在线用户表、每个会话的待发送消息队列、文件分块任务队列、历史消息索引。其中任何一处缺少同步，都会出现只在并发时偶发的缺陷：

（1）两个会话线程同时把新登录用户插入哈希表的同一个桶，后写者覆盖先写者刚挂上的链首结点，先登录的用户在表中“消失”，此后既收不到群聊消息，也不会被服务器回收，成为幽灵连接；

（2）广播线程正以只读方式遍历在线用户表向所有客户端群发消息，另一线程恰好把某个掉线会话从表中摘除并释放内存，广播线程随后解引用的就是已释放的指针，进程直接崩溃；

（3）发送线程在“判断队列非空”与“取队首”之间存在窗口期，可能在队列已被生产者清空时取到空指针。三类缺陷都只在并发运行时偶发，单线程测试全部通过，事后极难复现与定位，因此共享数据必须由同步原语保护，被改造成线程安全型数据结构[1][3]。

最直接的保护办法是给每处访问都套一把互斥锁，但聊天室的访问有明显偏向：群聊广播、在线列表查询、按昵称查表路由是高频“读”操作，登录登出、昵称变更、心跳超时清理是低频“写”操作。若读操作也互斥，数十个会话线程的广播将被完全串行化，同步开销会抵消多线程的并行收益。按读者-写者模型区分后，多个读者可同时进入临界区、写者独占进入，既保证正确性又保留并发吞吐，Windows 提供的 Slim Reader/Writer (SRW) 锁正是为此设计的轻量级用户态同步原语[1][4][5]。

因此，本系统旨在开发一个基于 WinSock 的 C++ 多线程多人聊天室系统，把上述共享结构直接设计为线程安全型数据结构，使其成为系统正常工作的必要模块，并配套单元测试与万次规模的并发集成测试，用可自动判定的数量不变式验证并发正确性[2][6]。

### 1.2 要解决的问题

为实现上述目标，本系统要解决以下几个问题：

1. **通信协议设计**。基于 TCP 自定义二进制应用层协议：报文头给出 4 字节报文总长度、2 字节命令字与 2 字节序列号，报文体承载 UTF-8 文本或文件分块，以此解决 TCP 的粘包与半包问题；命令字覆盖登录、群聊、单聊、在线列表、心跳、文件传输与历史查询等语义。

2. **会话管理与在线状态维护**。维护“昵称 → 会话”的在线用户表：登录时校验昵称唯一性并插入，退出或掉线时删除；以 PING/PONG 心跳报文配合超时判定探测客户端存活，超时会话由清理线程摘除并向其余在线用户广播离开事件。

3. **群聊消息分发**。一条群聊消息只需一次提交，即被投递到全部在线会话的发送队列；发送方只负责入队，不等待慢客户端发送完成，避免单个慢客户端阻塞整个服务器。

4. **单聊消息路由**。按昵称在会话表中查表定位目标会话（读者操作），把消息投递到目标会话的发送队列；目标不在线时向发送方回送失败应答，并将消息暂存待其上线补发。

5. **文件与图片分块传输**。把文件切分为固定大小的数据块放入分块任务队列，多个工作线程竞争取任务并行发送，接收端按块序号位图检测缺块并重组，配以收发窗口实现流量控制与断点续传。

6. **消息历史持久化与关键词查询**。消息按会话追加写入日志文件，同时在内存中维护“关键词 → 消息编号链表”的倒排索引；落盘线程批量刷写降低 I/O 次数，查询线程以读者身份并发检索。

7. **并发正确性验证**。对每个线程安全型数据结构先做单元测试，再做万次规模的集成测试；用“数量不变式”代替人工观察判定结果，例如三线程分别插入 N1、N2、N3 个结点后断言表长为 N1+N2+N3，收发两侧字节数相等，删除后再插入时表长回到预期值。

## 2 系统设计

### 2.1 系统总体框架

系统采用客户端/服务器（C/S）架构，服务端在单个进程内按五层组织，如图2.1所示。

![图2.1 系统总体框架图](fig/fig2_1_framework.png)

各层职责及其关系如下：

（1）**客户端层**：以控制台或简单窗口界面的形式，通过同样的协议与服务端通信，提供群聊、私聊、在线列表、文件收发和历史查询入口，并周期性发送心跳报文。
（2）**网络通信层**：由监听线程调用 `socket`/`bind`/`listen`/`accept` 接受连接，每个已连接套接字交给一个会话线程；报文的收发与拆包、粘包处理也在该层完成，向上只暴露“一条完整消息”。
（3）**业务逻辑层**：按命令字分派处理登录、群聊、单聊、在线列表、心跳、文件传输和历史查询，是协议语义的唯一翻译层，本身不直接操作共享数据，而是调用下层的线程安全接口。
（4）**线程安全数据结构层**：本系统的核心，包含在线会话表 `CSessionTable`、每会话发送队列 `CMsgQueue`、文件分块任务队列 `CFileTaskQueue` 和历史消息倒排索引 `CHistoryIndex`。该层把同步原语封装在内部，对外只提供线程安全的函数，因此业务逻辑层无需关心加锁细节，也就不会出现“某处忘了加锁”的漏洞。
（5）**持久化层**：消息日志文件、倒排索引文件、离线消息文件与上传文件目录，由落盘线程统一写入。

### 2.2 系统总体流程

服务端主控流程如图2.2所示。程序启动后先调用 `WSAStartup` 初始化 WinSock，创建监听套接字并绑定端口，随后进入接受连接的循环：每接受一个新连接，就为它分配一个会话对象、插入在线会话表（写者操作），并创建一个会话线程。在进入循环之前，主控流程还启动心跳扫描线程与历史落盘线程；当收到退出信号时，主控流程依次通知各线程退出、唤醒并回收等待中的线程、清空并释放所有共享数据结构，最后调用 `WSACleanup` 结束。

![图2.2 服务端主控流程图](fig/fig2_2_mainflow.png)

单个连接的报文处理流程如图2.3所示。会话线程循环执行“接收 → 拆包 → 分派 → 处理 → 应答”：先从套接字读取数据并追加到该会话的接收缓冲区，再按报文头的长度字段切出一条完整报文；若缓冲区不足一条报文则继续接收（半包），若一次读入多条报文则逐条处理（粘包）。分派时依据命令字调用相应处理函数，处理完成后把应答或转发消息投递到目标会话的发送队列，然后回到接收等待。

![图2.3 单连接报文处理流程图](fig/fig2_3_conn.png)

### 2.3 系统功能模块

系统各模块的职责、依赖的线程安全数据结构以及并发访问性质如表2.1所示。

表2.1 系统功能模块划分

| 模块 | 主要职责 | 使用的共享数据结构 | 并发访问性质 |
| --- | --- | --- | --- |
| 连接管理模块 | 接受连接、分配会话、会话回收 | `CSessionTable` | 写者（增删）+ 读者（按昵称查） |
| 登录认证模块 | 昵称合法性校验、唯一性判定 | `CSessionTable` | 写者（插入前判重） |
| 群聊模块 | 一条消息分发到全部在线会话 | `CSessionTable` + 各 `CMsgQueue` | 会话表读者、队列写者 |
| 单聊模块 | 按昵称路由、离线暂存 | `CSessionTable` + `CMsgQueue` | 会话表读者、队列写者 |
| 在线列表模块 | 输出当前在线用户 | `CSessionTable` | 纯读者 |
| 心跳模块 | 刷新活跃时间、超时摘除会话 | `CSessionTable` | 定时写者 |
| 文件传输模块 | 分块、发送、缺块重传、重组 | `CFileTaskQueue` + 位图 | 队列多读者多写者 |
| 历史记录模块 | 消息落盘、关键词检索 | `CHistoryIndex` + 日志文件 | 落盘写者、查询读者 |
| 客户端模块 | 界面交互、协议编解码、心跳发送 | 无（仅在服务端共享） | — |

## 3 数据结构设计

### 3.1 报文头与命令字

所有报文采用统一的定长头部加变长报文体，头部结构如下。长度字段使接收端可以从字节流中切出完整报文，命令字决定该报文交给哪个处理函数，序列号用于把应答与请求关联，也用于文件分块的缺块检测。

```cpp
#pragma pack(push, 1)
struct CProtocolHeader {
    uint32_t dwLength;   // 报文总长度（含头部），网络字节序
    uint16_t wCommand;   // 命令字，取值见 CMD_xxx
    uint16_t wSeq;       // 序号：请求/应答配对、文件块编号
};
#pragma pack(pop)

enum CommandType {
    CMD_LOGIN = 1,  CMD_LOGIN_ACK,      // 登录与应答
    CMD_GROUP_MSG,  CMD_GROUP_MSG_BC,   // 群聊发送与广播
    CMD_PRIVATE_MSG, CMD_PRIVATE_MSG_BC,// 单聊发送与转发
    CMD_USER_LIST,  CMD_USER_LIST_ACK,  // 在线列表查询与应答
    CMD_PING,       CMD_PONG,           // 心跳
    CMD_FILE_REQ,   CMD_FILE_CHUNK,     // 文件请求与数据块
    CMD_HISTORY_QUERY, CMD_HISTORY_ACK  // 历史消息查询与应答
};
```

### 3.2 会话对象与在线会话表

会话对象是服务端描述一个客户端连接的全部状态。在线会话表以昵称哈希值分桶、链地址法解决冲突，用一把 SRW 锁保护，`dwRefCount` 用于解决“读者刚拿到指针、写者就释放对象”的悬空指针问题。

```cpp
struct CSession {
    SOCKET        hSocket;      // 客户端套接字
    sockaddr_in   stAddr;       // 对端地址
    char          szNick[32];   // 昵称，登录后有效
    volatile LONG dwRefCount;   // 引用计数，InterlockedXxx 维护
    ULONGLONG     ullActive;    // 最近一次收到报文的时间戳
    CMsgQueue     queueSend;    // 该会话的待发送消息队列
    bool          bClosing;     // 已被判定为待清理
};

class CSessionTable {              // 线程安全型“哈希表”
public:
    bool Add(const char* szNick, CSession* pSession);   // 写者：插入并判重
    bool Remove(const char* szNick);                    // 写者：删除
    CSession* Find(const char* szNick);                 // 读者：查找（返回前增引用）
    void ForEach(std::function<void(CSession*)> fn);    // 读者：遍历（用于广播）
    size_t Size();                                       // 读者：统计
    void SweepIdle(ULONGLONG ullNow, DWORD dwTimeout);   // 写者：清理超时会话
private:
    std::vector<CSession*> buckets_[kBucketCount];
    SRWLOCK  srwLock_;          // 共享模式：多个读者并发；独占模式：写者互斥
    volatile LONG lCount_;      // 在线会话总数，InterlockedIncrement/Decrement
};
```

### 3.3 发送消息队列

每个会话拥有一个发送队列。生产者（群聊广播者、单聊转发者、心跳应答者、文件发送者）可能来自任意线程，消费者只有该会话的发送线程。队列用临界区加条件变量实现：队列空时消费者在条件变量上睡眠，入队后唤醒；出队与判空在同一临界区内完成，消除 1.1 节所述的时间窗口。

```cpp
struct CMsgNode {
    CProtocolHeader stHeader;
    std::vector<char> vecBody;
    CMsgNode* pNext;
};

class CMsgQueue {
public:
    void Push(const CProtocolHeader& h, const char* pBody, size_t nLen);
    bool Pop(CMsgNode*& pNode);       // 空队列时阻塞等待
    void WakeAll();                   // 会话关闭时唤醒消费者退出
    size_t Size();
private:
    CRITICAL_SECTION  csQueue_;
    CONDITION_VARIABLE cvNotEmpty_;   // 与 csQueue_ 配合使用
    CMsgNode* pHead_; CMsgNode* pTail_;
    size_t    nCount_;
    bool      bShutdown_;
};
```

### 3.4 文件分块任务队列与接收位图

文件传输把文件切分为 64 KB 的块，块信息放入任务队列，由传输线程池中的线程竞争领取，从而让下载速度快的线程自然多领任务（与题目中“多线程下载任务队列”的思路一致）。接收端用位图记录已到达的块序号，全部置位即表示文件接收完整，未置位的块可请求重传。

```cpp
struct CFileTask {           // 队列元素：一个待发送/待接收的分块
    uint32_t dwFileId;       // 文件标识
    uint32_t dwChunkIndex;   // 块序号
    uint32_t dwLength;       // 块长度
    uint64_t ullOffset;      // 在文件中的偏移
};

class CFileTaskQueue {       // 线程安全型“队列”
public:
    void Push(const CFileTask& t);
    bool Pop(CFileTask& t);  // 多消费者竞争取任务
    void Close();
private:
    SRWLOCK srwLock_;
    CONDITION_VARIABLE cvNotEmpty_;
    std::deque<CFileTask> dequeTasks_;
    bool bClosed_;
};

class CRecvBitmap {          // 接收端缺块检测
public:
    void Mark(uint32_t dwChunkIndex);   // 原子置位
    bool IsComplete() const;
    std::vector<uint32_t> Missing() const;
private:
    std::vector<uint64_t> vecBits_;
    uint32_t dwTotal_;
    volatile LONG lArrived_;
};
```

### 3.5 历史消息存储与倒排索引

历史消息按天分文件追加写入，每条记录包含时间戳、发送者、接收者（群聊时为频道号）、消息体。为支持关键词查询，内存中维护“关键词 → 消息编号链表”的倒排索引，写入时由落盘线程更新索引，查询时以读者身份并发检索，因而不需要为每次查询独占整张表。

```cpp
struct CHistoryRecord {
    uint32_t dwMsgId;      // 消息编号，与日志文件中的偏移关联
    uint64_t ullTime;      // 时间戳
    char     szFrom[32];
    char     szTo[32];
    std::string strText;
};

class CHistoryIndex {      // 线程安全型“索引 + 链表”
public:
    void Append(const CHistoryRecord& rec);        // 写者：写日志并更新索引
    std::vector<uint32_t> Search(const std::string& strKey);  // 读者
    void Flush();                                   // 由落盘线程批量刷盘
private:
    SRWLOCK srwLock_;                              // 读共享、写独占
    std::unordered_map<std::string, std::vector<uint32_t>> mapIndex_;
    FILE*   fpLog_;
    std::vector<CHistoryRecord> vecPending_;       // 待批量落盘的缓冲区
};
```

### 3.6 共享数据结构的并发访问性质

系统把课设要求的“读者-写者模型”落实在四个共享结构上，每个结构内部封装一把 SRW 锁或临界区，对外只暴露语义化接口。各结构的读者、写者函数对应关系如表3.1所示。

表3.1 共享数据结构与读者/写者函数对应关系

| 共享结构 | 读者操作（可并发） | 写者操作（独占） | 同步原语 |
| --- | --- | --- | --- |
| `CSessionTable` | `Find`、`ForEach`、`Size`、在线列表查询 | `Add`、`Remove`、`SweepIdle`、昵称变更 | `SRWLOCK` |
| `CMsgQueue` | `Pop`、`Size` | `Push`、`WakeAll` | `CRITICAL_SECTION` + 条件变量 |
| `CFileTaskQueue` | `Pop`（取任务） | `Push`、`Close` | `SRWLOCK` + 条件变量 |
| `CHistoryIndex` | `Search` | `Append`、`Flush` | `SRWLOCK` |
| `CRecvBitmap` | `IsComplete`、`Missing` | `Mark` | `InterlockedOr` 原子位操作 |

## 4 关键技术与系统实现

### 4.1 应用层协议编解码与粘包处理

TCP 是字节流协议，一次 `recv` 可能只收到半个报文，也可能一次收到三个半报文。若按“一次 recv 一个消息”的假设编程，就会出现中文被截断、消息错位等问题。本系统为每个会话维护一个接收缓冲区，循环按如下逻辑切分：缓冲区不足头部长度则继续接收；头部完整但缓冲区不足 `dwLength` 字节则继续接收；否则取出一条完整报文交给分派函数，并把剩余字节前移。处理函数本身不接触套接字，只处理内存中的完整报文，从而使业务逻辑与网络 I/O 解耦。

```cpp
// 从接收缓冲区中切出完整报文；返回 false 表示还需继续接收
bool CConnection::ExtractPacket(std::vector<char>& vecOut)
{
    if (vecBuf_.size() < sizeof(CProtocolHeader)) return false;
    CProtocolHeader stHeader;
    memcpy(&stHeader, vecBuf_.data(), sizeof(stHeader));
    uint32_t dwLen = ntohl(stHeader.dwLength);
    if (dwLen < sizeof(CProtocolHeader) || dwLen > kMaxPacketSize)
        throw std::runtime_error("非法报文长度");
    if (vecBuf_.size() < dwLen) return false;         // 半包：继续接收
    vecOut.assign(vecBuf_.begin(), vecBuf_.begin() + dwLen);
    vecBuf_.erase(vecBuf_.begin(), vecBuf_.begin() + dwLen);  // 粘包：剩余留待下次
    return true;
}
```

### 4.2 线程模型与 I/O 策略

服务端采用“接受线程 + 每连接双线程 + 定时线程 + 工作线程池”的混合模型，各类线程的数量与职责见表4.1。选择该模型的原因是：聊天场景下消息数量多而单条报文短，收发分离可以让接收路径永不被慢速发送阻塞——会话的发送线程可能因为客户端 TCP 窗口满而卡在 `send` 上，但接收线程仍可继续处理该客户端的其它报文与心跳，服务器整体不受影响。

表4.1 服务端线程划分

| 线程 | 数量 | 职责 |
| --- | --- | --- |
| 监听线程 | 1 | `accept` 新连接，创建会话并插入会话表 |
| 会话接收线程 | 每连接 1 | 接收、拆包、按命令字分派处理 |
| 会话发送线程 | 每连接 1 | 从该会话的发送队列取消息并 `send` |
| 心跳扫描线程 | 1 | 周期性遍历会话表，清理超时会话 |
| 文件传输线程 | 固定 4~8 | 从分块任务队列取任务并发送分块 |
| 历史落盘线程 | 1 | 批量把消息与索引写入磁盘 |

该模型实现简单、行为确定，适合课程设计规模。当并发连接数上升到万级时，“每连接双线程”会因线程栈与上下文切换开销而失效，此时应改用 I/O 完成端口（I/O Completion Port, IOCP）：由一个完成端口统一管理所有套接字的异步 I/O 完成事件，线程池中的线程只根据完成包处理数据，线程数可与 CPU 核数相当而不必随连接数增长[6][8]。由于本系统的线程安全数据结构层与业务逻辑层已经解耦，将来把传输层替换为 IOCP 时，`CSessionTable`、`CMsgQueue` 等结构可以原样保留，这也正是分层的价值。

### 4.3 基于 SRW 锁的读者-写者会话表

在线会话表是全系统争用最激烈的结构：每一次广播都要遍历它，每一次登录登出都要修改它。若用普通临界区保护，广播期间的查找与登录都必须排队；采用 SRW 锁后，多个广播线程可以同时以共享模式进入，只在真正修改时才独占[4]。以下为查找、插入与遍历的伪代码，其中引用计数的递增必须在持锁期间完成，否则读者拿到指针后写者可能立即释放对象。

```cpp
CSession* CSessionTable::Find(const char* szNick)
{
    AcquireSRWLockShared(&srwLock_);            // 读者：共享进入
    uint32_t dwBucket = Hash(szNick) % kBucketCount;
    CSession* pFound = nullptr;
    for (CSession* p = buckets_[dwBucket]; p; p = p->pNext) {
        if (strcmp(p->szNick, szNick) == 0) {
            InterlockedIncrement(&p->dwRefCount);  // 持锁增引用，防止被并发释放
            pFound = p;
            break;
        }
    }
    ReleaseSRWLockShared(&srwLock_);
    return pFound;                              // 调用方用完调用 Release()
}

bool CSessionTable::Add(const char* szNick, CSession* pSession)
{
    AcquireSRWLockExclusive(&srwLock_);         // 写者：独占进入
    uint32_t dwBucket = Hash(szNick) % kBucketCount;
    for (CSession* p = buckets_[dwBucket]; p; p = p->pNext) {
        if (strcmp(p->szNick, szNick) == 0) {   // 昵称已存在，插入失败
            ReleaseSRWLockExclusive(&srwLock_);
            return false;
        }
    }
    strncpy_s(pSession->szNick, szNick, _TRUNCATE);
    InterlockedIncrement(&pSession->dwRefCount);
    pSession->pNext = buckets_[dwBucket];
    buckets_[dwBucket] = pSession;              // 头插
    InterlockedIncrement(&lCount_);
    ReleaseSRWLockExclusive(&srwLock_);
    return true;
}
```

需要注意的是，SRW 锁不可重入，且持有共享模式的线程无法升级为独占模式，因此代码约定：持锁期间只做指针操作，绝不调用可能再次加锁的函数（例如向其它会话投递消息）。广播时先在共享锁内复制出“待投递会话指针数组”并逐个增引用，释放锁后再向各队列 `Push`，从而把一次长时间遍历的临界区压缩到最短。

### 4.4 群聊广播与单聊路由

群聊的实现要点是“一次提交、多目标投递、投递者不被阻塞”。广播线程在读者锁内遍历会话表收集目标，出锁后逐个入队；若某个客户端发送缓慢，它的队列会变长但不会阻塞广播线程，必要时对队列长度设置上限并在超限时断开该会话，以保护服务器的内存。单聊则是一次“查表 + 入队”：`Find` 定位目标会话，`Push` 把报文放入目标队列；若目标离线，则把消息写入其离线消息文件，待其下次登录时补发。

```cpp
void CServer::BroadcastGroupMsg(CSession* pFrom, const std::string& strText)
{
    std::vector<CSession*> vecTargets;
    tableSessions_.SnapshotOnLine(vecTargets);   // 共享锁内快速复制并增引用
    CProtocolHeader stHeader = MakeHeader(CMD_GROUP_MSG_BC, vecTargets.size());
    for (CSession* p : vecTargets) {
        if (p->queueSend.Size() > kMaxQueueDepth) { // 队列积压：判定为慢客户端
            CloseSessionAsync(p);
        } else {
            p->queueSend.Push(stHeader, strText.data(), strText.size());
        }
        Release(p);                              // 递减引用计数
    }
}
```

### 4.5 心跳检测与断线清理

TCP 连接在对端断电、拔网线等情形下不会立即通知应用层，服务器若只依赖 `recv` 返回 0 判断离线，就会出现“用户已掉线但仍显示在线”的状态不一致。本系统采用应用层心跳：客户端每 15 秒发送一次 `CMD_PING`，服务端立即回 `CMD_PONG` 并刷新该会话的 `ullActive`；心跳线程每 5 秒遍历会话表，把超过 45 秒未活跃的会话标记为待清理，摘出会话表后关闭套接字、唤醒其发送线程退出、向其余在线用户广播离开事件。该策略与 IRC 协议中“连接活跃性检测”的做法一致[7]。

```cpp
void CServer::HeartbeatThread()
{
    while (WaitForSingleObject(hEventStop_, 5000) == WAIT_TIMEOUT) {
        ULONGLONG ullNow = GetTickCount64();
        std::vector<CSession*> vecIdle;
        tableSessions_.CollectIdle(ullNow, kIdleTimeout, vecIdle); // 共享锁
        for (CSession* p : vecIdle) {
            tableSessions_.Remove(p->szNick);        // 写者：从表中摘除
            p->queueSend.WakeAll();                  // 唤醒发送线程退出
            closesocket(p->hSocket);                 // 触发其接收线程返回
            PostUserLeft(p->szNick);                 // 广播离开事件
            Release(p);
        }
    }
}
```

由于 `Remove` 只从表中摘除而不立即释放内存（内存由引用计数归零时回收），正在向该会话投递消息的线程不会访问已释放对象；这正是引用计数与读者-写者锁配合的意义所在。

### 4.6 文件分块传输与流量控制

文件传输采用“分块 + 任务队列 + 位图确认”的方式：发送端把文件按 64 KB 切块，把块信息放入 `CFileTaskQueue`，传输线程池中的线程循环取任务、读取对应偏移的数据并封装成 `CMD_FILE_CHUNK` 报文投递到目标会话的发送队列；接收端把到达的块写入临时文件并用 `CRecvBitmap` 置位，全部块到齐后按序重组为最终文件。若因中断而未收全，可依据 `Missing()` 返回的块序号请求重传，实现断点续传。为避免发送过快把接收端的内存撑爆，发送端设置“已发送未确认块数不超过 32 块”的窗口，收到接收端的确认后再放行新块。

```cpp
void CFileSender::Worker()
{
    CFileTask task;
    while (taskQueue_.Pop(task)) {                 // 多线程竞争取任务
        std::vector<char> vecChunk(task.dwLength);
        file_.ReadAt(task.ullOffset, vecChunk.data(), task.dwLength);
        WaitForWindow();                            // 流量控制：窗口未满才继续
        CProtocolHeader stHeader = MakeHeader(CMD_FILE_CHUNK, task.dwChunkIndex);
        target_->queueSend.Push(stHeader, vecChunk.data(), vecChunk.size());
    }
}
```

### 4.7 历史消息持久化与关键词查询

每条消息在完成路由后，由历史落盘线程追加到 `vecPending_`；当缓冲区达到 1024 条或距上次写盘超过 1 秒时，线程一次性 `fwrite` 到当天的日志文件并调用 `FlushFileBuffers`，把上千次小 I/O 合并为一次大 I/O，显著降低磁盘开销。同时线程解析消息中的关键词（按空白与标点切分并去掉停用词），把消息编号追加到倒排索引对应关键词的链表中。查询时用户输入关键词，服务端以读者身份获取共享锁后取链表并回溯日志文件返回命中消息，多个查询可以并发执行，不受其他线程落盘的影响。索引采用“内存倒排 + 追加日志”而非数据库，是因为课程设计强调数据结构本身的设计与同步控制，这样实现更能体现索引的构建与并发检索过程[1][2]。

### 4.8 并发正确性测试方案

按课设要求，测试分单元测试与集成测试两级，且必须全自动、可由程序自行判定结果，不能靠肉眼观察屏幕输出。

单元测试针对每个线程安全型数据结构的每个接口单独进行：例如对 `CSessionTable` 依次测试空表查找返回空、插入后查找命中、重复插入同昵称返回失败、删除后查找失败、删除不存在的会话返回失败；对 `CMsgQueue` 测试空队列 `Pop` 阻塞与 `Push` 唤醒、连续 `Push` 后 `Pop` 的顺序（先进先出）、`WakeAll` 后 `Pop` 立即返回失败。

集成测试建立多个线程，每个线程执行上万次操作，用数量不变式自动判定：

（1）**插入不变式**：启动 4 个写线程，第 i 个线程插入 Ni 个昵称各异的会话，另外启动 8 个读线程持续调用 `Find` 与 `Size`；全部线程结束后断言 `Size() == N1+N2+N3+N4`，且每个写入的昵称都能被 `Find` 到。
（2）**插入删除混合不变式**：每个线程各插入 Ni 个会话并随后删除其中随机一半，结束后断言 `Size()` 等于四线程剩余会话数之和；再全部删除后断言 `Size() == 0`。
（3）**队列不变式**：生产者线程共入队 S 条消息，消费者线程出队 R 条，结束后断言 `S == R`，且出队序列的序号严格递增、无重复无遗漏。
（4）**文件传输不变式**：发送端累计发送字节数与接收端重组文件的实际大小、MD5 摘要比对一致；随机丢弃若干块后检验 `Missing()` 报告的缺块数与丢弃数相同。
（5）**历史索引不变式**：写入 K 条含指定关键词的消息后，断言 `Search(keyword).size() == K`；同时以其它线程并发写入其它消息，检索结果不受影响。

测试用例通过并不代表程序正确，只说明该次测试未发现缺陷，因此要设计多种不同参数的用例反复运行（线程数取 2、4、8、16，每线程操作次数取 1 万、5 万，读写比例取 9:1、1:1），并在 Debug 版本下启用 Application Verifier 与 CRT 堆检查，配合“句柄与内存分配计数在测试前后相等”的断言来发现泄漏与重复释放。此外，集成测试中使用的数据全部由 `rand()` 或固定数组自动生成，不需要人工输入；每个测试用例运行结束打印 `PASS` 或 `FAIL` 及不变式的实际取值，便于快速定位失败的用例。

## 主要参考文献

[1] Silberschatz A, Galvin P B, Gagne G. Operating System Concepts[M]. 10th ed. Hoboken: John Wiley & Sons, 2018.

[2] Richter J, Nasarre C. Windows via C/C++[M]. 5th ed. Redmond: Microsoft Press, 2007.

[3] 汤小丹, 梁红兵, 哲凤屏, 等. 计算机操作系统[M]. 4版. 西安: 西安电子科技大学出版社, 2014.

[4] Microsoft. Slim Reader/Writer (SRW) Locks[EB/OL]. https://learn.microsoft.com/en-us/windows/win32/sync/slim-reader-writer--srw--locks, 访问日期: 2026年11月11日.

[5] Microsoft. Condition Variables[EB/OL]. https://learn.microsoft.com/en-us/windows/win32/sync/condition-variables, 访问日期: 2026年11月11日.

[6] Microsoft. I/O Completion Ports[EB/OL]. https://learn.microsoft.com/en-us/windows/win32/fileio/i-o-completion-ports, 访问日期: 2026年11月11日.

[7] Oikarinen J, Reed D. Internet Relay Chat Protocol: RFC 1459[S/OL]. IETF, 1993. https://www.rfc-editor.org/rfc/rfc1459, 访问日期: 2026年11月11日.

[8] Kegel D. The C10K problem[EB/OL]. http://www.kegel.com/c10k.html, 访问日期: 2026年11月11日.
