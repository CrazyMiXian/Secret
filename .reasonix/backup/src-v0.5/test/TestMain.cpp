// TestMain.cpp —— 单元测试 + 万次并发集成测试
//
// 遵循课设“全自动、可自动判定结果”的要求：
//   * 所有数据由线程局部随机数或固定数组生成，不需要人工输入；
//   * 用“数量不变式”代替肉眼观察，例如 4 个线程各插入 N 条后断言表长 == 4N；
//   * 每个用例结束打印 PASS / FAIL 以及不变式的实际取值。
#include "test/TestMain.h"

#include <atomic>
#include <cstdio>
#include <cstring>
#include <functional>
#include <iostream>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "common/Protocol.h"
#include "common/Text.h"
#include "client/ClientSettings.h"
#include "common/Version.h"
#include "ds/FileTaskQueue.h"
#include "ds/HistoryIndex.h"
#include "ds/MsgQueue.h"
#include "ds/RecvBitmap.h"
#include "ds/SessionTable.h"

namespace pegion {
namespace {

// ===========================================================================
// 极简测试框架
// ===========================================================================
struct TestCase {
    std::string name;
    void (*fn)();
};

std::vector<TestCase>& Registry() {
    static std::vector<TestCase> cases;
    return cases;
}

struct Registrar {
    Registrar(const char* name, void (*fn)()) { Registry().push_back({name, fn}); }
};

int g_checks = 0;
int g_caseFailures = 0;

void ReportFail(const char* file, int line, const std::string& expr) {
    ++g_caseFailures;
    std::cout << "    FAILED: " << expr << "  (" << file << ":" << line << ")\n";
}

#define TEST_CASE(name)                                              \
    static void name();                                              \
    static ::pegion::Registrar registrar_##name(#name, name);        \
    static void name()

#define CHECK_TRUE(cond)                                                    \
    do {                                                                    \
        ++::pegion::g_checks;                                               \
        if (!(cond)) ::pegion::ReportFail(__FILE__, __LINE__, #cond);       \
    } while (0)

#define CHECK_EQ_T(actual, expected)                                        \
    do {                                                                    \
        ++::pegion::g_checks;                                               \
        const auto a_ = (actual);                                           \
        const auto e_ = (expected);                                         \
        if (!(a_ == e_)) {                                                  \
            std::ostringstream oss_;                                         \
            oss_ << #actual << " == " << #expected << " (实际 " << a_       \
                 << ", 期望 " << e_ << ")";                                 \
            ::pegion::ReportFail(__FILE__, __LINE__, oss_.str());           \
        }                                                                   \
    } while (0)

// 周期性等待：测试里用来“等一小会儿”，避免 Sleep 宏歧义
void WaitMs(int ms) { Sleep(static_cast<DWORD>(ms)); }

// ===========================================================================
// 线程局部随机数（xorshift），保证每个线程有独立序列，无需人工输入数据
// ===========================================================================
struct Rng {
    uint64_t state;
    explicit Rng(uint64_t seed) : state(seed ? seed : 0x9E3779B97F4A7C15ull) {}
    uint32_t Next() {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        return static_cast<uint32_t>(state >> 32);
    }
    int NextInt(int bound) { return static_cast<int>(Next() % static_cast<uint32_t>(bound)); }
};

Rng& TlsRng() {
    static thread_local Rng rng(0x243F6A8885A308D3ull ^
                                static_cast<uint64_t>(GetCurrentThreadId()) * 2654435761ull);
    return rng;
}

// ===========================================================================
// 测试替身：供 SessionTable 使用的会话对象
// ===========================================================================
struct MockSession {
    std::string nick;
    std::atomic<long> refs{0};
    volatile LONG64 lastActive = 0;
    MockSession* next_in_table_ = nullptr;  // SessionTable 侵入式链表的挂接点

    explicit MockSession(std::string n) : nick(std::move(n)) {}

    const std::string& Nick() const { return nick; }
    void AddRef() { refs.fetch_add(1); }
    void Release() {
        if (refs.fetch_sub(1) == 1) delete this;
    }
};

MockSession* NewMock(const std::string& nick) { return new MockSession(nick); }

// ===========================================================================
// 1. 协议：报文封装与流式拆包
// ===========================================================================
TEST_CASE(Protocol_Splitter_半包与粘包) {
    const std::string p1 = MakePacket(CMD_PING, std::string());
    std::string payload2 = "hello";
    const std::string p2 = MakePacket(CMD_GROUP_MSG, payload2);

    PacketSplitter splitter;
    uint16_t cmd = 0;
    uint16_t seq = 0;
    std::string payload;

    // 一次收到“两条半”报文：应切出 2 条，剩下半条留待下次
    const std::string all = p1 + p2 + p2.substr(0, 3);
    splitter.Append(all.data(), all.size());
    CHECK_TRUE(splitter.Next(cmd, seq, payload));
    CHECK_EQ_T(cmd, static_cast<uint16_t>(CMD_PING));
    CHECK_TRUE(splitter.Next(cmd, seq, payload));
    CHECK_EQ_T(cmd, static_cast<uint16_t>(CMD_GROUP_MSG));
    CHECK_EQ_T(payload, payload2);
    CHECK_TRUE(!splitter.Next(cmd, seq, payload));  // 半包：还不能切出
    CHECK_TRUE(!splitter.Fatal());

    // 补齐剩余字节后能切出完整报文
    const std::string rest = p2.substr(3);
    splitter.Append(rest.data(), rest.size());
    CHECK_TRUE(splitter.Next(cmd, seq, payload));
    CHECK_EQ_T(payload, payload2);
    CHECK_EQ_T(splitter.Buffered(), static_cast<size_t>(0));
}

TEST_CASE(Protocol_Splitter_非法长度置Fatal) {
    // 伪造一个长度字段为 5 的报文（小于头部长度 8），字节流已失步
    char bad[8] = {0};
    const uint32_t len = htonl(5);
    memcpy(bad, &len, 4);
    PacketSplitter splitter;
    splitter.Append(bad, sizeof(bad));
    uint16_t cmd = 0, seq = 0;
    std::string payload;
    CHECK_TRUE(!splitter.Next(cmd, seq, payload));
    CHECK_TRUE(splitter.Fatal());
}

TEST_CASE(Protocol_字段编解码往返) {
    PacketWriter writer;
    writer.PutU8(7);
    writer.PutU16(65535);
    writer.PutU32(0xDEADBEEF);
    writer.PutU64(0x0123456789ABCDEFull);
    writer.PutStr("聊天室");

    PacketReader reader(writer.Data().data(), writer.Size());
    CHECK_EQ_T(static_cast<int>(reader.GetU8()), 7);
    CHECK_EQ_T(static_cast<int>(reader.GetU16()), 65535);
    CHECK_EQ_T(reader.GetU32(), 0xDEADBEEFu);
    CHECK_EQ_T(reader.GetU64(), 0x0123456789ABCDEFull);
    CHECK_EQ_T(reader.GetStr(), std::string("聊天室"));
    CHECK_TRUE(reader.Ok());
    CHECK_EQ_T(reader.Remaining(), static_cast<size_t>(0));
}

// ===========================================================================
// 2. 文本工具
// ===========================================================================
TEST_CASE(Text_SplitKeywords_中英文与2gram) {
    const std::vector<std::string> tokens = SplitKeywords("Hello 聊天室 test42");
    bool hasHello = false, hasChat = false, hasTest42 = false;
    for (const std::string& t : tokens) {
        if (t == "hello") hasHello = true;
        if (t == "聊天") hasChat = true;
        if (t == "test42") hasTest42 = true;
    }
    CHECK_TRUE(hasHello);
    CHECK_TRUE(hasChat);   // 中文按 2-gram 切分
    CHECK_TRUE(hasTest42);
}

TEST_CASE(Text_Trim与编码转换) {
    CHECK_EQ_T(Trim("  abc  "), std::string("abc"));
    const std::wstring wide = Utf8ToWide("聊天室");
    CHECK_EQ_T(wide.size(), static_cast<size_t>(3));
    CHECK_EQ_T(WideToUtf8(wide), std::string("聊天室"));
}

// ===========================================================================
// 3. 在线会话表
// ===========================================================================
TEST_CASE(SessionTable_基本操作) {
    SessionTable<MockSession> table;
    CHECK_EQ_T(table.Size(), static_cast<size_t>(0));
    CHECK_TRUE(table.Find("alice") == nullptr);

    CHECK_TRUE(table.Add("alice", NewMock("alice")));
    CHECK_TRUE(!table.Add("alice", NewMock("alice")));  // 昵称重复，插入失败
    CHECK_EQ_T(table.Size(), static_cast<size_t>(1));
    CHECK_TRUE(table.Contains("alice"));

    MockSession* found = table.Find("alice");
    CHECK_TRUE(found != nullptr);
    if (found) {
        CHECK_EQ_T(found->Nick(), std::string("alice"));
        found->Release();
    }

    CHECK_TRUE(table.Remove("alice"));
    CHECK_EQ_T(table.Size(), static_cast<size_t>(0));
    CHECK_TRUE(!table.Remove("alice"));  // 删除不存在的会话返回 false
    CHECK_TRUE(table.Find("alice") == nullptr);
}

TEST_CASE(SessionTable_快照与引用计数) {
    SessionTable<MockSession> table;
    for (int i = 0; i < 50; ++i) {
        table.Add("u" + std::to_string(i), NewMock("u" + std::to_string(i)));
    }
    CHECK_EQ_T(table.Size(), static_cast<size_t>(50));

    // 快照在共享锁内完成、持有期间对象不会被释放
    std::vector<MockSession*> snapshot = table.Snapshot();
    CHECK_EQ_T(snapshot.size(), static_cast<size_t>(50));
    for (MockSession* p : snapshot) {
        CHECK_TRUE(p->refs.load() >= 1);
        p->Release();
    }

    // CollectIf：按谓词筛选（心跳线程用它收集超时会话）
    std::vector<MockSession*> idle = table.CollectIf([](MockSession* s) {
        // 昵称形如 u0..u49，按数字区间筛选（避免字符串字典序把 u2 也算进 [u10,u20)）
        const int n = std::stoi(s->Nick().substr(1));
        return n >= 10 && n < 20;
    });
    CHECK_EQ_T(idle.size(), static_cast<size_t>(10));
    for (MockSession* p : idle) p->Release();

    table.Clear();
    CHECK_EQ_T(table.Size(), static_cast<size_t>(0));
}

// ===========================================================================
// 4. 发送消息队列
// ===========================================================================
TEST_CASE(MsgQueue_先进先出) {
    MsgQueue queue;
    for (int i = 0; i < 10; ++i) {
        queue.Push(CMD_GROUP_MSG, "msg" + std::to_string(i), static_cast<uint16_t>(i));
    }
    CHECK_EQ_T(queue.Size(), static_cast<size_t>(10));

    for (int i = 0; i < 10; ++i) {
        OutMessage msg;
        CHECK_TRUE(queue.Pop(msg));
        CHECK_EQ_T(msg.payload, "msg" + std::to_string(i));
        CHECK_EQ_T(msg.seq, static_cast<uint16_t>(i));
    }
    CHECK_EQ_T(queue.PushedCount(), static_cast<uint64_t>(10));
    CHECK_EQ_T(queue.PoppedCount(), static_cast<uint64_t>(10));
}

TEST_CASE(MsgQueue_阻塞唤醒与关闭) {
    MsgQueue queue;
    std::atomic<bool> got{false};

    // 消费者先阻塞在空队列上，生产者稍后入队
    std::thread consumer([&]() {
        OutMessage msg;
        if (queue.Pop(msg)) {
            got.store(msg.payload == "wakeup");
        }
    });
    WaitMs(30);
    queue.Push(CMD_SYSTEM_NOTICE, "wakeup");
    consumer.join();
    CHECK_TRUE(got.load());

    // Shutdown 后 Pop 立即返回 false（唤醒所有等待者）
    queue.Shutdown();
    OutMessage msg;
    CHECK_TRUE(!queue.Pop(msg));
}

TEST_CASE(MsgQueue_超时弹出) {
    MsgQueue queue;
    OutMessage msg;
    const ULONGLONG begin = GetTickCount64();
    CHECK_TRUE(!queue.PopWithTimeout(msg, 40));  // 超时返回 false
    CHECK_TRUE(GetTickCount64() - begin >= 30);
}

TEST_CASE(MsgQueue_超限丢弃计数) {
    // 慢客户端保护：队列达到上限后新消息被丢弃，并计入 DroppedCount
    MsgQueue queue(3);
    for (int i = 0; i < 5; ++i) {
        queue.Push(CMD_GROUP_MSG, "m" + std::to_string(i));
    }
    CHECK_EQ_T(queue.Size(), static_cast<size_t>(3));
    CHECK_EQ_T(queue.PushedCount(), static_cast<uint64_t>(3));
    CHECK_EQ_T(queue.DroppedCount(), static_cast<uint64_t>(2));

    OutMessage msg;
    CHECK_TRUE(queue.Pop(msg));
    CHECK_EQ_T(msg.payload, std::string("m0"));  // 仍保持先进先出
    queue.Push(CMD_GROUP_MSG, "m5");
    CHECK_EQ_T(queue.PushedCount(), static_cast<uint64_t>(4));
}

// ===========================================================================
// 5. 接收位图
// ===========================================================================
TEST_CASE(RecvBitmap_置位与缺块) {
    RecvBitmap bitmap;
    bitmap.Init(100);
    CHECK_TRUE(!bitmap.IsComplete());
    CHECK_EQ_T(bitmap.Missing().size(), static_cast<size_t>(100));

    for (uint32_t i = 0; i < 100; ++i) {
        if (i % 2 == 0) bitmap.Mark(i);
    }
    CHECK_EQ_T(bitmap.ArrivedCount(), static_cast<uint32_t>(50));
    CHECK_EQ_T(bitmap.Missing().size(), static_cast<size_t>(50));
    CHECK_TRUE(!bitmap.IsComplete());
    CHECK_TRUE(!bitmap.Mark(0));  // 重复置位不增加计数
    CHECK_EQ_T(bitmap.ArrivedCount(), static_cast<uint32_t>(50));

    for (uint32_t i = 1; i < 100; i += 2) bitmap.Mark(i);
    CHECK_TRUE(bitmap.IsComplete());
    CHECK_TRUE(bitmap.Missing().empty());
}

// ===========================================================================
// 6. 文件分块任务队列
// ===========================================================================
TEST_CASE(FileTaskQueue_多消费者无重复无遗漏) {
    FileTaskQueue queue;
    constexpr int kTasks = 2000;
    std::vector<FileTask> tasks;
    tasks.reserve(kTasks);
    for (int i = 0; i < kTasks; ++i) {
        FileTask t;
        t.fileId = 1;
        t.chunkIndex = static_cast<uint32_t>(i);
        t.length = 1024;
        t.offset = static_cast<uint64_t>(i) * 1024;
        tasks.push_back(t);
    }
    CHECK_EQ_T(queue.PushMany(tasks), static_cast<uint32_t>(kTasks));

    std::vector<std::atomic<int>> seen(kTasks);
    for (auto& s : seen) s.store(0);

    std::atomic<int> consumed{0};
    std::vector<std::thread> workers;
    for (int w = 0; w < 4; ++w) {
        workers.emplace_back([&]() {
            FileTask t;
            while (queue.Pop(t)) {
                seen[t.chunkIndex].fetch_add(1);
                consumed.fetch_add(1);
            }
        });
    }
    queue.Close();
    for (std::thread& th : workers) th.join();

    // 不变式：每个任务恰好被消费一次
    int duplicates = 0;
    int missing = 0;
    for (int i = 0; i < kTasks; ++i) {
        const int n = seen[i].load();
        if (n == 0) ++missing;
        if (n > 1) duplicates += (n - 1);
    }
    std::cout << "    消费总数=" << consumed.load() << " 重复=" << duplicates
              << " 遗漏=" << missing << "\n";
    CHECK_EQ_T(consumed.load(), kTasks);
    CHECK_EQ_T(duplicates, 0);
    CHECK_EQ_T(missing, 0);
}

// ===========================================================================
// 7. 历史消息索引
// ===========================================================================
TEST_CASE(HistoryIndex_写入与关键词查询) {
    HistoryIndex index;  // 不打开文件，只在内存中工作
    for (int i = 0; i < 20; ++i) {
        index.Append(1000 + static_cast<uint64_t>(i), "alice", "#group",
                     "聊天室性能测试第" + std::to_string(i) + "条");
    }
    for (int i = 0; i < 5; ++i) {
        index.Append(2000 + static_cast<uint64_t>(i), "bob", "alice", "矩阵乘法加速");
    }
    CHECK_EQ_T(index.Count(), static_cast<size_t>(25));

    const std::vector<HistoryRecord> chat = index.Search("聊天室");
    CHECK_EQ_T(chat.size(), static_cast<size_t>(20));
    const std::vector<HistoryRecord> matrix = index.Search("矩阵乘法");
    CHECK_EQ_T(matrix.size(), static_cast<size_t>(5));
    // 多词取交集：同时含“性能”与“测试”
    const std::vector<HistoryRecord> both = index.Search("性能 测试");
    CHECK_EQ_T(both.size(), static_cast<size_t>(20));
    // 不存在的关键词
    CHECK_EQ_T(index.Search("不存在的词").size(), static_cast<size_t>(0));
    // 发送者也能被检索到
    CHECK_EQ_T(index.Search("bob").size(), static_cast<size_t>(5));

    CHECK_EQ_T(index.Recent(3).size(), static_cast<size_t>(3));
    CHECK_EQ_T(index.Recent(3).back().id, static_cast<uint32_t>(25));
}

TEST_CASE(HistoryIndex_落盘与重启重建) {
    const std::string path = "data_test/history_roundtrip.log";
    DeleteFileA(path.c_str());
    {
        HistoryIndex index;
        CHECK_TRUE(index.Open(path));
        index.Append(12345, "alice", "#group", "第一条测试消息");
        index.Append(12346, "bob", "#group", "第二条 测试信息");
        index.Flush();
        CHECK_EQ_T(index.Search("测试").size(), static_cast<size_t>(2));
        index.Close();
    }
    {
        // 重新打开：应从日志文件重建索引
        HistoryIndex reopened;
        CHECK_TRUE(reopened.Open(path));
        CHECK_EQ_T(reopened.Count(), static_cast<size_t>(2));
        CHECK_EQ_T(reopened.Search("测试").size(), static_cast<size_t>(2));
        CHECK_EQ_T(reopened.Search("第一条").size(), static_cast<size_t>(1));
        reopened.Close();
    }
    DeleteFileA(path.c_str());
    RemoveDirectoryA("data_test");
}

// ===========================================================================
// 8. 集成测试：会话表插入不变式（4 写线程 × 1 万次 + 8 读线程）
// ===========================================================================
TEST_CASE(Integration_会话表插入不变式) {
    constexpr int kWriterThreads = 4;
    constexpr int kReaderThreads = 8;
    constexpr int kPerWriter = 10000;

    SessionTable<MockSession> table;
    std::atomic<bool> stop{false};
    std::atomic<uint64_t> reads{0};

    std::vector<std::thread> readers;
    for (int r = 0; r < kReaderThreads; ++r) {
        readers.emplace_back([&]() {
            while (!stop.load()) {
                const int i = TlsRng().NextInt(kWriterThreads);
                const int j = TlsRng().NextInt(kPerWriter);
                MockSession* s = table.Find("w" + std::to_string(i) + "_" + std::to_string(j));
                if (s != nullptr) s->Release();
                (void)table.Size();
                reads.fetch_add(1);
            }
        });
    }

    std::vector<std::thread> writers;
    for (int w = 0; w < kWriterThreads; ++w) {
        writers.emplace_back([&, w]() {
            for (int j = 0; j < kPerWriter; ++j) {
                table.Add("w" + std::to_string(w) + "_" + std::to_string(j),
                          NewMock("w" + std::to_string(w) + "_" + std::to_string(j)));
            }
        });
    }
    for (std::thread& t : writers) t.join();
    stop.store(true);
    for (std::thread& t : readers) t.join();

    // 不变式：表长 == 各写线程插入数之和
    const size_t expected = static_cast<size_t>(kWriterThreads) * kPerWriter;
    std::cout << "    表长=" << table.Size() << " 期望=" << expected
              << " 并发读次数=" << reads.load() << "\n";
    CHECK_EQ_T(table.Size(), expected);

    // 每个昵称都应能查到
    int lost = 0;
    for (int w = 0; w < kWriterThreads; ++w) {
        for (int j = 0; j < kPerWriter; j += 97) {  // 抽样校验，避免用例过长
            MockSession* s = table.Find("w" + std::to_string(w) + "_" + std::to_string(j));
            if (s == nullptr) {
                ++lost;
            } else {
                s->Release();
            }
        }
    }
    CHECK_EQ_T(lost, 0);
}

// ===========================================================================
// 9. 集成测试：插入删除混合不变式
// ===========================================================================
TEST_CASE(Integration_会话表插入删除混合不变式) {
    constexpr int kThreads = 4;
    constexpr int kPerThread = 10000;

    SessionTable<MockSession> table;
    std::vector<std::thread> threads;
    for (int w = 0; w < kThreads; ++w) {
        threads.emplace_back([&, w]() {
            for (int j = 0; j < kPerThread; ++j) {
                const std::string nick = "t" + std::to_string(w) + "_" + std::to_string(j);
                table.Add(nick, NewMock(nick));
            }
            // 删除自己插入的一半（奇数下标）
            for (int j = 1; j < kPerThread; j += 2) {
                table.Remove("t" + std::to_string(w) + "_" + std::to_string(j));
            }
        });
    }
    for (std::thread& t : threads) t.join();

    const size_t expected = static_cast<size_t>(kThreads) * (kPerThread / 2);
    std::cout << "    表长=" << table.Size() << " 期望=" << expected << "\n";
    CHECK_EQ_T(table.Size(), expected);

    // 全删后表必须为空
    table.Clear();
    CHECK_EQ_T(table.Size(), static_cast<size_t>(0));
}

// ===========================================================================
// 10. 集成测试：消息队列不变式（3 生产者 × 1 万条，2 消费者）
// ===========================================================================
TEST_CASE(Integration_消息队列不变式) {
    constexpr int kProducers = 3;
    constexpr int kPerProducer = 10000;
    constexpr int kConsumers = 2;
    constexpr int kTotal = kProducers * kPerProducer;

    MsgQueue queue;
    queue.SetMaxDepth(200000);  // 集成测试关注“不丢消息”，先把慢客户端保护阈值放宽
    std::vector<std::atomic<int>> seen(kTotal);
    for (auto& s : seen) s.store(0);

    std::atomic<int> consumed{0};
    std::vector<std::thread> consumers;
    for (int c = 0; c < kConsumers; ++c) {
        consumers.emplace_back([&]() {
            OutMessage msg;
            while (queue.Pop(msg)) {
                const uint16_t p = static_cast<uint16_t>(std::stoi(msg.payload));
                seen[p].fetch_add(1);
                consumed.fetch_add(1);
            }
        });
    }

    std::vector<std::thread> producers;
    for (int p = 0; p < kProducers; ++p) {
        producers.emplace_back([&, p]() {
            for (int i = 0; i < kPerProducer; ++i) {
                // 序号 = 线程号 * 每线程条数 + 本线程内序号：全局唯一
                queue.Push(CMD_GROUP_MSG, std::to_string(p * kPerProducer + i));
            }
        });
    }
    for (std::thread& t : producers) t.join();
    queue.Shutdown();
    for (std::thread& t : consumers) t.join();

    int duplicates = 0;
    int missing = 0;
    for (int i = 0; i < kTotal; ++i) {
        const int n = seen[i].load();
        if (n == 0) ++missing;
        if (n > 1) duplicates += (n - 1);
    }
    std::cout << "    入队=" << queue.PushedCount() << " 出队=" << consumed.load()
              << " 期望=" << kTotal << " 重复=" << duplicates << " 遗漏=" << missing << "\n";
    // 不变式：入队数 == 出队数 == 期望值，且无重复无遗漏
    CHECK_EQ_T(static_cast<int>(queue.PushedCount()), kTotal);
    CHECK_EQ_T(consumed.load(), kTotal);
    CHECK_EQ_T(duplicates, 0);
    CHECK_EQ_T(missing, 0);
}

// ===========================================================================
// 11. 集成测试：位图并发置位不变式
// ===========================================================================
TEST_CASE(Integration_位图并发置位不变式) {
    constexpr int kThreads = 8;
    constexpr uint32_t kChunks = 5000;

    RecvBitmap bitmap;
    bitmap.Init(kChunks);
    std::vector<std::thread> threads;
    for (int t = 0; t < kThreads; ++t) {
        threads.emplace_back([&]() {
            // 每个线程都把全部块标一遍：大量重复置位，考验原子性
            for (uint32_t i = 0; i < kChunks; ++i) bitmap.Mark(i);
        });
    }
    for (std::thread& t : threads) t.join();

    std::cout << "    已到达=" << bitmap.ArrivedCount() << " 期望=" << kChunks << "\n";
    CHECK_EQ_T(bitmap.ArrivedCount(), kChunks);  // 去重后计数应精确等于块数
    CHECK_TRUE(bitmap.IsComplete());
    CHECK_TRUE(bitmap.Missing().empty());
}

// ===========================================================================
// 12. 集成测试：历史索引并发写入与查询
// ===========================================================================
TEST_CASE(Integration_历史索引并发不变式) {
    constexpr int kChatterThreads = 4;
    constexpr int kPerThread = 500;

    HistoryIndex index;
    std::atomic<int> done{0};

    // 4 个线程并发写入不含关键词的干扰消息
    std::vector<std::thread> threads;
    for (int t = 0; t < kChatterThreads; ++t) {
        threads.emplace_back([&, t]() {
            for (int i = 0; i < kPerThread; ++i) {
                index.Append(static_cast<uint64_t>(i), "user" + std::to_string(t), "#group",
                             "干扰消息编号" + std::to_string(t * kPerThread + i));
            }
            done.fetch_add(1);
        });
    }

    // 主线程同时写入 200 条含关键词的消息
    constexpr int kHits = 200;
    for (int i = 0; i < kHits; ++i) {
        index.Append(static_cast<uint64_t>(i), "alice", "#group",
                     "聊天室并发写入第" + std::to_string(i) + "条");
    }

    for (std::thread& t : threads) t.join();

    const size_t expectedTotal = static_cast<size_t>(kChatterThreads) * kPerThread + kHits;
    const std::vector<HistoryRecord> hits = index.Search("聊天室");
    std::cout << "    总记录=" << index.Count() << " 期望=" << expectedTotal
              << " 命中关键词=" << hits.size() << " 期望=" << kHits << "\n";
    // 不变式：并发写入不影响索引的正确性
    CHECK_EQ_T(index.Count(), expectedTotal);
    CHECK_EQ_T(hits.size(), static_cast<size_t>(kHits));
    CHECK_EQ_T(done.load(), kChatterThreads);
}

TEST_CASE(ClientSettings_保存与加载往返) {
    const std::wstring path = L"data_test\\client_settings_test.ini";
    CreateDirectoryW(L"data_test", nullptr);
    DeleteFileW(path.c_str());

    ClientSettings saved;
    saved.host = "192.168.1.20";
    saved.port = 8888;
    saved.nick = "小明";  // 中文昵称也要能原样往返
    CHECK_TRUE(SaveClientSettingsTo(path, saved));

    const ClientSettings loaded = LoadClientSettingsFrom(path);
    CHECK_EQ_T(loaded.host, saved.host);
    CHECK_EQ_T(loaded.port, saved.port);
    CHECK_EQ_T(loaded.nick, saved.nick);

    // 文件不存在时应退回到默认值，而不是空串
    const ClientSettings missing = LoadClientSettingsFrom(L"data_test\\no_such_file.ini");
    CHECK_EQ_T(missing.host, std::string("127.0.0.1"));
    CHECK_EQ_T(missing.port, 9000);

    DeleteFileW(path.c_str());
    RemoveDirectoryA("data_test");
}

// ===========================================================================
// 运行入口
// ===========================================================================
bool MatchFilter(const std::string& name, const std::string& filter) {
    return filter.empty() || name.find(filter) != std::string::npos;
}

}  // namespace

int RunTests(const TestOptions& options) {
    // 端到端测试需要真实 socket，在此模式下运行（阶段五实现）
    int e2eResult = 0;
    const bool wantE2E = options.e2e && MatchFilter("E2E", options.filter);

    std::cout << "==== Pegion " << PEGION_VERSION_SHORT << " (" << PEGION_VERSION_FULL
              << ") 测试开始 ====\n";
    int total = 0;
    int passed = 0;
    int failed = 0;
    const ULONGLONG begin = GetTickCount64();

    for (const TestCase& tc : Registry()) {
        if (!MatchFilter(tc.name, options.filter)) continue;
        ++total;
        g_caseFailures = 0;
        const int checksBefore = g_checks;
        const ULONGLONG t0 = GetTickCount64();
        std::cout << "[RUN ] " << tc.name << "\n";
        tc.fn();
        const ULONGLONG cost = GetTickCount64() - t0;
        const int checks = g_checks - checksBefore;
        if (g_caseFailures == 0) {
            ++passed;
            std::cout << "[PASS] " << tc.name << "  (" << checks << " 项断言, " << cost << " ms)\n";
        } else {
            ++failed;
            std::cout << "[FAIL] " << tc.name << "  (" << g_caseFailures << " 项失败, " << cost
                      << " ms)\n";
        }
    }

    // 单元/集成测试通过后，跑端到端测试（真实 socket，起一个服务端）
    if (wantE2E) {
        std::cout << "[RUN ] E2E_端到端群聊单聊与文件传输\n";
        const E2EResult r = RunE2ETests(options.port);
        if (r.skipped) {
            std::cout << "[SKIP] E2E_端到端群聊单聊与文件传输  （服务端尚未就绪）\n";
        } else {
            ++total;
            if (r.passed) {
                ++passed;
                std::cout << "[PASS] E2E_端到端群聊单聊与文件传输  (" << r.checks << " 项断言)\n";
            } else {
                ++failed;
                std::cout << "[FAIL] E2E_端到端群聊单聊与文件传输  (" << r.failures << " 项失败)\n";
                e2eResult = 1;
            }
        }
    }

    const ULONGLONG totalCost = GetTickCount64() - begin;
    std::cout << "\n==== 测试结束：共 " << total << " 个用例，通过 " << passed << "，失败 "
              << failed << "，耗时 " << totalCost << " ms ====\n";
    return (failed == 0 && e2eResult == 0) ? 0 : 1;
}

}  // namespace pegion
