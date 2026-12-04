// LocalHistory.cpp —— 本地加密历史库实现
#include "client/LocalHistory.h"

#include <algorithm>
#include <cstring>

#include "common/Text.h"
#include "crypto/Sm4.h"
#include "third_party/sqlite/sqlite3.h"

namespace pegion {
namespace {

using namespace pegion::crypto;

constexpr const char* kGroupPeer = "#group";

// 把明文加密成 BLOB（IV||密文），失败返回空
std::vector<uint8_t> EncryptText(const std::vector<uint8_t>& key, const std::string& text) {
    if (key.size() != kSm4KeySize) return std::vector<uint8_t>();
    return Sm4CbcEncryptAutoIv(key.data(), reinterpret_cast<const uint8_t*>(text.data()),
                               text.size());
}

bool DecryptText(const std::vector<uint8_t>& key, const void* blob, int n, std::string& out) {
    if (key.size() != kSm4KeySize || blob == nullptr || n <= 0) return false;
    std::vector<uint8_t> plain;
    if (!Sm4CbcDecryptAutoIv(key.data(), static_cast<const uint8_t*>(blob),
                             static_cast<size_t>(n), plain)) {
        return false;
    }
    out.assign(plain.begin(), plain.end());
    return true;
}

std::string ColumnText(sqlite3_stmt* stmt, int index) {
    const unsigned char* text = sqlite3_column_text(stmt, index);
    return text == nullptr ? std::string() : std::string(reinterpret_cast<const char*>(text));
}

// 关键词匹配：支持空格分隔的多个词，要求全部出现（与旧版服务端检索语义一致）
bool MatchAll(const std::string& text, const std::vector<std::string>& keywords) {
    if (keywords.empty()) return true;
    const std::string lower = text;  // 中文无需大小写折叠，英文关键词在分词时就已小写
    for (const std::string& kw : keywords) {
        if (lower.find(kw) == std::string::npos) return false;
    }
    return true;
}

}  // namespace

LocalHistory::~LocalHistory() { Close(); }

bool LocalHistory::EnsureSchema(std::string& error) {
    const char* kSchema = R"SQL(
CREATE TABLE IF NOT EXISTS local_messages (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    peer      TEXT NOT NULL,
    is_group  INTEGER NOT NULL,
    sender    TEXT NOT NULL,
    ts        INTEGER NOT NULL,
    cipher    BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_local_peer ON local_messages(peer, ts);
)SQL";
    char* errMsg = nullptr;
    if (sqlite3_exec(db_, kSchema, nullptr, nullptr, &errMsg) != SQLITE_OK) {
        error = errMsg != nullptr ? errMsg : "建表失败";
        if (errMsg != nullptr) sqlite3_free(errMsg);
        return false;
    }
    return true;
}

bool LocalHistory::Open(const std::string& path, const std::vector<uint8_t>& storageKey,
                        std::string& error) {
    Close();
    if (storageKey.size() != kSm4KeySize) {
        error = "本地存储密钥长度非法";
        return false;
    }
    AcquireSRWLockExclusive(&lock_);
    const int rc = sqlite3_open_v2(path.c_str(), &db_,
                                   SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE |
                                       SQLITE_OPEN_FULLMUTEX,
                                   nullptr);
    if (rc != SQLITE_OK) {
        error = db_ != nullptr ? sqlite3_errmsg(db_) : "无法打开本地历史库";
        if (db_ != nullptr) {
            sqlite3_close(db_);
            db_ = nullptr;
        }
        ReleaseSRWLockExclusive(&lock_);
        return false;
    }
    path_ = path;
    storageKey_ = storageKey;
    const bool ok = EnsureSchema(error);
    ReleaseSRWLockExclusive(&lock_);
    if (!ok) Close();
    return ok;
}

void LocalHistory::Close() {
    AcquireSRWLockExclusive(&lock_);
    if (db_ != nullptr) {
        sqlite3_close(db_);
        db_ = nullptr;
    }
    path_.clear();
    storageKey_.clear();
    ReleaseSRWLockExclusive(&lock_);
}

bool LocalHistory::Append(const LocalMessage& message) {
    if (db_ == nullptr) return false;
    const std::vector<uint8_t> blob = EncryptText(storageKey_, message.text);
    if (blob.empty() && !message.text.empty()) return false;

    AcquireSRWLockExclusive(&lock_);
    sqlite3_stmt* stmt = nullptr;
    bool ok = false;
    const char* sql =
        "INSERT INTO local_messages(peer, is_group, sender, ts, cipher) VALUES(?,?,?,?,?);";
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, message.peer.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 2, message.isGroup ? 1 : 0);
        sqlite3_bind_text(stmt, 3, message.from.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 4, static_cast<sqlite3_int64>(message.timestampMs));
        sqlite3_bind_blob(stmt, 5, blob.data(), static_cast<int>(blob.size()), SQLITE_TRANSIENT);
        ok = sqlite3_step(stmt) == SQLITE_DONE;
    }
    if (stmt != nullptr) sqlite3_finalize(stmt);
    ReleaseSRWLockExclusive(&lock_);
    return ok;
}

std::vector<LocalMessage> LocalHistory::Search(const std::string& keyword, size_t limit) {
    std::vector<LocalMessage> hits;
    if (db_ == nullptr) return hits;

    // 关键词用与旧版相同的分词逻辑（英文按段、中文 2-gram），逐条解密后匹配
    std::vector<std::string> tokens;
    if (!keyword.empty()) tokens = SplitKeywords(keyword);

    AcquireSRWLockShared(&lock_);
    sqlite3_stmt* stmt = nullptr;
    // 倒序取最近的一批（本地数据量小，逐条解密做全文匹配完全够用）
    const char* sql =
        "SELECT peer, is_group, sender, ts, cipher FROM local_messages ORDER BY ts DESC, id DESC "
        "LIMIT 2000;";
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) == SQLITE_OK) {
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            std::string text;
            if (!DecryptText(storageKey_, sqlite3_column_blob(stmt, 4),
                             sqlite3_column_bytes(stmt, 4), text)) {
                continue;  // 解不开的记录（例如换了口令）直接跳过
            }
            if (!MatchAll(text, tokens)) continue;
            LocalMessage m;
            m.peer = ColumnText(stmt, 0);
            m.isGroup = sqlite3_column_int(stmt, 1) != 0;
            m.from = ColumnText(stmt, 2);
            m.timestampMs = static_cast<uint64_t>(sqlite3_column_int64(stmt, 3));
            m.text = text;
            hits.push_back(std::move(m));
        }
    }
    if (stmt != nullptr) sqlite3_finalize(stmt);
    ReleaseSRWLockShared(&lock_);

    // 结果按时间升序返回，便于界面直接追加显示
    std::reverse(hits.begin(), hits.end());
    if (hits.size() > limit) hits.erase(hits.begin(), hits.end() - static_cast<ptrdiff_t>(limit));
    return hits;
}

std::vector<LocalMessage> LocalHistory::Recent(const std::string& peer, size_t limit) {
    std::vector<LocalMessage> out;
    if (db_ == nullptr) return out;
    AcquireSRWLockShared(&lock_);
    sqlite3_stmt* stmt = nullptr;
    const char* sql =
        "SELECT peer, is_group, sender, ts, cipher FROM local_messages WHERE peer = ? "
        "ORDER BY ts DESC, id DESC LIMIT ?;";
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, peer.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 2, static_cast<int>(limit));
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            std::string text;
            if (!DecryptText(storageKey_, sqlite3_column_blob(stmt, 4),
                             sqlite3_column_bytes(stmt, 4), text)) {
                continue;
            }
            LocalMessage m;
            m.peer = ColumnText(stmt, 0);
            m.isGroup = sqlite3_column_int(stmt, 1) != 0;
            m.from = ColumnText(stmt, 2);
            m.timestampMs = static_cast<uint64_t>(sqlite3_column_int64(stmt, 3));
            m.text = text;
            out.push_back(std::move(m));
        }
    }
    if (stmt != nullptr) sqlite3_finalize(stmt);
    ReleaseSRWLockShared(&lock_);
    std::reverse(out.begin(), out.end());
    return out;
}

std::vector<std::string> LocalHistory::RecentPeers(size_t limit) {
    std::vector<std::string> peers;
    if (db_ == nullptr) return peers;
    AcquireSRWLockShared(&lock_);
    sqlite3_stmt* stmt = nullptr;
    const char* sql =
        "SELECT peer, MAX(ts) AS last_ts FROM local_messages GROUP BY peer "
        "ORDER BY last_ts DESC LIMIT ?;";
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) == SQLITE_OK) {
        sqlite3_bind_int(stmt, 1, static_cast<int>(limit));
        while (sqlite3_step(stmt) == SQLITE_ROW) peers.push_back(ColumnText(stmt, 0));
    }
    if (stmt != nullptr) sqlite3_finalize(stmt);
    ReleaseSRWLockShared(&lock_);
    return peers;
}

size_t LocalHistory::Count() {
    if (db_ == nullptr) return 0;
    AcquireSRWLockShared(&lock_);
    sqlite3_stmt* stmt = nullptr;
    size_t count = 0;
    if (sqlite3_prepare_v2(db_, "SELECT COUNT(*) FROM local_messages;", -1, &stmt, nullptr) ==
        SQLITE_OK) {
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            count = static_cast<size_t>(sqlite3_column_int64(stmt, 0));
        }
    }
    if (stmt != nullptr) sqlite3_finalize(stmt);
    ReleaseSRWLockShared(&lock_);
    return count;
}

}  // namespace pegion
