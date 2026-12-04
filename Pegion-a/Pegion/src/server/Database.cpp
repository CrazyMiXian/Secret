// Database.cpp —— SQLite 持久化实现
#include "server/Database.h"

#include <cstring>

#include "third_party/sqlite/sqlite3.h"

namespace pegion {
namespace {

// 把 C 字符串列（BLOB）读成 vector<uint8_t>
std::vector<uint8_t> ReadBlob(sqlite3_stmt* stmt, int index) {
    const void* data = sqlite3_column_blob(stmt, index);
    const int n = sqlite3_column_bytes(stmt, index);
    if (data == nullptr || n <= 0) return std::vector<uint8_t>();
    return std::vector<uint8_t>(static_cast<const uint8_t*>(data),
                                static_cast<const uint8_t*>(data) + n);
}

void BindBlob(sqlite3_stmt* stmt, int index, const std::vector<uint8_t>& value) {
    sqlite3_bind_blob(stmt, index, value.empty() ? "" : reinterpret_cast<const void*>(value.data()),
                      static_cast<int>(value.size()), SQLITE_TRANSIENT);
}

std::string ColumnText(sqlite3_stmt* stmt, int index) {
    const unsigned char* text = sqlite3_column_text(stmt, index);
    return text == nullptr ? std::string() : std::string(reinterpret_cast<const char*>(text));
}

bool BindText(sqlite3_stmt* stmt, int index, const std::string& value) {
    return sqlite3_bind_text(stmt, index, value.c_str(), static_cast<int>(value.size()),
                             SQLITE_TRANSIENT) == SQLITE_OK;
}

}  // namespace

Database::~Database() { Close(); }

bool Database::ExecLocked(const char* sql, std::string& error) {
    char* errMsg = nullptr;
    const int rc = sqlite3_exec(db_, sql, nullptr, nullptr, &errMsg);
    if (rc != SQLITE_OK) {
        error = errMsg != nullptr ? errMsg : sqlite3_errmsg(db_);
        if (errMsg != nullptr) sqlite3_free(errMsg);
        return false;
    }
    return true;
}

bool Database::EnsureSchema(std::string& error) {
    // users：口令只存加盐摘要，公钥用于验签
    const char* kSchema = R"SQL(
CREATE TABLE IF NOT EXISTS users (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    username     TEXT NOT NULL UNIQUE,
    pwd_salt     BLOB NOT NULL,
    pwd_hash     BLOB NOT NULL,
    pubkey       BLOB NOT NULL,
    iterations   INTEGER NOT NULL,
    created_at   INTEGER NOT NULL,
    last_login   INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS messages (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    msg_id       INTEGER NOT NULL DEFAULT 0,
    sender       TEXT NOT NULL,
    receiver     TEXT NOT NULL,
    ts           INTEGER NOT NULL,
    epoch        INTEGER NOT NULL DEFAULT 0,
    nonce        BLOB NOT NULL,
    enc_key      BLOB,
    cipher       BLOB NOT NULL,
    signature    BLOB NOT NULL,
    digest       BLOB NOT NULL,
    delivered    INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_messages_receiver ON messages(receiver, delivered, id);
CREATE TABLE IF NOT EXISTS contacts (
    owner        TEXT NOT NULL,
    peer         TEXT NOT NULL,
    last_ts      INTEGER NOT NULL,
    msg_count    INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (owner, peer)
);
)SQL";
    if (!ExecLocked(kSchema, error)) return false;
    // 兼容 v1.0 之前的数据库文件：缺列时补一列（已存在会报错，忽略即可）
    std::string ignored;
    ExecLocked("ALTER TABLE messages ADD COLUMN msg_id INTEGER NOT NULL DEFAULT 0;", ignored);
    return true;
}

bool Database::Open(const std::string& path, std::string& error) {
    Close();
    AcquireSRWLockExclusive(&lock_);
    const int rc = sqlite3_open_v2(path.c_str(), &db_,
                                   SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE |
                                       SQLITE_OPEN_FULLMUTEX,
                                   nullptr);
    if (rc != SQLITE_OK) {
        error = db_ != nullptr ? sqlite3_errmsg(db_) : "无法打开数据库文件";
        if (db_ != nullptr) {
            sqlite3_close(db_);
            db_ = nullptr;
        }
        ReleaseSRWLockExclusive(&lock_);
        return false;
    }
    path_ = path;
    // WAL 模式：读写并发更好，崩溃后也更容易恢复
    std::string walError;
    ExecLocked("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;", walError);
    const bool ok = EnsureSchema(error);
    ReleaseSRWLockExclusive(&lock_);
    if (!ok) Close();
    return ok;
}

void Database::Close() {
    AcquireSRWLockExclusive(&lock_);
    if (db_ != nullptr) {
        sqlite3_close(db_);
        db_ = nullptr;
    }
    path_.clear();
    ReleaseSRWLockExclusive(&lock_);
}

bool Database::CreateUser(const UserRecord& user, std::string& error) {
    if (db_ == nullptr) {
        error = "数据库未打开";
        return false;
    }
    AcquireSRWLockExclusive(&lock_);
    sqlite3_stmt* stmt = nullptr;
    const char* sql =
        "INSERT INTO users(username, pwd_salt, pwd_hash, pubkey, iterations, created_at, "
        "last_login) VALUES(?,?,?,?,?,?,0);";
    bool ok = false;
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) == SQLITE_OK) {
        BindText(stmt, 1, user.username);
        BindBlob(stmt, 2, user.pwdSalt);
        BindBlob(stmt, 3, user.pwdHash);
        BindBlob(stmt, 4, user.pubKey);
        sqlite3_bind_int(stmt, 5, static_cast<int>(user.iterations));
        sqlite3_bind_int64(stmt, 6, static_cast<sqlite3_int64>(user.createdAt));
        const int rc = sqlite3_step(stmt);
        if (rc == SQLITE_DONE) {
            ok = true;
        } else if (rc == SQLITE_CONSTRAINT) {
            error = "该昵称已被注册";
        } else {
            error = sqlite3_errmsg(db_);
        }
    } else {
        error = sqlite3_errmsg(db_);
    }
    if (stmt != nullptr) sqlite3_finalize(stmt);
    ReleaseSRWLockExclusive(&lock_);
    return ok;
}

bool Database::FindUser(const std::string& username, UserRecord& out) {
    if (db_ == nullptr) return false;
    AcquireSRWLockShared(&lock_);
    sqlite3_stmt* stmt = nullptr;
    const char* sql =
        "SELECT username, pwd_salt, pwd_hash, pubkey, iterations, created_at, last_login "
        "FROM users WHERE username = ?;";
    bool found = false;
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) == SQLITE_OK) {
        BindText(stmt, 1, username);
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            out.username = ColumnText(stmt, 0);
            out.pwdSalt = ReadBlob(stmt, 1);
            out.pwdHash = ReadBlob(stmt, 2);
            out.pubKey = ReadBlob(stmt, 3);
            out.iterations = static_cast<uint32_t>(sqlite3_column_int(stmt, 4));
            out.createdAt = static_cast<uint64_t>(sqlite3_column_int64(stmt, 5));
            out.lastLogin = static_cast<uint64_t>(sqlite3_column_int64(stmt, 6));
            found = true;
        }
    }
    if (stmt != nullptr) sqlite3_finalize(stmt);
    ReleaseSRWLockShared(&lock_);
    return found;
}

bool Database::TouchLastLogin(const std::string& username, uint64_t timestampMs) {
    if (db_ == nullptr) return false;
    AcquireSRWLockExclusive(&lock_);
    sqlite3_stmt* stmt = nullptr;
    bool ok = false;
    if (sqlite3_prepare_v2(db_, "UPDATE users SET last_login = ? WHERE username = ?;", -1, &stmt,
                           nullptr) == SQLITE_OK) {
        sqlite3_bind_int64(stmt, 1, static_cast<sqlite3_int64>(timestampMs));
        BindText(stmt, 2, username);
        ok = sqlite3_step(stmt) == SQLITE_DONE;
    }
    if (stmt != nullptr) sqlite3_finalize(stmt);
    ReleaseSRWLockExclusive(&lock_);
    return ok;
}

bool Database::StoreMessage(const StoredMessage& message) {
    if (db_ == nullptr) return false;
    AcquireSRWLockExclusive(&lock_);
    sqlite3_stmt* stmt = nullptr;
    const char* sql =
        "INSERT INTO messages(msg_id, sender, receiver, ts, epoch, nonce, enc_key, cipher, "
        "signature, digest, delivered) VALUES(?,?,?,?,?,?,?,?,?,?,?);";
    bool ok = false;
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) == SQLITE_OK) {
        sqlite3_bind_int64(stmt, 1, static_cast<sqlite3_int64>(message.msgId));
        BindText(stmt, 2, message.sender);
        BindText(stmt, 3, message.receiver);
        sqlite3_bind_int64(stmt, 4, static_cast<sqlite3_int64>(message.timestampMs));
        sqlite3_bind_int(stmt, 5, static_cast<int>(message.epoch));
        BindBlob(stmt, 6, message.nonce);
        BindBlob(stmt, 7, message.encKey);
        BindBlob(stmt, 8, message.cipher);
        BindBlob(stmt, 9, message.signature);
        BindBlob(stmt, 10, message.digest);
        sqlite3_bind_int(stmt, 11, message.delivered ? 1 : 0);
        ok = sqlite3_step(stmt) == SQLITE_DONE;
    }
    if (stmt != nullptr) sqlite3_finalize(stmt);
    ReleaseSRWLockExclusive(&lock_);
    return ok;
}

bool Database::LoadUndelivered(const std::string& receiver, std::vector<StoredMessage>& out,
                               size_t limit) {
    out.clear();
    if (db_ == nullptr) return false;
    AcquireSRWLockShared(&lock_);
    sqlite3_stmt* stmt = nullptr;
    const char* sql =
        "SELECT id, msg_id, sender, receiver, ts, epoch, nonce, enc_key, cipher, signature, "
        "digest FROM messages WHERE receiver = ? AND delivered = 0 ORDER BY id ASC LIMIT ?;";
    bool ok = false;
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) == SQLITE_OK) {
        BindText(stmt, 1, receiver);
        sqlite3_bind_int(stmt, 2, static_cast<int>(limit));
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            StoredMessage m;
            m.id = sqlite3_column_int64(stmt, 0);
            m.msgId = static_cast<uint32_t>(sqlite3_column_int(stmt, 1));
            m.sender = ColumnText(stmt, 2);
            m.receiver = ColumnText(stmt, 3);
            m.timestampMs = static_cast<uint64_t>(sqlite3_column_int64(stmt, 4));
            m.epoch = static_cast<uint32_t>(sqlite3_column_int(stmt, 5));
            m.nonce = ReadBlob(stmt, 6);
            m.encKey = ReadBlob(stmt, 7);
            m.cipher = ReadBlob(stmt, 8);
            m.signature = ReadBlob(stmt, 9);
            m.digest = ReadBlob(stmt, 10);
            out.push_back(std::move(m));
        }
        ok = true;
    }
    if (stmt != nullptr) sqlite3_finalize(stmt);
    ReleaseSRWLockShared(&lock_);
    return ok;
}

bool Database::MarkDelivered(const std::string& receiver) {
    if (db_ == nullptr) return false;
    AcquireSRWLockExclusive(&lock_);
    sqlite3_stmt* stmt = nullptr;
    bool ok = false;
    if (sqlite3_prepare_v2(db_, "UPDATE messages SET delivered = 1 WHERE receiver = ?;", -1, &stmt,
                           nullptr) == SQLITE_OK) {
        BindText(stmt, 1, receiver);
        ok = sqlite3_step(stmt) == SQLITE_DONE;
    }
    if (stmt != nullptr) sqlite3_finalize(stmt);
    ReleaseSRWLockExclusive(&lock_);
    return ok;
}

bool Database::TouchContact(const std::string& owner, const std::string& peer,
                            uint64_t timestampMs) {
    if (db_ == nullptr || owner.empty() || peer.empty() || owner == peer) return false;
    AcquireSRWLockExclusive(&lock_);
    sqlite3_stmt* stmt = nullptr;
    const char* sql =
        "INSERT INTO contacts(owner, peer, last_ts, msg_count) VALUES(?,?,?,1) "
        "ON CONFLICT(owner, peer) DO UPDATE SET last_ts = excluded.last_ts, "
        "msg_count = msg_count + 1;";
    bool ok = false;
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) == SQLITE_OK) {
        BindText(stmt, 1, owner);
        BindText(stmt, 2, peer);
        sqlite3_bind_int64(stmt, 3, static_cast<sqlite3_int64>(timestampMs));
        ok = sqlite3_step(stmt) == SQLITE_DONE;
    }
    if (stmt != nullptr) sqlite3_finalize(stmt);
    ReleaseSRWLockExclusive(&lock_);
    return ok;
}

std::vector<std::string> Database::RecentContacts(const std::string& owner, size_t limit) {
    std::vector<std::string> out;
    if (db_ == nullptr) return out;
    AcquireSRWLockShared(&lock_);
    sqlite3_stmt* stmt = nullptr;
    const char* sql =
        "SELECT peer FROM contacts WHERE owner = ? ORDER BY last_ts DESC, msg_count DESC LIMIT ?;";
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) == SQLITE_OK) {
        BindText(stmt, 1, owner);
        sqlite3_bind_int(stmt, 2, static_cast<int>(limit));
        while (sqlite3_step(stmt) == SQLITE_ROW) out.push_back(ColumnText(stmt, 0));
    }
    if (stmt != nullptr) sqlite3_finalize(stmt);
    ReleaseSRWLockShared(&lock_);
    return out;
}

size_t Database::CountUsers() {
    if (db_ == nullptr) return 0;
    AcquireSRWLockShared(&lock_);
    sqlite3_stmt* stmt = nullptr;
    size_t count = 0;
    if (sqlite3_prepare_v2(db_, "SELECT COUNT(*) FROM users;", -1, &stmt, nullptr) == SQLITE_OK) {
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            count = static_cast<size_t>(sqlite3_column_int64(stmt, 0));
        }
    }
    if (stmt != nullptr) sqlite3_finalize(stmt);
    ReleaseSRWLockShared(&lock_);
    return count;
}

size_t Database::CountMessages() {
    if (db_ == nullptr) return 0;
    AcquireSRWLockShared(&lock_);
    sqlite3_stmt* stmt = nullptr;
    size_t count = 0;
    if (sqlite3_prepare_v2(db_, "SELECT COUNT(*) FROM messages;", -1, &stmt, nullptr) == SQLITE_OK) {
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            count = static_cast<size_t>(sqlite3_column_int64(stmt, 0));
        }
    }
    if (stmt != nullptr) sqlite3_finalize(stmt);
    ReleaseSRWLockShared(&lock_);
    return count;
}

bool Database::MessagesContainPlaintext(const std::string& plaintext) {
    if (db_ == nullptr || plaintext.empty()) return false;
    AcquireSRWLockShared(&lock_);
    sqlite3_stmt* stmt = nullptr;
    // 在密文/密钥/签名等全部二进制列里查找明文子串：
    // 服务器确实拿不到明文，因此这里必须是「找不到」。
    const char* sql =
        "SELECT COUNT(*) FROM messages WHERE instr(CAST(cipher AS TEXT), ?) > 0 "
        "OR instr(CAST(enc_key AS TEXT), ?) > 0 OR instr(CAST(signature AS TEXT), ?) > 0 "
        "OR instr(CAST(digest AS TEXT), ?) > 0;";
    bool found = false;
    if (sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr) == SQLITE_OK) {
        BindText(stmt, 1, plaintext);
        BindText(stmt, 2, plaintext);
        BindText(stmt, 3, plaintext);
        BindText(stmt, 4, plaintext);
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            found = sqlite3_column_int64(stmt, 0) > 0;
        }
    }
    if (stmt != nullptr) sqlite3_finalize(stmt);
    ReleaseSRWLockShared(&lock_);
    return found;
}

}  // namespace pegion
