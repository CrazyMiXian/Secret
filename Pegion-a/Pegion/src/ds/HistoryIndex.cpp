// HistoryIndex.cpp
#include "ds/HistoryIndex.h"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iterator>
#include <set>

#include "common/Text.h"
#include "ds/ScopedSRWLock.h"

namespace pegion {

namespace {
constexpr size_t kFlushThreshold = 32 * 1024;  // 缓冲达到 32 KB 就落盘

std::string NumberToText(unsigned long long v) {
    char buf[32] = {0};
    sprintf_s(buf, sizeof(buf), "%llu", v);
    return buf;
}
}  // namespace

HistoryIndex::~HistoryIndex() { Close(); }

std::string HistoryIndex::Sanitize(const std::string& text) {
    std::string out = text;
    for (char& c : out) {
        if (c == '\t' || c == '\n' || c == '\r') c = ' ';
    }
    return out;
}

bool HistoryIndex::Open(const std::string& logPath) {
    ExclusiveLockGuard guard(lock_);
    if (file_ != nullptr) return true;

    // 确保日志所在目录存在（服务端首次运行时 data 目录可能还没建立）
    const size_t slash = logPath.find_last_of("\\/");
    if (slash != std::string::npos && slash > 0) {
        CreateDirectoryW(Utf8ToWide(logPath.substr(0, slash)).c_str(), nullptr);
    }

    HANDLE h = CreateFileW(Utf8ToWide(logPath).c_str(), GENERIC_WRITE | GENERIC_READ,
                           FILE_SHARE_READ, nullptr, OPEN_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    file_ = h;

    // 重建已有日志的索引，使服务端重启后仍能查询历史消息
    DWORD size = GetFileSize(h, nullptr);
    if (size != INVALID_FILE_SIZE && size > 0) {
        std::string content(size, '\0');
        DWORD read = 0;
        SetFilePointer(h, 0, nullptr, FILE_BEGIN);
        if (ReadFile(h, &content[0], size, &read, nullptr)) {
            content.resize(read);
            size_t pos = 0;
            while (pos < content.size()) {
                size_t eol = content.find('\n', pos);
                if (eol == std::string::npos) eol = content.size();
                const std::string line = content.substr(pos, eol - pos);
                pos = eol + 1;
                if (line.empty()) continue;
                // 格式：id \t time \t from \t to \t text
                size_t p1 = line.find('\t');
                size_t p2 = (p1 == std::string::npos) ? p1 : line.find('\t', p1 + 1);
                size_t p3 = (p2 == std::string::npos) ? p2 : line.find('\t', p2 + 1);
                size_t p4 = (p3 == std::string::npos) ? p3 : line.find('\t', p3 + 1);
                if (p4 == std::string::npos) continue;
                HistoryRecord rec;
                rec.id = static_cast<uint32_t>(_strtoui64(line.substr(0, p1).c_str(), nullptr, 10));
                rec.time = _strtoui64(line.substr(p1 + 1, p2 - p1 - 1).c_str(), nullptr, 10);
                rec.from = line.substr(p2 + 1, p3 - p2 - 1);
                rec.to = line.substr(p3 + 1, p4 - p3 - 1);
                rec.text = line.substr(p4 + 1);
                if (rec.id == 0) continue;
                records_.push_back(rec);
                if (rec.id >= nextId_) nextId_ = rec.id + 1;
                for (const std::string& token : SplitKeywords(rec.text)) {
                    index_[token].push_back(rec.id);
                }
                for (const std::string& token : SplitKeywords(rec.from)) {
                    index_[token].push_back(rec.id);
                }
            }
        }
        SetFilePointer(h, 0, nullptr, FILE_END);
    }
    return true;
}

void HistoryIndex::Close() {
    ExclusiveLockGuard guard(lock_);
    if (file_ != nullptr) {
        if (!pending_.empty()) {
            DWORD written = 0;
            const std::string data = pending_;
            WriteFile(static_cast<HANDLE>(file_), data.data(), static_cast<DWORD>(data.size()),
                      &written, nullptr);
            pending_.clear();
        }
        CloseHandle(static_cast<HANDLE>(file_));
        file_ = nullptr;
    }
}

void HistoryIndex::FlushLocked() {
    if (pending_.empty()) return;
    if (file_ != nullptr) {
        DWORD written = 0;
        WriteFile(static_cast<HANDLE>(file_), pending_.data(), static_cast<DWORD>(pending_.size()),
                  &written, nullptr);
    }
    pending_.clear();
}

uint32_t HistoryIndex::Append(uint64_t time, const std::string& from, const std::string& to,
                              const std::string& text) {
    ExclusiveLockGuard guard(lock_);
    HistoryRecord rec;
    rec.id = nextId_++;
    rec.time = time;
    rec.from = from;
    rec.to = to;
    rec.text = text;
    records_.push_back(rec);

    for (const std::string& token : SplitKeywords(rec.text)) {
        index_[token].push_back(rec.id);
    }
    for (const std::string& token : SplitKeywords(rec.from)) {
        index_[token].push_back(rec.id);
    }

    // 追加到待刷盘缓冲，攒够阈值再一次性写盘
    pending_ += NumberToText(rec.id);
    pending_ += '\t';
    pending_ += NumberToText(rec.time);
    pending_ += '\t';
    pending_ += Sanitize(rec.from);
    pending_ += '\t';
    pending_ += Sanitize(rec.to);
    pending_ += '\t';
    pending_ += Sanitize(rec.text);
    pending_ += '\n';
    if (pending_.size() >= kFlushThreshold) {
        FlushLocked();
    }
    return rec.id;
}

void HistoryIndex::Flush() {
    ExclusiveLockGuard guard(lock_);
    FlushLocked();
}

std::vector<HistoryRecord> HistoryIndex::Search(const std::string& keyword) const {
    std::vector<HistoryRecord> result;
    const std::vector<std::string> tokens = SplitKeywords(keyword);
    if (tokens.empty()) return result;

    SharedLockGuard guard(lock_);
    std::set<uint32_t> hits;
    bool first = true;
    for (const std::string& token : tokens) {
        auto it = index_.find(token);
        if (it == index_.end()) return result;  // 有一个词没命中，交集必为空
        std::set<uint32_t> current(it->second.begin(), it->second.end());
        if (first) {
            hits = std::move(current);
            first = false;
        } else {
            std::set<uint32_t> intersection;
            std::set_intersection(hits.begin(), hits.end(), current.begin(), current.end(),
                                  std::inserter(intersection, intersection.begin()));
            hits = std::move(intersection);
            if (hits.empty()) return result;
        }
    }

    for (uint32_t id : hits) {
        if (id >= 1 && id <= records_.size()) {
            result.push_back(records_[id - 1]);
        }
    }
    std::sort(result.begin(), result.end(),
              [](const HistoryRecord& a, const HistoryRecord& b) { return a.id < b.id; });
    return result;
}

std::vector<HistoryRecord> HistoryIndex::Recent(size_t n) const {
    SharedLockGuard guard(lock_);
    std::vector<HistoryRecord> result;
    const size_t begin = records_.size() > n ? records_.size() - n : 0;
    for (size_t i = begin; i < records_.size(); ++i) {
        result.push_back(records_[i]);
    }
    return result;
}

size_t HistoryIndex::Count() const {
    SharedLockGuard guard(lock_);
    return records_.size();
}

size_t HistoryIndex::KeywordCount() const {
    SharedLockGuard guard(lock_);
    return index_.size();
}

size_t HistoryIndex::PendingBytes() const {
    SharedLockGuard guard(lock_);
    return pending_.size();
}

void HistoryIndex::ClearForTest() {
    ExclusiveLockGuard guard(lock_);
    index_.clear();
    records_.clear();
    pending_.clear();
    nextId_ = 1;
}

}  // namespace pegion
