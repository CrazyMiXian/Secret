// GroupKeyManager.cpp —— 群密钥生成、包裹分发与轮换
#include "client/GroupKeyManager.h"

#include <cstring>

#include "crypto/CryptoUtil.h"
#include "crypto/Sm2.h"

namespace pegion {
namespace {

// 只保留最近若干 epoch 的密钥：既能解开稍晚到达的旧消息，又不会无限增长
constexpr size_t kMaxStoredEpochs = 4;

}  // namespace

GroupKeyManager::GroupKeyManager() { InitializeSRWLock(&lock_); }

GroupKeyManager::~GroupKeyManager() {
    AcquireSRWLockExclusive(&lock_);
    for (StoredKey& k : keys_) crypto::SecureZero(k.key, sizeof(k.key));
    keys_.clear();
    ReleaseSRWLockExclusive(&lock_);
}

void GroupKeyManager::Reset() {
    AcquireSRWLockExclusive(&lock_);
    for (StoredKey& k : keys_) crypto::SecureZero(k.key, sizeof(k.key));
    keys_.clear();
    epoch_ = 0;
    holder_.clear();
    ReleaseSRWLockExclusive(&lock_);
}

void GroupKeyManager::UpdateGroupState(uint32_t epoch, const std::string& holder) {
    AcquireSRWLockExclusive(&lock_);
    epoch_ = epoch;
    holder_ = holder;
    ReleaseSRWLockExclusive(&lock_);
}

uint32_t GroupKeyManager::Epoch() const {
    AcquireSRWLockShared(&lock_);
    const uint32_t value = epoch_;
    ReleaseSRWLockShared(&lock_);
    return value;
}

std::string GroupKeyManager::Holder() const {
    AcquireSRWLockShared(&lock_);
    const std::string value = holder_;
    ReleaseSRWLockShared(&lock_);
    return value;
}

void GroupKeyManager::StoreKeyLocked(uint32_t epoch, const uint8_t key[16]) {
    for (StoredKey& stored : keys_) {
        if (stored.epoch == epoch) {
            memcpy(stored.key, key, 16);
            return;
        }
    }
    StoredKey entry;
    entry.epoch = epoch;
    memcpy(entry.key, key, 16);
    keys_.push_back(entry);
    // 超过上限时淘汰最旧的（keys_ 按加入顺序排列）
    while (keys_.size() > kMaxStoredEpochs) {
        crypto::SecureZero(keys_.front().key, sizeof(keys_.front().key));
        keys_.erase(keys_.begin());
    }
}

bool GroupKeyManager::HasKey(uint32_t epoch) const {
    AcquireSRWLockShared(&lock_);
    bool found = false;
    for (const StoredKey& stored : keys_) {
        if (stored.epoch == epoch) {
            found = true;
            break;
        }
    }
    ReleaseSRWLockShared(&lock_);
    return found;
}

bool GroupKeyManager::KeyFor(uint32_t epoch, std::vector<uint8_t>& key) const {
    AcquireSRWLockShared(&lock_);
    bool found = false;
    for (const StoredKey& stored : keys_) {
        if (stored.epoch == epoch) {
            key.assign(stored.key, stored.key + 16);
            found = true;
            break;
        }
    }
    ReleaseSRWLockShared(&lock_);
    return found;
}

bool GroupKeyManager::CreateGroupKey(
    uint32_t newEpoch, const std::map<std::string, std::vector<uint8_t>>& members,
    std::vector<std::pair<std::string, std::vector<uint8_t>>>& wrappedOut) {
    wrappedOut.clear();
    if (members.empty()) return false;

    uint8_t groupKey[16];
    if (!crypto::RandomBytes(groupKey, sizeof(groupKey))) return false;

    // 逐个成员用其 SM2 公钥包裹群密钥
    std::vector<std::pair<std::string, std::vector<uint8_t>>> result;
    result.reserve(members.size());
    for (const auto& member : members) {
        if (member.second.size() != crypto::kSm2PubKeySize) continue;
        std::vector<uint8_t> wrapped =
            crypto::Sm2Encrypt(member.second.data(), groupKey, sizeof(groupKey));
        if (wrapped.empty()) {
            crypto::SecureZero(groupKey, sizeof(groupKey));
            return false;  // 有任何一个人包不出来就整体失败，避免有人拿不到密钥
        }
        result.emplace_back(member.first, std::move(wrapped));
    }

    {
        AcquireSRWLockExclusive(&lock_);
        StoreKeyLocked(newEpoch, groupKey);
        epoch_ = newEpoch;
        ReleaseSRWLockExclusive(&lock_);
    }
    crypto::SecureZero(groupKey, sizeof(groupKey));
    wrappedOut = std::move(result);
    return true;
}

bool GroupKeyManager::AcceptWrappedKey(uint32_t epoch, const std::vector<uint8_t>& encKey,
                                       const UserCredential& me) {
    if (!me.Valid() || encKey.empty()) return false;
    std::vector<uint8_t> plain;
    if (!crypto::Sm2Decrypt(me.privKey.data(), encKey.data(), encKey.size(), plain)) return false;
    if (plain.size() != 16) {
        if (!plain.empty()) crypto::SecureZero(plain.data(), plain.size());
        return false;
    }
    {
        AcquireSRWLockExclusive(&lock_);
        StoreKeyLocked(epoch, plain.data());
        ReleaseSRWLockExclusive(&lock_);
    }
    crypto::SecureZero(plain.data(), plain.size());
    return true;
}

size_t GroupKeyManager::KeyCount() const {
    AcquireSRWLockShared(&lock_);
    const size_t value = keys_.size();
    ReleaseSRWLockShared(&lock_);
    return value;
}

}  // namespace pegion
