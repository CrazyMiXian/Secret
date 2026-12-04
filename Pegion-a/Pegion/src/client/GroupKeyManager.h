// GroupKeyManager.h —— 群聊密钥管理（客户端侧，服务器永不接触明文群密钥）
//
// 为什么群密钥必须由客户端生成（对应课设报告 5.6 节）：
//   文档要求「服务器只转发密文、看不到聊天内容」。如果群密钥由服务器生成，
//   服务器自然就掌握了群聊明文，端到端保证不成立。因此这里采用：
//
//     1. 服务器只维护「群密钥版本号 epoch」和「当前密钥持有者 holder」
//        （holder = 在线成员中昵称字典序最小者，规则公开、可预期）；
//     2. holder 的客户端生成 16 字节随机群密钥，用**每个成员的 SM2 公钥**
//        逐个加密，得到若干「密钥包裹」，交给服务器转发；
//     3. 服务器只认得包裹、转发包裹，解不开；
//     4. 成员进出时 epoch 自增，holder 重新生成并分发，实现密钥轮换
//        （新成员拿不到历史消息的密钥，旧成员离开后新密钥与其无关）。
#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <utility>
#include <vector>

#include "client/KeyStore.h"
#include "common/WindowsHeader.h"

namespace pegion {

class GroupKeyManager {
public:
    GroupKeyManager();
    ~GroupKeyManager();

    GroupKeyManager(const GroupKeyManager&) = delete;
    GroupKeyManager& operator=(const GroupKeyManager&) = delete;

    void Reset();

    // 服务端下发的群状态（成员变更报文里携带）
    void UpdateGroupState(uint32_t epoch, const std::string& holder);

    uint32_t Epoch() const;
    std::string Holder() const;
    bool HasKey(uint32_t epoch) const;

    // 取某个 epoch 的群密钥（群消息用它做 SM4 密钥）
    bool KeyFor(uint32_t epoch, std::vector<uint8_t>& key) const;

    // 作为 holder：生成新 epoch 的随机群密钥，并逐个用成员公钥包裹。
    // members 必须包含 holder 自己（否则自己也解不开）。
    bool CreateGroupKey(uint32_t newEpoch,
                        const std::map<std::string, std::vector<uint8_t>>& members,
                        std::vector<std::pair<std::string, std::vector<uint8_t>>>& wrappedOut);

    // 作为成员：用自己私钥解开收到的密钥包裹
    bool AcceptWrappedKey(uint32_t epoch, const std::vector<uint8_t>& encKey,
                          const UserCredential& me);

    // 缓存的 epoch 数量（只保留最近若干个，用于延迟到达的旧消息）
    size_t KeyCount() const;

private:
    struct StoredKey {
        uint32_t epoch = 0;
        uint8_t key[16] = {0};
    };

    void StoreKeyLocked(uint32_t epoch, const uint8_t key[16]);

    mutable SRWLOCK lock_;
    uint32_t epoch_ = 0;
    std::string holder_;
    std::vector<StoredKey> keys_;
};

}  // namespace pegion
