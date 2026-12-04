// RecvBitmap.h —— 接收端分块位图（原子位操作）
//
// 对应选题报告 3.4 / 3.6 节：用位图记录已到达的分块序号，
// 置位用 InterlockedOr64 完成，多个接收线程可并发标记同一张位图。
#pragma once

#include <cstdint>
#include <vector>

#include "common/WindowsHeader.h"

namespace pegion {

class RecvBitmap {
public:
    RecvBitmap() = default;

    // 按总分块数初始化位图（全 0）
    void Init(uint32_t totalChunks);

    // 标记某块已到达；返回 true 表示这是首次置位（用于统计去重）
    bool Mark(uint32_t chunkIndex);

    bool Has(uint32_t chunkIndex) const;

    // 是否所有分块都已到齐
    bool IsComplete() const;

    // 尚未到达的块序号
    std::vector<uint32_t> Missing() const;

    uint32_t Total() const { return total_; }
    uint32_t ArrivedCount() const { return static_cast<uint32_t>(arrived_); }

private:
    std::vector<uint64_t> bits_;
    uint32_t total_ = 0;
    volatile LONG arrived_ = 0;
};

}  // namespace pegion
