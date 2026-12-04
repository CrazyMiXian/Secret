// RecvBitmap.cpp
#include "ds/RecvBitmap.h"

namespace pegion {

void RecvBitmap::Init(uint32_t totalChunks) {
    total_ = totalChunks;
    const uint32_t words = (totalChunks + 63) / 64;
    bits_.assign(words, 0);
    InterlockedExchange(&arrived_, 0);
}

bool RecvBitmap::Mark(uint32_t chunkIndex) {
    if (chunkIndex >= total_) return false;
    const uint32_t word = chunkIndex / 64;
    const uint64_t mask = static_cast<uint64_t>(1) << (chunkIndex % 64);

    // InterlockedOr64 保证“读旧值 + 置位”是一个原子操作：
    // 如果返回的旧值里该位已经是 1，说明别的线程先标过，不重复计数。
    const LONG64 old = InterlockedOr64(reinterpret_cast<volatile LONG64*>(&bits_[word]),
                                       static_cast<LONG64>(mask));
    if ((static_cast<uint64_t>(old) & mask) == 0) {
        InterlockedIncrement(&arrived_);
        return true;
    }
    return false;
}

bool RecvBitmap::Has(uint32_t chunkIndex) const {
    if (chunkIndex >= total_) return false;
    const uint32_t word = chunkIndex / 64;
    const uint64_t mask = static_cast<uint64_t>(1) << (chunkIndex % 64);
    return (static_cast<const volatile uint64_t*>(bits_.data())[word] & mask) != 0;
}

bool RecvBitmap::IsComplete() const {
    return total_ > 0 && static_cast<uint32_t>(arrived_) >= total_;
}

std::vector<uint32_t> RecvBitmap::Missing() const {
    std::vector<uint32_t> missing;
    for (uint32_t i = 0; i < total_; ++i) {
        if (!Has(i)) missing.push_back(i);
    }
    return missing;
}

}  // namespace pegion
