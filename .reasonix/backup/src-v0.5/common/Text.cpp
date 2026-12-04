// Text.cpp
#include "common/Text.h"

#include "common/WindowsHeader.h"

#include <cctype>
#include <cstdint>

namespace pegion {

std::wstring Utf8ToWide(const std::string& utf8) {
    if (utf8.empty()) return std::wstring();
    const int n = MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()),
                                      nullptr, 0);
    std::wstring wide(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), &wide[0], n);
    return wide;
}

std::string WideToUtf8(const std::wstring& wide) {
    if (wide.empty()) return std::string();
    const int n = WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()),
                                      nullptr, 0, nullptr, nullptr);
    std::string utf8(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), &utf8[0], n,
                        nullptr, nullptr);
    return utf8;
}

std::string Trim(const std::string& s) {
    size_t begin = 0;
    size_t end = s.size();
    while (begin < end && (unsigned char)s[begin] <= ' ') ++begin;
    while (end > begin && (unsigned char)s[end - 1] <= ' ') --end;
    return s.substr(begin, end - begin);
}

namespace {

// 从 UTF-8 字节流解出一个码点，返回消耗的字节数；非法字节按单字节跳过
size_t DecodeUtf8(const std::string& s, size_t pos, uint32_t& cp) {
    const unsigned char c = static_cast<unsigned char>(s[pos]);
    if (c < 0x80) {
        cp = c;
        return 1;
    }
    int extra = 0;
    uint32_t value = 0;
    if ((c & 0xE0) == 0xC0) {
        extra = 1;
        value = c & 0x1F;
    } else if ((c & 0xF0) == 0xE0) {
        extra = 2;
        value = c & 0x0F;
    } else if ((c & 0xF8) == 0xF0) {
        extra = 3;
        value = c & 0x07;
    } else {
        cp = c;
        return 1;
    }
    if (pos + static_cast<size_t>(extra) >= s.size()) {
        cp = c;
        return 1;
    }
    for (int i = 1; i <= extra; ++i) {
        const unsigned char cc = static_cast<unsigned char>(s[pos + i]);
        if ((cc & 0xC0) != 0x80) {
            cp = c;
            return 1;
        }
        value = (value << 6) | (cc & 0x3F);
    }
    cp = value;
    return static_cast<size_t>(extra + 1);
}

bool IsCjk(uint32_t cp) {
    return (cp >= 0x4E00 && cp <= 0x9FFF) ||    // 中日韩统一表意文字
           (cp >= 0x3400 && cp <= 0x4DBF) ||    // 扩展 A
           (cp >= 0xF900 && cp <= 0xFAFF) ||    // 兼容表意文字
           (cp >= 0x3040 && cp <= 0x30FF);      // 日文假名
}

}  // namespace

std::vector<std::string> SplitKeywords(const std::string& text) {
    std::vector<std::string> tokens;
    std::string asciiRun;
    std::vector<std::string> cjkRun;  // 连续中文字符（每个元素一个码点的 UTF-8）

    auto flushAscii = [&]() {
        if (asciiRun.size() >= 2) {  // 单字母噪声太大，直接丢弃
            tokens.push_back(asciiRun);
        }
        asciiRun.clear();
    };
    auto flushCjk = [&]() {
        // 2-gram：连续中文按两个字滑窗切分，便于“关键词”模糊命中
        for (size_t i = 0; i < cjkRun.size(); ++i) {
            if (i + 1 < cjkRun.size()) {
                tokens.push_back(cjkRun[i] + cjkRun[i + 1]);
            } else if (cjkRun.size() == 1) {
                tokens.push_back(cjkRun[i]);
            }
        }
        cjkRun.clear();
    };

    size_t pos = 0;
    while (pos < text.size()) {
        uint32_t cp = 0;
        const size_t len = DecodeUtf8(text, pos, cp);
        if (cp < 0x80) {
            const unsigned char c = static_cast<unsigned char>(cp);
            if (std::isalnum(c)) {
                flushCjk();
                asciiRun.push_back(static_cast<char>(std::tolower(c)));
            } else {
                flushAscii();
                flushCjk();
            }
        } else if (IsCjk(cp)) {
            flushAscii();
            cjkRun.push_back(text.substr(pos, len));
        } else {
            flushAscii();
            flushCjk();
        }
        pos += len;
    }
    flushAscii();
    flushCjk();
    return tokens;
}

}  // namespace pegion
