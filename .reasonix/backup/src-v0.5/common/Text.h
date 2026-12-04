// Text.h —— UTF-8 / UTF-16 转换与关键词分词
#pragma once

#include <string>
#include <vector>

namespace pegion {

std::wstring Utf8ToWide(const std::string& utf8);
std::string WideToUtf8(const std::wstring& wide);

// 文本分词：ASCII 字母数字按连续段提取并转小写；中日韩字符按 2-gram 切分。
// 用于历史消息倒排索引的键构建（对应报告 4.7 节）。
std::vector<std::string> SplitKeywords(const std::string& text);

// 去掉首尾空白
std::string Trim(const std::string& s);

}  // namespace pegion
