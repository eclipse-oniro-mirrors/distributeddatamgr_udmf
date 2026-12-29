/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "utils.h"

#include <cstdlib>
#include <limits>

namespace {
OHOS::UDMF::ArrayLengths<char *> g_stringCounts;

void FreeStrings(char **head, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        free(head[i]);
    }
    free(head);
}
} // namespace

char *Utils::MallocCString(const std::string &origin)
{
    if (origin.empty()) {
        return nullptr;
    }
    auto len = origin.length() + 1;
    char *res = static_cast<char*>(malloc(sizeof(char) * len));
    if (res == nullptr) {
        return nullptr;
    }
    return std::char_traits<char>::copy(res, origin.c_str(), len);
}

CArrString Utils::ToCallerOwnedStringArray(const std::vector<std::string> &strings)
{
    if (strings.empty() || strings.size() > std::numeric_limits<size_t>::max() / sizeof(char *)) {
        return {};
    }
    // CJ may free each string and then the table. Keep all allocations independent.
    auto head = static_cast<char **>(calloc(strings.size(), sizeof(char *)));
    if (head == nullptr) {
        return {};
    }
    for (size_t i = 0; i < strings.size(); ++i) {
        const auto len = strings[i].size() + 1;
        head[i] = static_cast<char *>(malloc(len));
        if (head[i] == nullptr) {
            FreeStrings(head, i);
            return {};
        }
        std::char_traits<char>::copy(head[i], strings[i].c_str(), len);
    }
    return { head, static_cast<int64_t>(strings.size()) };
}

CArrString Utils::StringVectorToArray(std::vector<std::string> strings)
{
    auto result = ToCallerOwnedStringArray(strings);
    if (result.head != nullptr) {
        g_stringCounts.Register(result.head, strings.size());
    }
    return result;
}

void Utils::FreeCArrString(CArrString &arrStr)
{
    if (arrStr.head == nullptr) {
        arrStr = {};
        return;
    }
    auto count = g_stringCounts.Take(arrStr.head);
    if (count == 0) {
        // Legacy tables have exactly size slots, without a trailing null pointer.
        if (arrStr.size < 0 || arrStr.size > MAX_COLLECTION_SIZE) {
            return;
        }
        count = static_cast<size_t>(arrStr.size);
    }
    FreeStrings(arrStr.head, count);
    arrStr = {};
}
