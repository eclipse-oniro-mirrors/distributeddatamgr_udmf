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

#ifndef OHOS_UDMF_UTILS_H
#define OHOS_UDMF_UTILS_H

#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>
#include "cj_common_ffi.h"

#define FFI_EXPORT __attribute__((visibility("default")))

namespace OHOS::UDMF {
// Store lengths only for arrays returned through paired FFI allocation/release APIs.
template <typename T>
class ArrayLengths {
public:
    void Register(T *head, size_t count)
    {
        // A fresh allocation can reuse an address freed directly by a legacy caller.
        std::lock_guard<std::mutex> lock(mutex_);
        counts_.insert_or_assign(head, count);
    }

    size_t Take(T *head)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        auto entry = counts_.extract(head);
        return entry.empty() ? 0 : entry.mapped();
    }

private:
    std::mutex mutex_;
    std::map<T *, size_t> counts_;
};
} // namespace OHOS::UDMF

class FFI_EXPORT Utils {
    public:
        static constexpr int64_t MAX_COLLECTION_SIZE = 10 * 1024;
        static char *MallocCString(const std::string &origin);
        // For callers that free the strings and pointer table themselves.
        static CArrString ToCallerOwnedStringArray(const std::vector<std::string> &strings);
        // Use with FreeCArrString to keep the allocation count independent of the caller.
        static CArrString StringVectorToArray(std::vector<std::string> strings);
        static void FreeCArrString(CArrString &arrStr);
};
#endif // OHOS_UDMF_UTILS_H