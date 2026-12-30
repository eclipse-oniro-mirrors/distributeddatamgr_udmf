/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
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

#ifndef UDMF_RECURSIVE_GUARD_H
#define UDMF_RECURSIVE_GUARD_H

#include <cstdint>
#include "visibility.h"

namespace OHOS {
namespace UDMF {
class API_EXPORT RecursiveGuard {
public:
    RecursiveGuard();
    ~RecursiveGuard();
    bool IsValid() const;
private:
    static constexpr uint32_t MAX_DEPTH = 512;
    static thread_local inline uint32_t depth_ = 0;
};
} // namespace UDMF
} // namespace OHOS
#endif // UDMF_RECURSIVE_GUARD_H
