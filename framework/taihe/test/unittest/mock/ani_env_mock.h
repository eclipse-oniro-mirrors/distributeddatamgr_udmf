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

#ifndef UDMF_TEST_ANI_ENV_MOCK_H
#define UDMF_TEST_ANI_ENV_MOCK_H

#include <gtest/gtest.h>
#include "ani_common_utils.h"

namespace OHOS::UDMF {
class AniEnvMock final : public ani_env {
public:
    AniEnvMock();

    template<typename T>
    T Handle()
    {
        return reinterpret_cast<T>(&token_);
    }

    void *buffer = nullptr;
    size_t length = 0;
    ani_int viewLength = 0;
    __ani_interaction_api api {};
    __ani_vm_api vmApi {};
    ani_vm vm {};
    ani_ref callback = Handle<ani_ref>();
    ani_ref indicator = Handle<ani_ref>();
    ani_ref undefined = nullptr;
    ani_object object = Handle<ani_object>();
    ani_long inner = 0;
    ani_size enumIndex = 0;
    Status shareStatus = E_OK;
    bool validWant = true;
    int wantCalls = 0;
    int pixelCalls = 0;
    int calls = 0;
    int releases = 0;
    int attaches = 0;
    int objectCount = 0;
    std::vector<int32_t> errors;

private:
    void InitObjects();
    void InitCallbacks();
    void InitArrays();
    uintptr_t token_ = 0;
};

class TaiheTest : public testing::Test {
public:
    void SetUp() override;
    void TearDown() override;

protected:
    AniEnvMock env_;
};

AniEnvMock &CurrentEnv();
} // namespace OHOS::UDMF
#endif // UDMF_TEST_ANI_ENV_MOCK_H
