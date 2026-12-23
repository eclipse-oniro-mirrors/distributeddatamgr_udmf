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

#include "aip_napi_utils.h"

#include <future>
#include <utility>

#include "gtest/gtest.h"

using namespace testing::ext;

namespace OHOS::DataIntelligence {
namespace {
thread_local EmbeddingContexts g_contexts;

struct TestEnv {
    void (*cleanup)(void *) = nullptr;
    void *data = nullptr;
    napi_ref deleted = nullptr;
    bool failHook = false;

    napi_env Env()
    {
        return reinterpret_cast<napi_env>(this);
    }

    bool Init(napi_value constructor)
    {
        return AipNapiUtils::InitEmbedding(Env(), constructor, g_contexts, [](void *data) {
            AipNapiUtils::CleanupEmbedding(data, g_contexts);
        });
    }
};

class EmbeddingContextTest : public testing::Test {
public:
    void TearDown() override
    {
        EXPECT_TRUE(g_contexts.empty());
        g_contexts.clear();
    }
};
} // namespace

extern "C" napi_status __wrap_napi_create_reference(napi_env env, napi_value value, uint32_t count, napi_ref *ref)
{
    *ref = reinterpret_cast<napi_ref>(value);
    return napi_ok;
}

extern "C" napi_status __wrap_napi_delete_reference(napi_env env, napi_ref ref)
{
    reinterpret_cast<TestEnv *>(env)->deleted = ref;
    return napi_ok;
}

extern "C" napi_status __wrap_napi_add_env_cleanup_hook(napi_env env, void (*cleanup)(void *), void *data)
{
    auto &state = *reinterpret_cast<TestEnv *>(env);
    if (state.failHook || state.cleanup != nullptr) {
        return napi_generic_failure;
    }
    state.cleanup = cleanup;
    state.data = data;
    return napi_ok;
}

HWTEST_F(EmbeddingContextTest, ReinitReplacesOnlyOwnReference, TestSize.Level1)
{
    TestEnv first;
    TestEnv second;
    auto original = reinterpret_cast<napi_value>(&first);
    auto replacement = reinterpret_cast<napi_value>(&second);
    ASSERT_TRUE(first.Init(original));
    auto manager = AipNapiUtils::GetManager(first.Env(), g_contexts);
    ASSERT_NE(manager, nullptr);
    ASSERT_TRUE(second.Init(original));
    ASSERT_TRUE(first.Init(replacement));
    EXPECT_EQ(first.deleted, reinterpret_cast<napi_ref>(original));
    EXPECT_EQ(manager, AipNapiUtils::GetManager(first.Env(), g_contexts));
    first.cleanup(first.data);
    EXPECT_EQ(first.deleted, reinterpret_cast<napi_ref>(replacement));
    EXPECT_EQ(AipNapiUtils::GetManager(first.Env(), g_contexts), nullptr);
    EXPECT_NE(AipNapiUtils::GetManager(second.Env(), g_contexts), nullptr);
    second.cleanup(second.data);
    EXPECT_EQ(second.deleted, reinterpret_cast<napi_ref>(original));
}

HWTEST_F(EmbeddingContextTest, CleanupKeepsInFlightManagerAlive, TestSize.Level1)
{
    TestEnv state;
    ASSERT_TRUE(state.Init(reinterpret_cast<napi_value>(&state)));
    ModelCallbackData task {};
    task.manager = AipNapiUtils::GetManager(state.Env(), g_contexts);
    ASSERT_NE(task.manager, nullptr);
    std::weak_ptr<IAipCoreManager> observer = task.manager;
    std::promise<void> resume;
    auto worker = std::async(std::launch::async,
        [task = std::move(task), ready = resume.get_future()]() mutable {
            ready.wait();
            task.manager.reset();
        });
    state.cleanup(state.data);
    EXPECT_FALSE(observer.expired());
    resume.set_value();
    worker.get();
    EXPECT_TRUE(observer.expired());
}

HWTEST_F(EmbeddingContextTest, HookFailureRollsBackReference, TestSize.Level1)
{
    TestEnv state;
    state.failHook = true;
    EXPECT_FALSE(state.Init(reinterpret_cast<napi_value>(&state)));
    EXPECT_EQ(state.deleted, reinterpret_cast<napi_ref>(&state));
    EXPECT_EQ(AipNapiUtils::GetManager(state.Env(), g_contexts), nullptr);
}
} // namespace OHOS::DataIntelligence
