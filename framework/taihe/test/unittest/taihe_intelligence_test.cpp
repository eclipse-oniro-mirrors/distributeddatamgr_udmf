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

#include "mock/ani_env_mock.h"

#include <algorithm>
#include <climits>
#include <string_view>
#include "data_intelligence_impl.h"

using namespace testing::ext;

namespace intelligence {
namespace {
using namespace OHOS::DataIntelligence;
namespace th = ohos::data::intelligence;
constexpr int32_t DEVICE_EXCEPTION = 801;
constexpr std::string_view LIBRARY_NAME = "libaip_core.z.so";

struct LibraryState {
    bool available = true;
    int created = 0;
    int destroyed = 0;
    int closed = 0;
};

thread_local LibraryState g_library;

class ManagerMock : public IAipCoreManagerImpl {
public:
    int32_t InitTextModel(const ModelConfigData &) override
    {
        return 0;
    }

    int32_t InitImageModel(const ModelConfigData &) override
    {
        return 0;
    }

    bool CheckDeviceType() override
    {
        return true;
    }

    int32_t SplitText(std::string text, int32_t, float, std::vector<std::string> &results) override
    {
        results.push_back(text);
        return 0;
    }

    int32_t GetSupportedCloudModel(std::vector<CloudModelInfo> &results) override
    {
        results.emplace_back();
        return 0;
    }
};

IAipCoreManager *CreateManagerMock()
{
    ++g_library.created;
    return new ManagerMock();
}

void DestroyManagerMock(const IAipCoreManager *manager)
{
    delete manager;
    ++g_library.destroyed;
}

class TaiheIntelligenceTest : public OHOS::UDMF::TaiheTest {
protected:
    void SetUp() override
    {
        TaiheTest::SetUp();
        g_library = {};
    }

    th::ModelConfig config_ { th::ModelVersion::key_t::BASIC_MODEL, false, {}, {}, {} };
};
} // namespace

// Only redirect the model library. Other dynamic loader calls keep their normal behavior.
extern "C" {
char *RealRealpath(const char *, char *) asm("__real_realpath");
void *RealDlopen(const char *, int) asm("__real_dlopen");
void *RealDlsym(void *, const char *) asm("__real_dlsym");
int RealDlclose(void *) asm("__real_dlclose");
char *WrapRealpath(const char *, char *) asm("__wrap_realpath");
void *WrapDlopen(const char *, int) asm("__wrap_dlopen");
void *WrapDlsym(void *, const char *) asm("__wrap_dlsym");
int WrapDlclose(void *) asm("__wrap_dlclose");

char *WrapRealpath(const char *path, char *resolved)
{
    if (!path || !resolved || std::string_view(path).find(LIBRARY_NAME) == std::string_view::npos) {
        return RealRealpath(path, resolved);
    }
    if (!g_library.available) {
        return nullptr;
    }
    static_assert(LIBRARY_NAME.size() < PATH_MAX);
    std::copy_n(LIBRARY_NAME.data(), LIBRARY_NAME.size() + 1, resolved);
    return resolved;
}

void *WrapDlopen(const char *path, int flags)
{
    return path && path == LIBRARY_NAME ? &g_library : RealDlopen(path, flags);
}

void *WrapDlsym(void *handle, const char *name)
{
    if (handle != &g_library) {
        return RealDlsym(handle, name);
    }
    if (std::string_view(name) == "Create") {
        return reinterpret_cast<void *>(CreateManagerMock);
    }
    return std::string_view(name) == "Destroy" ? reinterpret_cast<void *>(DestroyManagerMock) : nullptr;
}

int WrapDlclose(void *handle)
{
    if (handle != &g_library) {
        return RealDlclose(handle);
    }
    ++g_library.closed;
    EXPECT_EQ(g_library.closed, g_library.destroyed);
    return 0;
}
}

/**
 * @tc.name: ShareTextManager001
 * @tc.desc: Verify that text operations share a live manager and recreate it after the last holder expires.
 * @tc.type: FUNC
 */
HWTEST_F(TaiheIntelligenceTest, ShareTextManager001, TestSize.Level1)
{
    {
        auto model = getTextEmbeddingModelSync(config_);
        EXPECT_EQ(getSupportedCloudModelSync().size(), 1u);
        auto parts = splitTextSync("test", { 4, 0.0 });
        ASSERT_EQ(parts.size(), 1u);
        EXPECT_EQ(std::string(parts[0]), "test");
        EXPECT_EQ(g_library.created, 1);
        EXPECT_EQ(g_library.destroyed, 0);
        EXPECT_TRUE(env_.errors.empty());
    }
    EXPECT_EQ(g_library.closed, 1);
    EXPECT_EQ(getSupportedCloudModelSync().size(), 1u);
    EXPECT_EQ(g_library.created, 2);
    EXPECT_EQ(g_library.closed, 2);
}

/**
 * @tc.name: ShareImageManager001
 * @tc.desc: Verify that image holders share a manager whose lifetime is independent of the text manager.
 * @tc.type: FUNC
 */
HWTEST_F(TaiheIntelligenceTest, ShareImageManager001, TestSize.Level1)
{
    {
        ImageEmbeddingImpl first;
        {
            auto second = getImageEmbeddingModelSync(config_);
            TextEmbeddingImpl text;
            EXPECT_EQ(g_library.created, 2);
            EXPECT_TRUE(env_.errors.empty());
        }
        EXPECT_EQ(g_library.closed, 1);
    }
    EXPECT_EQ(g_library.closed, 2);
}

/**
 * @tc.name: ModelUnavailable001
 * @tc.desc: Verify that splitting text without the model library returns no parts and reports a device error.
 * @tc.type: FUNC
 */
HWTEST_F(TaiheIntelligenceTest, ModelUnavailable001, TestSize.Level1)
{
    g_library.available = false;
    EXPECT_EQ(splitTextSync("test", { 4, 0.0 }).size(), 0u);
    EXPECT_EQ(env_.errors, std::vector<int32_t> { DEVICE_EXCEPTION });
    EXPECT_EQ(g_library.created, 0);
    EXPECT_EQ(g_library.closed, 0);
}
} // namespace intelligence
