/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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
#define LOG_TAG "UtdConcurrentUpdateTest"
#include <gtest/gtest.h>

#include <unistd.h>
#include <sys/wait.h>
#include <thread>
#include <csignal>
#include <cstdlib>
#include <cstdio>
#include <fstream>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#include "token_setproc.h"
#include "accesstoken_kit.h"
#include "nativetoken_kit.h"

#include "logger.h"
#include "utd_client.h"
#include "type_descriptor.h"
#include "custom_utd_store.h"

using namespace testing::ext;
using namespace OHOS::Security::AccessToken;
using namespace OHOS::UDMF;
using namespace OHOS;

namespace OHOS::Test {
constexpr const int32_t USERID = 100;
constexpr const char *SYS_HAP_BUNDLE_NAME = "com.example.mythread";
constexpr const char *HOST_MODE_ENV = "UTD_CONCURRENT_TEST_HOST_MODE";
constexpr const char *HOST_READY_MARKER = "/data/local/tmp/utd_concurrent_host_ready";
constexpr const char *HOST_STOP_MARKER = "/data/local/tmp/utd_concurrent_host_stop";
constexpr const int EXEC_FAILURE_EXIT_CODE = 127;
constexpr const int HOST_READY_WAIT_TIMEOUT = 30;

class UtdConcurrentUpdateTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    static void AllocSysHapToken();

private:
    static void SetNativeToken();
    static pid_t hostPid_;
};

pid_t UtdConcurrentUpdateTest::hostPid_ = -1;

void UtdConcurrentUpdateTest::SetUp()
{
    if (getenv(HOST_MODE_ENV) != nullptr) {
        // Companion host process: hold a "foundation" native token and keep serving the
        // RegisterDynamicUtd/UnregisterDynamicUtd callbacks until the parent signals shutdown.
        SetNativeToken();
        UtdClient::GetInstance();
        std::ofstream marker(HOST_READY_MARKER);
        while (access(HOST_STOP_MARKER, F_OK) != 0) {
            sleep(1);
        }
        _exit(0);
    }
}

void UtdConcurrentUpdateTest::SetUpTestCase()
{
    if (getenv(HOST_MODE_ENV) != nullptr) {
        return;
    }
    // Dynamic UTDs registered via RegisterTypeDescriptors are persisted by the "foundation"
    // host (native token) in a synchronous service callback, while the register caller must
    // be a system HAP. One process cannot hold both token types (tokenId is per-process on
    // OHOS), so spawn a companion process as the host, like production does.
    char exePath[PATH_MAX] = { 0 };
    ssize_t len = readlink("/proc/self/exe", exePath, sizeof(exePath) - 1);
    if (len <= 0) {
        return;
    }
    exePath[len] = '\0';
    std::remove(HOST_READY_MARKER);
    std::remove(HOST_STOP_MARKER);
    pid_t pid = fork();
    if (pid == 0) {
        setenv(HOST_MODE_ENV, "1", 1);
        execl(exePath, exePath, nullptr);
        _exit(EXEC_FAILURE_EXIT_CODE);
    }
    if (pid > 0) {
        hostPid_ = pid;
    }
}

void UtdConcurrentUpdateTest::TearDownTestCase()
{
    if (hostPid_ > 0) {
        std::ofstream stop(HOST_STOP_MARKER);
        waitpid(hostPid_, nullptr, 0);
        hostPid_ = -1;
        std::remove(HOST_STOP_MARKER);
    }
}

void UtdConcurrentUpdateTest::SetNativeToken()
{
    // Allocate a "foundation"-privileged native token locally (nativetoken_kit). Querying
    // ATM with AccessTokenKit::GetNativeTokenId is silently denied (returns 0) unless the
    // current process already holds a privileged/native token. MANAGE_HAP_TOKENID is
    // included because ATM's AllocHapToken also silently returns 0 unless the caller is
    // privileged (root, non-user build) or holds that permission.
    const char *perms[] = {
        "ohos.permission.MANAGE_HAP_TOKENID",
        "ohos.permission.MANAGE_DYNAMIC_UTD_TYPE",
    };
    NativeTokenInfoParams infoInstance = {
        .dcapsNum = 0,
        .permsNum = 2,
        .aclsNum = 0,
        .dcaps = nullptr,
        .perms = perms,
        .acls = nullptr,
        .processName = "foundation",
        .aplStr = "system_core",
    };
    SetSelfTokenID(GetAccessTokenId(&infoInstance));
    AccessTokenKit::ReloadNativeTokenInfo();
}

static constexpr const char *K_TEST_JSON_STR = R"({
    "UniformDataTypeDeclarations": [
        {
            "TypeId": "com.example.thread.image",
            "BelongingToTypes": ["general.image"],
            "FilenameExtensions": [".myImage", ".khImage"],
            "MIMETypes": ["application/myImage", "application/khImage"],
            "Description": "My Image.",
            "ReferenceURL": ""
        },
        {
            "TypeId": "com.example.thread.audio",
            "BelongingToTypes": ["general.audio"],
            "FilenameExtensions": [".myAudio", ".khAudio"],
            "MIMETypes": ["application/myAudio", "application/khAudio"],
            "Description": "My audio.",
            "ReferenceURL": ""
        }
    ]
})";

std::string ReplaceThread(const std::string& jsonStr, const std::string& newThreadId)
{
    std::string result = jsonStr;
    std::string target = "com.example.thread";
    size_t pos = 0;
    while ((pos = result.find(target, pos)) != std::string::npos) {
        result.replace(pos, target.length(), newThreadId);
        pos += newThreadId.length();
    }
    return result;
}

void UtdConcurrentUpdateTest::AllocSysHapToken()
{
    HapInfoParams info = {
        .userID = USERID,
        .bundleName = SYS_HAP_BUNDLE_NAME,
        .instIndex = 0,
        .appIDDesc = SYS_HAP_BUNDLE_NAME,
        .isSystemApp = true,
    };

    HapPolicyParams policy = {
        .apl = APL_SYSTEM_BASIC,
        .domain = "test.domain",
        .permList = {
            {
                .permissionName = "ohos.permission.MANAGE_DYNAMIC_UTD_TYPE",
                .bundleName = SYS_HAP_BUNDLE_NAME,
                .grantMode = 1,
                .availableLevel = APL_SYSTEM_BASIC,
                .label = "label",
                .labelId = 1,
                .description = "test1",
                .descriptionId = 1
            }
        },
        .permStateList = {
            {
                .permissionName = "ohos.permission.MANAGE_DYNAMIC_UTD_TYPE",
                .isGeneral = true,
                .resDeviceID = { "local" },
                .grantStatus = { PermissionState::PERMISSION_GRANTED },
                .grantFlags = { 1 }
            }
        }
    };
    // Hold a native token carrying MANAGE_HAP_TOKENID while allocating, then install the
    // HAP token. Device ATM grants AllocHapToken only to privileged callers or holders of
    // MANAGE_HAP_TOKENID; without this key it silently returns tokenIDEx==0.
    SetNativeToken();
    auto tokenID = AccessTokenKit::AllocHapToken(info, policy);
    SetSelfTokenID(tokenID.tokenIDEx);
}

/**
* @tc.name: MultiThreadUpdate001
* @tc.desc: MultiThread Update
* @tc.type: FUNC
*/
HWTEST_F(UtdConcurrentUpdateTest, MultiThreadUpdate001, TestSize.Level1)
{
    const int numThreads = 8;
    for (int i = 1; i <= numThreads; ++i) {
        UtdClient::GetInstance().UninstallCustomUtds("com.example.thread" + std::to_string(i), USERID);
    }
    std::vector<TypeDescriptorCfg> prevCustomTypeCfgs = CustomUtdStore::GetInstance().GetCustomUtd(false, USERID);
    size_t prevSize = prevCustomTypeCfgs.size();
    
    const int trials = 50;
    for (int i = 0; i < trials; ++i) {
        bool op = (i % 2 == 0);
        auto worker = [op](int threadId) {
            const std::string bundleName = "com.example.thread" + std::to_string(threadId);
            auto jsonStr = ReplaceThread(K_TEST_JSON_STR, bundleName);
            if (op) {
                UtdClient::GetInstance().InstallCustomUtds(bundleName, jsonStr, USERID);
                LOG_INFO(UDMF_CLIENT, "Thread %{public}d Install done", threadId);
            } else {
                UtdClient::GetInstance().UninstallCustomUtds(bundleName, USERID);
                LOG_INFO(UDMF_CLIENT, "Thread %{public}d Uninstall done", threadId);
            }
        };
        std::vector<std::thread> threads;
        for (int j = 1; j <= numThreads; ++j) {
            threads.emplace_back(worker, j);
        }
        for (auto &t : threads) {
            t.join();
        }

        auto customTypeCfgs = CustomUtdStore::GetInstance().GetCustomUtd(false, USERID);
        if (op) {
            EXPECT_EQ(customTypeCfgs.size(), numThreads * 2 + prevSize);
        } else {
            EXPECT_EQ(customTypeCfgs.size(), prevSize);
        }
        for (const auto &cfg : customTypeCfgs) {
            if (std::find(prevCustomTypeCfgs.begin(), prevCustomTypeCfgs.end(), cfg) == prevCustomTypeCfgs.end()) {
                EXPECT_TRUE(cfg.typeId.find("com.example.thread") != std::string::npos);
                EXPECT_TRUE(cfg.belongingToTypes.size() > 0);
                EXPECT_TRUE(cfg.filenameExtensions.size() > 0);
                EXPECT_TRUE(cfg.mimeTypes.size() > 0);
            }
        }
    }
    for (int i = 1; i <= numThreads; ++i) {
        UtdClient::GetInstance().UninstallCustomUtds("com.example.thread" + std::to_string(i), USERID);
    }
    auto customTypeCfgs = CustomUtdStore::GetInstance().GetCustomUtd(false, USERID);
    EXPECT_EQ(customTypeCfgs.size(), prevSize);
};

/**
* @tc.name: MultiThreadUpdate002
* @tc.desc: MultiThread Update dynamic utd
* @tc.type: FUNC
*/
HWTEST_F(UtdConcurrentUpdateTest, MultiThreadUpdate002, TestSize.Level1)
{
    LOG_INFO(UDMF_CLIENT, "MultiThreadUpdate002 start");
    // Companion host process spawned in SetUpTestCase: before it finishes registering the
    // "foundation" notifier, registers would fail with "foundation notifier not found", so
    // wait (bounded) for its readiness marker.
    for (int waitLoop = 0; waitLoop < HOST_READY_WAIT_TIMEOUT; ++waitLoop) {
        std::ifstream marker(HOST_READY_MARKER);
        if (marker.good()) {
            break;
        }
        sleep(1);
    }
    AllocSysHapToken();
    const int numThreads = 8;

    for (int i = 1; i <= numThreads; ++i) {
        UtdClient::GetInstance().UnregisterTypeDescriptors({SYS_HAP_BUNDLE_NAME + std::to_string(i)});
    }
    
    std::vector<TypeDescriptorCfg> prevDynamicTypeCfgs = CustomUtdStore::GetInstance().GetDynamicUtd(false, USERID);
    size_t prevSize = prevDynamicTypeCfgs.size();
    
    const int trials = 50;
    for (int i = 0; i < trials; ++i) {
        bool op = (i % 2 == 0);
        auto worker = [op](int threadId) {
            const std::string typeId = SYS_HAP_BUNDLE_NAME + std::to_string(threadId);
            if (op) {
                std::vector<TypeDescriptorCfg> customTypeCfgs(1);
                customTypeCfgs[0].typeId = typeId;
                customTypeCfgs[0].belongingToTypes = {"general.image"};
                UtdClient::GetInstance().RegisterTypeDescriptors(customTypeCfgs);
                LOG_INFO(UDMF_CLIENT, "Thread %{public}d Register done", threadId);
            } else {
                UtdClient::GetInstance().UnregisterTypeDescriptors({typeId});
                LOG_INFO(UDMF_CLIENT, "Thread %{public}d Unregister done", threadId);
            }
        };
        std::vector<std::thread> threads;
        for (int j = 1; j <= numThreads; ++j) {
            threads.emplace_back(worker, j);
        }
        for (auto &t : threads) {
            t.join();
        }

        auto dynamicTypeCfgs = CustomUtdStore::GetInstance().GetDynamicUtd(false, USERID);
        if (op) {
            EXPECT_EQ(dynamicTypeCfgs.size(), numThreads + prevSize);
        } else {
            EXPECT_EQ(dynamicTypeCfgs.size(), prevSize);
        }
        for (const auto &cfg : dynamicTypeCfgs) {
            if (std::find(prevDynamicTypeCfgs.begin(), prevDynamicTypeCfgs.end(), cfg) == prevDynamicTypeCfgs.end()) {
                EXPECT_TRUE(cfg.typeId.find(SYS_HAP_BUNDLE_NAME) != std::string::npos);
                EXPECT_TRUE(cfg.belongingToTypes.size() > 0);
            }
        }
    }
    for (int i = 1; i <= numThreads; ++i) {
        UtdClient::GetInstance().UnregisterTypeDescriptors({SYS_HAP_BUNDLE_NAME + std::to_string(i)});
    }
    auto dynamicTypeCfgs = CustomUtdStore::GetInstance().GetDynamicUtd(false, USERID);
    EXPECT_EQ(dynamicTypeCfgs.size(), prevSize);
    LOG_INFO(UDMF_CLIENT, "MultiThreadUpdate002 done");
};
} // namespace OHOS::Test