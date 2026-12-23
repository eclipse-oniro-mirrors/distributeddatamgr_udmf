/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
#define LOG_TAG "UdmfAsyncClientTest"
#include <gtest/gtest.h>

#include "token_setproc.h"
#include "accesstoken_kit.h"
#include "nativetoken_kit.h"

#include "image.h"
#include "logger.h"
#include "plain_text.h"
#include "udmf.h"
#include "udmf_async_client.h"
#include "udmf_client.h"
#include "udmf_executor.h"
#include "async_task_params.h"
#include "data_params_conversion.h"

using namespace testing::ext;
using namespace OHOS::Security::AccessToken;
using namespace OHOS::UDMF;
using namespace OHOS;

#ifndef UDMF_AUTH_BOUNDARY_TEST
namespace OHOS::Test {
static constexpr int USER_ID = 100;
static constexpr int END_INTERVAL = 2;
class UdmfAsyncClientTest : public testing::Test {
public:
    Status SetDataTest(std::string key, ProgressIndicator progressIndicator);

    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
    void SetNativeToken(const std::string &processName);
    void AddPrivilege(QueryOption &option);
    void SetHapToken();

    static void AllocHapToken();
};

void UdmfAsyncClientTest::SetUpTestCase()
{
    AllocHapToken();
}

void UdmfAsyncClientTest::TearDownTestCase()
{
    std::this_thread::sleep_for(std::chrono::seconds(END_INTERVAL));
    std::vector<UnifiedData> unifiedDataSet;
    QueryOption query = {
        .intention = UDMF::UD_INTENTION_DATA_HUB
    };
    auto status = UdmfClient::GetInstance().DeleteData(query, unifiedDataSet);
    EXPECT_EQ(E_OK, status);
    auto tokenId = AccessTokenKit::GetHapTokenID(USER_ID, "ohos.test.asyncdemo", 0);
    AccessTokenKit::DeleteToken(tokenId);
}

void UdmfAsyncClientTest::SetUp() {}

void UdmfAsyncClientTest::TearDown() {}


void UdmfAsyncClientTest::AllocHapToken()
{
    HapInfoParams info = {
        .userID = USER_ID,
        .bundleName = "ohos.test.asyncdemo",
        .instIndex = 0,
        .isSystemApp = false,
        .appIDDesc = "ohos.test.asyncdemo"
    };
    HapPolicyParams policy = {
        .apl = APL_SYSTEM_BASIC,
        .domain = "test.domain",
        .permList = {
            {
                .permissionName = "ohos.permission.MANAGE_UDMF_APP_SHARE_OPTION",
                .bundleName = "ohos.test.asyncdemo",
                .grantMode = 1,
                .availableLevel = APL_SYSTEM_BASIC,
                .label = "label",
                .labelId = 1,
                .description = "test2",
                .descriptionId = 1
            }
        },
        .permStateList = {
            {
                .permissionName = "ohos.permission.MANAGE_UDMF_APP_SHARE_OPTION",
                .isGeneral = true,
                .resDeviceID = { "local" },
                .grantStatus = { PermissionState::PERMISSION_GRANTED },
                .grantFlags = { 1 }
            }
        }
    };
    auto tokenID = AccessTokenKit::AllocHapToken(info, policy);
    SetSelfTokenID(tokenID.tokenIDEx);
}

void UdmfAsyncClientTest::SetNativeToken(const std::string &processName)
{
    auto tokenId = AccessTokenKit::GetNativeTokenId(processName);
    SetSelfTokenID(tokenId);
}

void UdmfAsyncClientTest::AddPrivilege(QueryOption &option)
{
    Privilege privilege;
    privilege.tokenId = AccessTokenKit::GetHapTokenID(USER_ID, "ohos.test.asyncdemo", 0);
    LOG_INFO(UDMF_TEST, "AddPrivilege token is %{public}d.", privilege.tokenId);
    privilege.readPermission = "readPermission";
    privilege.writePermission = "writePermission";
    SetNativeToken("msdp");
    auto status = UdmfClient::GetInstance().AddPrivilege(option, privilege);
    ASSERT_EQ(status, E_OK);
}

void UdmfAsyncClientTest::SetHapToken()
{
    auto tokenId = AccessTokenKit::GetHapTokenID(USER_ID, "ohos.test.asyncdemo", 0);
    SetSelfTokenID(tokenId);
}

/* *
 * @tc.name: StartAsyncDataRetrieval001
 * @tc.desc: Test get data success.
 * @tc.type: FUNC
 */
HWTEST_F(UdmfAsyncClientTest, StartAsyncDataRetrieval001, TestSize.Level1)
{
    LOG_INFO(UDMF_TEST, "StartAsyncDataRetrieval001 begin.");

    CustomOption customOption = {
        .intention = UDMF::UD_INTENTION_DRAG
    };
    UnifiedData data;
    auto obj = std::make_shared<Object>();
    auto plainText = std::make_shared<PlainText>(UDType::PLAIN_TEXT, obj);
    plainText->SetContent("content1");
    data.AddRecord(plainText);
    std::string key;
    auto status = UdmfClient::GetInstance().SetData(customOption, data, key);
    ASSERT_EQ(E_OK, status);

    GetDataParams params;
    QueryOption query = {
        .intention = UD_INTENTION_DRAG,
        .key = key
    };
    auto callback = [this](ProgressInfo progress, std::shared_ptr<UnifiedData> data) {
        LOG_INFO(UDMF_TEST, "Callback begin status=%{public}d, progress=%{public}d, name=%{public}s.",
            progress.progressStatus, progress.progress, progress.srcDevName.c_str());
        if (data == nullptr) {
            ASSERT_TRUE(progress.progress != 0);
            return;
        }
        ASSERT_EQ(1, data->GetRecords().size());
        LOG_INFO(UDMF_TEST, "StartAsyncDataRetrieval001 callback end.");
    };
    params.query = query;
    params.progressIndicator = ProgressIndicator::NONE;
    params.progressListener = callback;
    status = UdmfAsyncClient::GetInstance().StartAsyncDataRetrieval(params);
    ASSERT_EQ(E_OK, status);
    LOG_INFO(UDMF_TEST, "StartAsyncDataRetrieval001 end.");
}

/* *
 * @tc.name: StartAsyncDataRetrieval002
 * @tc.desc: Test CAPI get data success.
 * @tc.type: FUNC
 */
HWTEST_F(UdmfAsyncClientTest, StartAsyncDataRetrieval002, TestSize.Level1)
{
    LOG_INFO(UDMF_TEST, "StartAsyncDataRetrieval002 begin.");

    CustomOption customOption = {
        .intention = UDMF::UD_INTENTION_DRAG
    };
    UnifiedData data;
    auto obj = std::make_shared<Object>();
    auto plainText = std::make_shared<PlainText>(UDType::PLAIN_TEXT, obj);
    plainText->SetContent("content1");
    data.AddRecord(plainText);
    std::string key;
    auto status = UdmfClient::GetInstance().SetData(customOption, data, key);
    ASSERT_EQ(E_OK, status);

    OH_UdmfGetDataParams param;
    OH_UdmfGetDataParams_SetProgressIndicator(&param, Udmf_ProgressIndicator::UDMF_DEFAULT);
    OH_UdmfGetDataParams_SetDestUri(&param, "/test/demo");
    OH_UdmfGetDataParams_SetFileConflictOptions(&param, Udmf_FileConflictOptions::UDMF_SKIP);
    OH_Udmf_DataProgressListener dataProgressListener = [](OH_Udmf_ProgressInfo *progressInfo, OH_UdmfData *data) {
        auto progress = OH_UdmfProgressInfo_GetProgress(progressInfo);
        auto status = OH_UdmfProgressInfo_GetStatus(progressInfo);
        LOG_INFO(UDMF_TEST, "Callback begin status=%{public}d, progress=%{public}d.", status, progress);
        if (data == nullptr) {
            ASSERT_TRUE(progress != 0);
            return;
        }
        unsigned int count = 0;
        OH_UdmfData_GetRecords(data, &count);
        ASSERT_EQ(1, count);
        LOG_INFO(UDMF_TEST, "StartAsyncDataRetrieval002 callback end.");
    };
    OH_UdmfGetDataParams_SetDataProgressListener(&param, dataProgressListener);
    QueryOption query = {
        .intention = UD_INTENTION_DRAG,
        .key = key
    };
    GetDataParams dataParams;
    status = DataParamsConversion::GetInnerDataParams(param, query, dataParams);
    ASSERT_EQ(E_OK, status);
    status = UdmfAsyncClient::GetInstance().StartAsyncDataRetrieval(dataParams);
    ASSERT_EQ(E_OK, status);
    LOG_INFO(UDMF_TEST, "StartAsyncDataRetrieval002 end.");
}

/* *
 * @tc.name: StartAsyncDataRetrieval003
 * @tc.desc: Test get cache data success.
 * @tc.type: FUNC
 */
HWTEST_F(UdmfAsyncClientTest, StartAsyncDataRetrieval003, TestSize.Level1)
{
    LOG_INFO(UDMF_TEST, "StartAsyncDataRetrieval003 begin.");
    auto status = UdmfClient::GetInstance().SetAppShareOption("drag", ShareOptions::IN_APP);
    ASSERT_EQ(E_OK, status);

    CustomOption customOption = {
        .intention = UDMF::UD_INTENTION_DRAG
    };
    UnifiedData data;
    auto obj = std::make_shared<Object>();
    auto plainText = std::make_shared<PlainText>(UDType::PLAIN_TEXT, obj);
    plainText->SetContent("content1");
    data.AddRecord(plainText);
    std::string key;
    status = UdmfClient::GetInstance().SetData(customOption, data, key);
    ASSERT_EQ(E_OK, status);

    GetDataParams params;
    QueryOption query = {
        .intention = UD_INTENTION_DRAG,
        .key = key
    };
    auto callback = [this](ProgressInfo progress, std::shared_ptr<UnifiedData> data) {
        LOG_INFO(UDMF_TEST, "Callback begin status=%{public}d, progress=%{public}d, name=%{public}s.",
            progress.progressStatus, progress.progress, progress.srcDevName.c_str());
        if (data == nullptr) {
            ASSERT_TRUE(progress.progress != 0);
            return;
        }
        ASSERT_EQ(1, data->GetRecords().size());
        LOG_INFO(UDMF_TEST, "StartAsyncDataRetrieval003 callback end.");
    };
    params.query = query;
    params.progressIndicator = ProgressIndicator::DEFAULT;
    params.progressListener = callback;
    status = UdmfAsyncClient::GetInstance().StartAsyncDataRetrieval(params);
    ASSERT_EQ(E_OK, status);

    status = UdmfClient::GetInstance().RemoveAppShareOption("drag");
    ASSERT_EQ(E_OK, status);
    LOG_INFO(UDMF_TEST, "StartAsyncDataRetrieval003 end.");
}

/* *
 * @tc.name: StartAsyncDataRetrieval004
 * @tc.desc: Test get data cost 1s.
 * @tc.type: FUNC
 */
HWTEST_F(UdmfAsyncClientTest, StartAsyncDataRetrieval004, TestSize.Level1)
{
    LOG_INFO(UDMF_TEST, "StartAsyncDataRetrieval004 begin.");

    CustomOption customOption = {
        .intention = UDMF::UD_INTENTION_DRAG
    };
    UnifiedData data;
    auto obj = std::make_shared<Object>();
    auto plainText = std::make_shared<PlainText>(UDType::PLAIN_TEXT, obj);
    plainText->SetContent("content1");
    data.AddRecord(plainText);
    std::string key;
    auto status = UdmfClient::GetInstance().SetData(customOption, data, key);
    ASSERT_EQ(E_OK, status);

    GetDataParams params;
    QueryOption query = {
        .intention = UD_INTENTION_DRAG,
        .key = key
    };
    auto callback = [this](ProgressInfo progress, std::shared_ptr<UnifiedData> data) {
        LOG_INFO(UDMF_TEST, "Callback begin status=%{public}d, progress=%{public}d, name=%{public}s.",
            progress.progressStatus, progress.progress, progress.srcDevName.c_str());
        if (data == nullptr) {
            ASSERT_TRUE(progress.progress != 0);
            return;
        }
        ASSERT_EQ(1, data->GetRecords().size());
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
        LOG_INFO(UDMF_TEST, "StartAsyncDataRetrieval003 callback end.");
    };
    params.query = query;
    params.progressIndicator = ProgressIndicator::NONE;
    params.progressListener = callback;
    status = UdmfAsyncClient::GetInstance().StartAsyncDataRetrieval(params);
    std::this_thread::sleep_for(std::chrono::milliseconds(500));
    ASSERT_EQ(E_OK, status);

    LOG_INFO(UDMF_TEST, "StartAsyncDataRetrieval004 end.");
}

/* *
 * @tc.name: StartAsyncDataRetrieval005
 * @tc.desc: Test get no data.
 * @tc.type: FUNC
 */
HWTEST_F(UdmfAsyncClientTest, StartAsyncDataRetrieval005, TestSize.Level1)
{
    LOG_INFO(UDMF_TEST, "StartAsyncDataRetrieval005 begin.");

    GetDataParams params;
    QueryOption query = {
        .intention = UD_INTENTION_DRAG,
        .key = "udmf://drag/com.demo/NotFoundData"
    };
    auto callback = [this](ProgressInfo progress, std::shared_ptr<UnifiedData> data) {
        LOG_INFO(UDMF_TEST, "Callback begin status=%{public}d, progress=%{public}d, name=%{public}s.",
            progress.progressStatus, progress.progress, progress.srcDevName.c_str());
        if (progress.progressStatus == 4) {
            LOG_INFO(UDMF_TEST, "StartAsyncDataRetrieval005 demo1 callback end.");
            return;
        }
    };
    params.query = query;
    params.progressIndicator = ProgressIndicator::NONE;
    params.progressListener = callback;
    auto status = UdmfAsyncClient::GetInstance().StartAsyncDataRetrieval(params);
    ASSERT_EQ(E_OK, status);
    LOG_INFO(UDMF_TEST, "StartAsyncDataRetrieval005 end.");
}

/* *
 * @tc.name: StartAsyncDataRetrieval006
 * @tc.desc: Test invalid key.
 * @tc.type: FUNC
 */
HWTEST_F(UdmfAsyncClientTest, StartAsyncDataRetrieval006, TestSize.Level1)
{
    LOG_INFO(UDMF_TEST, "StartAsyncDataRetrieval006 begin.");

    GetDataParams params;
    QueryOption query = {
        .intention = UD_INTENTION_DRAG,
        .key = "InvalidKey"
    };
    auto callback = [this](ProgressInfo progress, std::shared_ptr<UnifiedData> data) {
        LOG_INFO(UDMF_TEST, "Callback begin status=%{public}d, progress=%{public}d, name=%{public}s.",
            progress.progressStatus, progress.progress, progress.srcDevName.c_str());
        if (progress.progressStatus == 3) {
            LOG_INFO(UDMF_TEST, "StartAsyncDataRetrieval006 demo2 callback end.");
            return;
        }
    };
    params.query = query;
    params.progressIndicator = ProgressIndicator::DEFAULT;
    params.progressListener = callback;
    auto status = UdmfAsyncClient::GetInstance().StartAsyncDataRetrieval(params);
    ASSERT_EQ(E_OK, status);
    LOG_INFO(UDMF_TEST, "StartAsyncDataRetrieval006 end.");
}

Status UdmfAsyncClientTest::SetDataTest(std::string key, ProgressIndicator progressIndicator)
{
    GetDataParams params;
    QueryOption query = {
        .intention = UD_INTENTION_DRAG,
        .key = key
    };
    auto callback = [this](ProgressInfo progress, std::shared_ptr<UnifiedData> data) {
        LOG_INFO(UDMF_TEST, "Callback begin status=%{public}d, progress=%{public}d, name=%{public}s.",
            progress.progressStatus, progress.progress, progress.srcDevName.c_str());
        if (data == nullptr) {
            ASSERT_TRUE(progress.progress != 0);
            return;
        }
    };
    params.query = query;
    params.progressIndicator = progressIndicator;
    params.progressListener = callback;
    return UdmfAsyncClient::GetInstance().StartAsyncDataRetrieval(params);
}

/* *
 * @tc.name: StartAsyncDataRetrieval007
 * @tc.desc: Test multithreading different key.
 * @tc.type: FUNC
 */
HWTEST_F(UdmfAsyncClientTest, StartAsyncDataRetrieval007, TestSize.Level1)
{
    LOG_INFO(UDMF_TEST, "StartAsyncDataRetrieval007 begin.");

    CustomOption customOption = {
        .intention = UDMF::UD_INTENTION_DRAG
    };
    UnifiedData data;
    auto obj = std::make_shared<Object>();
    auto plainText = std::make_shared<PlainText>(UDType::PLAIN_TEXT, obj);
    plainText->SetContent("content1");
    data.AddRecord(plainText);
    std::string key1;
    auto status = UdmfClient::GetInstance().SetData(customOption, data, key1);
    ASSERT_EQ(E_OK, status);

    std::string key2;
    customOption = {
        .intention = UDMF::UD_INTENTION_DRAG
    };
    plainText = std::make_shared<PlainText>(UDType::PLAIN_TEXT, obj);
    plainText->SetContent("content1");
    data.AddRecord(plainText);
    status = UdmfClient::GetInstance().SetData(customOption, data, key2);
    ASSERT_EQ(E_OK, status);

    std::string key3;
    customOption = {
        .intention = UDMF::UD_INTENTION_DRAG
    };
    plainText = std::make_shared<PlainText>(UDType::PLAIN_TEXT, obj);
    plainText->SetContent("content1");
    data.AddRecord(plainText);
    status = UdmfClient::GetInstance().SetData(customOption, data, key3);
    ASSERT_EQ(E_OK, status);

    std::thread t1([&]() {
        auto status = SetDataTest(key1, ProgressIndicator::DEFAULT);
        ASSERT_EQ(E_OK, status);
    });
    EXPECT_NO_FATAL_FAILURE(t1.join());
    std::thread t2([&]() {
        auto status = SetDataTest(key2, ProgressIndicator::NONE);
        ASSERT_EQ(E_OK, status);
    });
    EXPECT_NO_FATAL_FAILURE(t2.join());
    std::thread t3([&]() {
        auto status = SetDataTest(key3, ProgressIndicator::DEFAULT);
        ASSERT_EQ(E_OK, status);
    });
    EXPECT_NO_FATAL_FAILURE(t3.join());
    LOG_INFO(UDMF_TEST, "StartAsyncDataRetrieval007 end.");
}

/* *
 * @tc.name: StartAsyncDataRetrieval008
 * @tc.desc: Test multithreading same key.
 * @tc.type: FUNC
 */
HWTEST_F(UdmfAsyncClientTest, StartAsyncDataRetrieval008, TestSize.Level1)
{
    LOG_INFO(UDMF_TEST, "StartAsyncDataRetrieval008 begin.");

    CustomOption customOption = {
        .intention = UDMF::UD_INTENTION_DRAG
    };
    UnifiedData data;
    auto obj = std::make_shared<Object>();
    auto plainText = std::make_shared<PlainText>(UDType::PLAIN_TEXT, obj);
    plainText->SetContent("content1");
    data.AddRecord(plainText);
    std::string key1;
    auto status = UdmfClient::GetInstance().SetData(customOption, data, key1);
    ASSERT_EQ(E_OK, status);

    std::thread t1([&]() {
        auto status = SetDataTest(key1, ProgressIndicator::DEFAULT);
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
        ASSERT_EQ(E_OK, status);
    });
    EXPECT_NO_FATAL_FAILURE(t1.join());
    std::thread t2([&]() {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
        auto status = SetDataTest(key1, ProgressIndicator::NONE);
        ASSERT_EQ(E_IDEMPOTENT_ERROR, status);
    });
    EXPECT_NO_FATAL_FAILURE(t2.join());
    std::thread t3([&]() {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
        auto status = SetDataTest(key1, ProgressIndicator::DEFAULT);
        ASSERT_EQ(E_IDEMPOTENT_ERROR, status);
    });
    EXPECT_NO_FATAL_FAILURE(t3.join());
    LOG_INFO(UDMF_TEST, "StartAsyncDataRetrieval008 end.");
}

/* *
 * @tc.name: StartAsyncDataRetrieval009
 * @tc.desc: Test Get File type.
 * @tc.type: FUNC
 */
HWTEST_F(UdmfAsyncClientTest, StartAsyncDataRetrieval009, TestSize.Level1)
{
    LOG_INFO(UDMF_TEST, "StartAsyncDataRetrieval009 begin.");

    CustomOption customOption = {
        .intention = UDMF::UD_INTENTION_DRAG
    };
    UnifiedData data;
    auto obj = std::make_shared<Object>();
    auto file = std::make_shared<Image>(UDType::IMAGE, obj);
    file->SetUri("uri");
    file->SetRemoteUri("remoteUri");
    data.AddRecord(file);
    std::string key;
    auto status = UdmfClient::GetInstance().SetData(customOption, data, key);
    ASSERT_EQ(E_OK, status);

    GetDataParams params;
    QueryOption query = {
        .intention = UD_INTENTION_DRAG,
        .key = key
    };
    auto callback = [this](ProgressInfo progress, std::shared_ptr<UnifiedData> data) {
        LOG_INFO(UDMF_TEST, "Callback begin status=%{public}d, progress=%{public}d, name=%{public}s.",
            progress.progressStatus, progress.progress, progress.srcDevName.c_str());
        if (data == nullptr) {
            ASSERT_TRUE(progress.progress != 0);
            return;
        }
        ASSERT_EQ(1, data->GetRecords().size());
        LOG_INFO(UDMF_TEST, "StartAsyncDataRetrieval009 callback end.");
    };
    params.query = query;
    params.progressIndicator = ProgressIndicator::DEFAULT;
    params.progressListener = callback;
    status = UdmfAsyncClient::GetInstance().StartAsyncDataRetrieval(params);
    ASSERT_EQ(E_OK, status);
    LOG_INFO(UDMF_TEST, "StartAsyncDataRetrieval009 end.");
}

/* *
 * @tc.name: StartAsyncDataRetrieval010
 * @tc.desc: Test Invalid params.
 * @tc.type: FUNC
 */
HWTEST_F(UdmfAsyncClientTest, StartAsyncDataRetrieval010, TestSize.Level1)
{
    LOG_INFO(UDMF_TEST, "StartAsyncDataRetrieval010 begin.");

    GetDataParams params;
    QueryOption query = {
        .intention = UDMF::UD_INTENTION_DRAG
    };
    params.query = query;
    params.progressIndicator = ProgressIndicator::DEFAULT;
    auto callback = [this](ProgressInfo progress, std::shared_ptr<UnifiedData> data) {};
    params.progressListener = callback;
    auto status = UdmfAsyncClient::GetInstance().StartAsyncDataRetrieval(params);
    ASSERT_EQ(E_INVALID_PARAMETERS, status);

    query = {
        .intention = UDMF::UD_INTENTION_DATA_HUB,
        .key = "udmf://a/b/c"
    };
    params.query = query;
    params.progressIndicator = ProgressIndicator::DEFAULT;
    params.progressListener = callback;
    status = UdmfAsyncClient::GetInstance().StartAsyncDataRetrieval(params);
    ASSERT_EQ(E_INVALID_PARAMETERS, status);

    query = {
        .intention = UDMF::UD_INTENTION_DRAG,
        .key = "udmf://a/b/c"
    };
    params.query = query;
    params.progressIndicator = ProgressIndicator::DEFAULT;
    params.progressListener = nullptr;
    status = UdmfAsyncClient::GetInstance().StartAsyncDataRetrieval(params);
    ASSERT_EQ(E_INVALID_PARAMETERS, status);
    LOG_INFO(UDMF_TEST, "StartAsyncDataRetrieval010 end.");
}

/**
 * @tc.name: Cancel001
 * @tc.desc: Test Normal Cancel
 * @tc.type: FUNC
 */
HWTEST_F(UdmfAsyncClientTest, Cancel001, TestSize.Level1)
{
    LOG_INFO(UDMF_TEST, "Cancel001 begin.");
    CustomOption customOption = {
        .intention = UDMF::UD_INTENTION_DRAG
    };
    UnifiedData data;
    auto obj = std::make_shared<Object>();
    auto file = std::make_shared<Image>(UDType::IMAGE, obj);
    file->SetUri("uri");
    file->SetRemoteUri("remoteUri");
    data.AddRecord(file);
    std::string key;
    auto status = UdmfClient::GetInstance().SetData(customOption, data, key);
    ASSERT_EQ(E_OK, status);

    GetDataParams params;
    QueryOption query = {
        .intention = UD_INTENTION_DRAG,
        .key = key
    };
    auto callback = [this](ProgressInfo progress, std::shared_ptr<UnifiedData> data) {
        LOG_INFO(UDMF_TEST, "Callback begin status=%{public}d, progress=%{public}d, name=%{public}s.",
            progress.progressStatus, progress.progress, progress.srcDevName.c_str());
        if (data == nullptr) {
            ASSERT_TRUE(progress.progress != 0);
            return;
        }
        ASSERT_EQ(1, data->GetRecords().size());
        LOG_INFO(UDMF_TEST, "StartAsyncDataRetrieval009 callback end.");
    };
    params.query = query;
    params.progressIndicator = ProgressIndicator::DEFAULT;
    params.progressListener = callback;
    status = UdmfAsyncClient::GetInstance().StartAsyncDataRetrieval(params);
    ASSERT_EQ(E_OK, status);
    std::string businessUdKey = "udmf://a/b/c";
    status = UdmfAsyncClient::GetInstance().Cancel(params.query.key);
    ASSERT_EQ(E_OK, status);

    LOG_INFO(UDMF_TEST, "Cancel001 end.");
}

/**
 * @tc.name: Cancel002
 * @tc.desc: Test Invalid params.
 * @tc.type: FUNC
 */
HWTEST_F(UdmfAsyncClientTest, Cancel002, TestSize.Level1)
{
    LOG_INFO(UDMF_TEST, "Cancel002 begin.");
    CustomOption customOption = {
        .intention = UDMF::UD_INTENTION_DRAG
    };
    UnifiedData data;
    auto obj = std::make_shared<Object>();
    auto file = std::make_shared<Image>(UDType::IMAGE, obj);
    file->SetUri("uri");
    file->SetRemoteUri("remoteUri");
    data.AddRecord(file);
    std::string key;
    auto status = UdmfClient::GetInstance().SetData(customOption, data, key);
    ASSERT_EQ(E_OK, status);

    GetDataParams params;
    QueryOption query = {
        .intention = UD_INTENTION_DRAG,
        .key = key
    };
    auto callback = [this](ProgressInfo progress, std::shared_ptr<UnifiedData> data) {
        LOG_INFO(UDMF_TEST, "Callback begin status=%{public}d, progress=%{public}d, name=%{public}s.",
            progress.progressStatus, progress.progress, progress.srcDevName.c_str());
        if (data == nullptr) {
            ASSERT_TRUE(progress.progress != 0);
            return;
        }
        ASSERT_EQ(1, data->GetRecords().size());
        LOG_INFO(UDMF_TEST, "Cancel002 callback end.");
    };
    params.query = query;
    params.progressIndicator = ProgressIndicator::DEFAULT;
    params.progressListener = callback;
    status = UdmfAsyncClient::GetInstance().StartAsyncDataRetrieval(params);
    ASSERT_EQ(E_OK, status);
    std::string businessUdKey = "udmf";
    status = UdmfAsyncClient::GetInstance().Cancel(businessUdKey);
    ASSERT_EQ(E_ERROR, status);

    LOG_INFO(UDMF_TEST, "Cancel002 end.");
}

/* *
 * @tc.name: CancelOnSingleTask001
 * @tc.desc: Test one data
 * @tc.type: FUNC
 */
HWTEST_F(UdmfAsyncClientTest, CancelOnSingleTask001, TestSize.Level1)
{
    LOG_INFO(UDMF_TEST, "CancelOnSingleTask001 begin.");
    CustomOption customOption = {
        .intention = UDMF::UD_INTENTION_DRAG
    };
    UnifiedData data;
    auto obj = std::make_shared<Object>();
    auto file = std::make_shared<Image>(UDType::IMAGE, obj);
    file->SetUri("uri");
    file->SetRemoteUri("remoteUri");
    data.AddRecord(file);
    std::string key;
    auto status = UdmfClient::GetInstance().SetData(customOption, data, key);
    ASSERT_EQ(E_OK, status);

    GetDataParams params;
    QueryOption query = {
        .intention = UD_INTENTION_DRAG,
        .key = key
    };
    auto callback = [this](ProgressInfo progress, std::shared_ptr<UnifiedData> data) {
        LOG_INFO(UDMF_TEST, "Callback begin status=%{public}d, progress=%{public}d, name=%{public}s.",
            progress.progressStatus, progress.progress, progress.srcDevName.c_str());
        if (data == nullptr) {
            ASSERT_TRUE(progress.progress != 0);
            return;
        }
        ASSERT_EQ(1, data->GetRecords().size());
        LOG_INFO(UDMF_TEST, "CancelOnSingleTask001 callback end.");
    };
    params.query = query;
    params.progressIndicator = ProgressIndicator::DEFAULT;
    params.progressListener = callback;
    status = UdmfAsyncClient::GetInstance().StartAsyncDataRetrieval(params);
    ASSERT_EQ(E_OK, status);
    status = UdmfAsyncClient::GetInstance().CancelOnSingleTask();
    ASSERT_EQ(E_ERROR, status);

    LOG_INFO(UDMF_TEST, "CancelOnSingleTask001 end.");
}

/* *
 * @tc.name: CancelOnSingleTask002
 * @tc.desc: Test no data
 * @tc.type: FUNC
 */
HWTEST_F(UdmfAsyncClientTest, CancelOnSingleTask002, TestSize.Level1)
{
    LOG_INFO(UDMF_TEST, "CancelOnSingleTask002 begin.");
    auto status = UdmfAsyncClient::GetInstance().CancelOnSingleTask();
    ASSERT_EQ(E_ERROR, status);

    LOG_INFO(UDMF_TEST, "CancelOnSingleTask002 end.");
}

/* *
 * @tc.name: CancelOnSingleTask003
 * @tc.desc: Test two data
 * @tc.type: FUNC
 */
HWTEST_F(UdmfAsyncClientTest, CancelOnSingleTask003, TestSize.Level1)
{
    LOG_INFO(UDMF_TEST, "CancelOnSingleTask003 begin.");
    CustomOption customOption = {
        .intention = UDMF::UD_INTENTION_DRAG
    };
    UnifiedData data;
    auto obj = std::make_shared<Object>();
    auto file = std::make_shared<Image>(UDType::IMAGE, obj);
    file->SetUri("uri");
    file->SetRemoteUri("remoteUri");
    data.AddRecord(file);
    std::string key;
    auto status = UdmfClient::GetInstance().SetData(customOption, data, key);
    ASSERT_EQ(E_OK, status);

    GetDataParams params;
    QueryOption query = {
        .intention = UD_INTENTION_DRAG,
        .key = key
    };
    auto callback = [this](ProgressInfo progress, std::shared_ptr<UnifiedData> data) {
        LOG_INFO(UDMF_TEST, "Callback begin status=%{public}d, progress=%{public}d, name=%{public}s.",
            progress.progressStatus, progress.progress, progress.srcDevName.c_str());
        if (data == nullptr) {
            ASSERT_TRUE(progress.progress != 0);
            return;
        }
        ASSERT_EQ(1, data->GetRecords().size());
        LOG_INFO(UDMF_TEST, "CancelOnSingleTask001 callback end.");
    };
    params.query = query;
    params.progressIndicator = ProgressIndicator::DEFAULT;
    params.progressListener = callback;
    status = UdmfAsyncClient::GetInstance().StartAsyncDataRetrieval(params);
    ASSERT_EQ(E_OK, status);
    query = {
        .intention = UD_INTENTION_DRAG,
        .key = "key"
    };
    params.query = query;
    status = UdmfAsyncClient::GetInstance().StartAsyncDataRetrieval(params);
    ASSERT_EQ(E_OK, status);
    status = UdmfAsyncClient::GetInstance().CancelOnSingleTask();
    ASSERT_EQ(E_ERROR, status);

    LOG_INFO(UDMF_TEST, "CancelOnSingleTask003 end.");
}

/* *
 * @tc.name: UpdateOnSameProgressAfterInterval001
 * @tc.desc: Refresh the timestamp when the same progress is reported after the interval.
 * @tc.type: FUNC
 */
HWTEST_F(UdmfAsyncClientTest, UpdateOnSameProgressAfterInterval001, TestSize.Level1)
{
    auto &client = UdmfAsyncClient::GetInstance();
    GetDataParams params {};
    params.progressIndicator = ProgressIndicator::DEFAULT;
    params.query.key = "udmf://a/b/c";
    params.progressListener = [](auto, auto) {};
    auto request = std::make_shared<UdmfAsyncClient::Request>(params);
    ASSERT_EQ(client.WriteProgress(request->processKey, 0), E_OK);
    {
        std::lock_guard<std::mutex> lock(client.mutex_);
        request->state = UdmfAsyncClient::State::RUNNING;
        ASSERT_TRUE(client.requests_.emplace(params.query.key, request).second);
    }
    auto readTimestamp = [&]() -> std::string {
        std::vector<UnifiedData> data;
        QueryOption query;
        query.key = request->processKey;
        if (UdmfClient::GetInstance().GetBatchData(query, data) != E_OK || data.size() != 1) {
            return {};
        }
        auto record = data[0].GetRecordAt(0);
        if (record == nullptr || record->GetType() != UDType::PLAIN_TEXT) {
            return {};
        }
        return std::static_pointer_cast<PlainText>(record)->GetAbstract();
    };
    client.ReportProgress(request, 20);
    std::this_thread::sleep_for(std::chrono::seconds(1));
    auto first = readTimestamp();
    EXPECT_FALSE(first.empty());
    for (int i = 0; i < 30; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        client.ReportProgress(request, 20);
    }
    EXPECT_GT(readTimestamp(), first);
    EXPECT_EQ(client.Cancel(params.query.key), E_OK);
}

/* *
 * @tc.name: Clear001
 * @tc.desc: Ignore work after a request leaves the registry.
 * @tc.type: FUNC
 */
HWTEST_F(UdmfAsyncClientTest, Clear001, TestSize.Level1)
{
    auto &client = UdmfAsyncClient::GetInstance();
    GetDataParams params {};
    params.query.key = "businessUdKey";
    auto stale = std::make_shared<UdmfAsyncClient::Request>(params);
    EXPECT_EQ(client.Cancel(params.query.key), E_ERROR);
    EXPECT_EQ(client.ClaimResult(params.query.key, stale), nullptr);
    client.ProgressTask(stale, false);
    client.InvokeHapTask(stale);
    client.FinishTask(stale);
    client.GetDataTask(stale);
    EXPECT_EQ(client.Cancel(params.query.key), E_ERROR);
}

/* *
 * @tc.name: GetInnerDataParams001
 * @tc.desc: Abnormal test, empty key
 * @tc.type: FUNC
 */
HWTEST_F(UdmfAsyncClientTest, GetInnerDataParams001, TestSize.Level1)
{
    LOG_INFO(UDMF_TEST, "GetInnerDataParams001 begin.");
    OH_UdmfGetDataParams param;
    OH_UdmfGetDataParams_SetProgressIndicator(&param, Udmf_ProgressIndicator::UDMF_DEFAULT);
    OH_UdmfGetDataParams_SetDestUri(&param, "/test/demo");
    OH_UdmfGetDataParams_SetFileConflictOptions(&param, Udmf_FileConflictOptions::UDMF_SKIP);
    OH_Udmf_DataProgressListener dataProgressListener = [](OH_Udmf_ProgressInfo *progressInfo, OH_UdmfData *data) {
        auto progress = OH_UdmfProgressInfo_GetProgress(progressInfo);
        auto status = OH_UdmfProgressInfo_GetStatus(progressInfo);
        LOG_INFO(UDMF_TEST, "Callback begin status=%{public}d, progress=%{public}d.", status, progress);
        if (data == nullptr) {
            ASSERT_TRUE(progress != 0);
            return;
        }
        unsigned int count = 0;
        OH_UdmfData_GetRecords(data, &count);
        ASSERT_EQ(1, count);
    };
    OH_UdmfGetDataParams_SetDataProgressListener(&param, dataProgressListener);
    
    QueryOption query = {
        .intention = UD_INTENTION_DRAG,
        .key = ""
    };

    GetDataParams dataParams;
    auto status = DataParamsConversion::GetInnerDataParams(param, query, dataParams);
    ASSERT_EQ(status, E_INVALID_PARAMETERS);
    LOG_INFO(UDMF_TEST, "GetInnerDataParams001 end.");
}

/* *
 * @tc.name: GetInnerDataParams002
 * @tc.desc: Abnormal test, progressListener is null
 * @tc.type: FUNC
 */
HWTEST_F(UdmfAsyncClientTest, GetInnerDataParams002, TestSize.Level1)
{
    LOG_INFO(UDMF_TEST, "GetInnerDataParams002 begin.");
    OH_UdmfGetDataParams param;
    OH_UdmfGetDataParams_SetProgressIndicator(&param, Udmf_ProgressIndicator::UDMF_DEFAULT);
    OH_UdmfGetDataParams_SetDestUri(&param, "/test/demo");
    OH_UdmfGetDataParams_SetFileConflictOptions(&param, Udmf_FileConflictOptions::UDMF_SKIP);
    QueryOption query = {
        .intention = UD_INTENTION_DRAG,
        .key = "udmf://drag/com.example.test/L]WQ=JezoKgDc8\\Rz`q6koADcGRdKMnf"
    };

    GetDataParams dataParams;
    auto status = DataParamsConversion::GetInnerDataParams(param, query, dataParams);
    ASSERT_EQ(status, E_INVALID_PARAMETERS);
    LOG_INFO(UDMF_TEST, "GetInnerDataParams002 end.");
}

/* *
 * @tc.name: GetInnerDataParams003
 * @tc.desc: Abnormal test, type count exceed limit
 * @tc.type: FUNC
 */
HWTEST_F(UdmfAsyncClientTest, GetInnerDataParams003, TestSize.Level1)
{
    LOG_INFO(UDMF_TEST, "GetInnerDataParams003 begin.");
    OH_UdmfGetDataParams param;
    OH_UdmfGetDataParams_SetProgressIndicator(&param, Udmf_ProgressIndicator::UDMF_DEFAULT);
    OH_UdmfGetDataParams_SetDestUri(&param, "/test/demo");
    OH_UdmfGetDataParams_SetFileConflictOptions(&param, Udmf_FileConflictOptions::UDMF_SKIP);
    OH_Udmf_DataProgressListener dataProgressListener = [](OH_Udmf_ProgressInfo *progressInfo, OH_UdmfData *data) {
        auto progress = OH_UdmfProgressInfo_GetProgress(progressInfo);
        auto status = OH_UdmfProgressInfo_GetStatus(progressInfo);
        LOG_INFO(UDMF_TEST, "Callback begin status=%{public}d, progress=%{public}d.", status, progress);
        if (data == nullptr) {
            ASSERT_TRUE(progress != 0);
            return;
        }
        unsigned int count = 0;
        OH_UdmfData_GetRecords(data, &count);
        ASSERT_EQ(1, count);
    };
    OH_UdmfGetDataParams_SetDataProgressListener(&param, dataProgressListener);

    OH_UdmfDataLoadInfo *info = OH_UdmfDataLoadInfo_Create();
    for (auto i = 0; i < 1000; ++i) {
        OH_UdmfDataLoadInfo_SetType(info, std::to_string(i).c_str());
    }
    OH_UdmfGetDataParams_SetAcceptableInfo(&param, info);
    param.acceptableInfo.typesCount = 1001;
    
    QueryOption query = {
        .intention = UD_INTENTION_DRAG,
        .key = "udmf://drag/com.example.test/L]WQ=JezoKgDc8\\Rz`q6koADcGRdKMnf"
    };

    GetDataParams dataParams;
    auto status = DataParamsConversion::GetInnerDataParams(param, query, dataParams);
    ASSERT_EQ(status, E_INVALID_PARAMETERS);
    LOG_INFO(UDMF_TEST, "GetInnerDataParams003 end.");
}
} // namespace OHOS::Test
#else

#include <atomic>
#include <future>
#include <mutex>

#include "udmf_executor_mock.h"
#include "udmf_notifier_stub.h"
#include "udmf_service_client_mock.h"

namespace OHOS::Test {
class UdmfAsyncAuthBoundaryTest : public testing::Test {
public:
    void SetUp() override
    {
        AuthTaskScheduler::Reset();
        service_ = std::make_shared<testing::NiceMock<UdmfServiceClientMock>>();
        MUdmfServiceClient::udmfServiceClient = service_;
        client_ = std::make_shared<UdmfServiceClient>(nullptr);
        ON_CALL(*service_, GetInstance()).WillByDefault(testing::Return(client_));
        ON_CALL(*service_, ObtainAsynProcess(testing::_)).WillByDefault([](AsyncProcessInfo &info) {
            info.syncStatus = AsyncTaskStatus::ASYNC_SUCCESS;
            return E_OK;
        });
    }
    void TearDown() override
    {
        AuthTaskScheduler::Reset();
        MUdmfServiceClient::udmfServiceClient = nullptr;
    }
    std::shared_ptr<testing::NiceMock<UdmfServiceClientMock>> service_;
    std::shared_ptr<UdmfServiceClient> client_;
};

HWTEST_F(UdmfAsyncAuthBoundaryTest, CancelWhileReading_ReservesKeyUntilReadOrListenerReturns, TestSize.Level1)
{
    auto &client = UdmfAsyncClient::GetInstance();
    for (bool blockListener : { true, false }) {
        GetDataParams params {};
        params.query = { .key = "udmf://drag/com.test.auth/in-flight", .intention = UD_INTENTION_DRAG };
        std::promise<void> entered;
        auto blocked = entered.get_future();
        std::promise<void> resume;
        auto pause = [&entered, release = resume.get_future().share()] {
            entered.set_value();
            release.wait();
        };
        params.progressListener = [blockListener, pause](ProgressInfo info, auto) {
            EXPECT_EQ(info.progress, 10);
            if (blockListener) {
                pause();
            }
        };
        if (blockListener) {
            EXPECT_CALL(*service_, GetDataIfAvailable(testing::_, testing::_, testing::_, testing::_)).Times(0);
        } else {
            EXPECT_CALL(*service_, GetDataIfAvailable(params.query.key, testing::_, testing::_, testing::_))
                .WillOnce(testing::DoAll(testing::InvokeWithoutArgs(pause), testing::Return(E_OK)));
        }
        int clears = 0;
        EXPECT_CALL(*service_, ClearAsynProcessByKey(params.query.key)).WillOnce([&clears](const auto &) {
            ++clears;
            return E_OK;
        });
        ASSERT_EQ(client.StartAsyncDataRetrieval(params), E_OK);
        auto read = std::async(std::launch::async, [] { return AuthTaskScheduler::RunNext(); });
        if (blocked.wait_for(std::chrono::seconds(5)) != std::future_status::ready) {
            resume.set_value();
            FAIL() << "Read did not reach the expected callback";
        }
        EXPECT_EQ(client.Cancel(params.query.key), E_OK);
        AuthTaskScheduler::RunNext();
        EXPECT_EQ(clears, 0);
        auto duplicate = client.StartAsyncDataRetrieval(params);
        resume.set_value();
        EXPECT_TRUE(read.get());
        ASSERT_EQ(duplicate, E_IDEMPOTENT_ERROR);
        EXPECT_EQ(clears, 1);
        EXPECT_FALSE(AuthTaskScheduler::RunNext());
        EXPECT_TRUE(testing::Mock::VerifyAndClearExpectations(service_.get()));
    }
}

HWTEST_F(UdmfAsyncAuthBoundaryTest, FastDefaultRead_ReservesKeyUntilDialogTimer, TestSize.Level1)
{
    auto &client = UdmfAsyncClient::GetInstance();
    GetDataParams params {};
    params.query = { .key = "udmf://drag/com.test.auth/fast", .intention = UD_INTENTION_DRAG };
    params.progressIndicator = ProgressIndicator::DEFAULT;
    std::vector<int32_t> progress;
    params.progressListener = [&](ProgressInfo info, auto) { progress.push_back(info.progress); };
    std::vector<std::string> updates;
    EXPECT_CALL(*service_, SetData(testing::_, testing::_, testing::_, testing::_))
        .WillOnce([](auto &, auto &, auto &, auto &key) {
            EXPECT_TRUE(AuthTaskScheduler::RunLast()); // Data arrives before dialog setup returns.
            key = "progress";
            return E_OK;
        });
    EXPECT_CALL(*service_, UpdateData(testing::_, testing::_)).Times(2).WillRepeatedly([&](const auto &, auto &data) {
        auto records = data.GetRecords();
        if (!records.empty()) {
            updates.push_back(std::static_pointer_cast<PlainText>(records.front())->GetContent());
        }
        return E_OK;
    });
    EXPECT_CALL(*service_, GetDataIfAvailable(params.query.key, testing::_, testing::_, testing::_))
        .WillOnce([](const auto &, const auto &, auto, auto output) {
            output->AddRecord(std::make_shared<PlainText>("fast", ""));
            return E_OK;
        });
    EXPECT_CALL(*service_, ClearAsynProcessByKey(params.query.key)).WillOnce(testing::Return(E_OK));
    ASSERT_EQ(client.StartAsyncDataRetrieval(params), E_OK);
    ASSERT_TRUE(AuthTaskScheduler::RunLast()); // Setup drains both updates.
    EXPECT_EQ(updates, (std::vector<std::string> { "10", "100" }));
    EXPECT_EQ(progress, (std::vector<int32_t> { 10, 100 }));
    ASSERT_EQ(client.StartAsyncDataRetrieval(params), E_IDEMPOTENT_ERROR);
    EXPECT_EQ(client.Cancel(params.query.key), E_OK);
    ASSERT_TRUE(AuthTaskScheduler::RunNext()); // Dialog timer.
    EXPECT_EQ(client.Cancel(params.query.key), E_ERROR);
    EXPECT_FALSE(AuthTaskScheduler::RunNext());
}

HWTEST_F(UdmfAsyncAuthBoundaryTest, CancelQueuedReplacement_DoesNotStartAnotherRead, TestSize.Level1)
{
    auto &client = UdmfAsyncClient::GetInstance();
    GetDataParams params {};
    params.query = { .key = "udmf://drag/com.test.auth/queued", .intention = UD_INTENTION_DRAG };
    params.progressListener = [](auto, auto) {};
    EXPECT_CALL(*service_, GetDataIfAvailable(params.query.key, testing::_, testing::_, testing::_))
        .WillOnce(testing::Return(E_NOT_FOUND));
    EXPECT_CALL(*service_, ClearAsynProcessByKey(params.query.key))
        .WillOnce([&](const auto &) {
            EXPECT_EQ(client.StartAsyncDataRetrieval(params), E_OK);
            EXPECT_EQ(client.Cancel(params.query.key), E_OK);
            EXPECT_FALSE(AuthTaskScheduler::RunNext());
            return E_OK;
        })
        .WillOnce(testing::Return(E_OK));
    ASSERT_EQ(client.StartAsyncDataRetrieval(params), E_OK);
    ASSERT_TRUE(AuthTaskScheduler::RunNext());
    ASSERT_TRUE(AuthTaskScheduler::RunNext());
    ASSERT_TRUE(AuthTaskScheduler::RunNext());
    EXPECT_EQ(client.Cancel(params.query.key), E_ERROR);
    EXPECT_FALSE(AuthTaskScheduler::RunNext());
}

HWTEST_F(UdmfAsyncAuthBoundaryTest, ConcurrentStart_OnlyOneRequestCanOwnTheKey, TestSize.Level1)
{
    auto &client = UdmfAsyncClient::GetInstance();
    GetDataParams params {};
    params.query = { .key = "udmf://drag/com.test.auth/duplicate", .intention = UD_INTENTION_DRAG };
    params.progressIndicator = ProgressIndicator::NONE;
    params.progressListener = [](auto, auto) { ADD_FAILURE() << "Canceled before data retrieval"; };
    std::promise<void> start;
    auto gate = start.get_future().share();
    std::vector<std::future<Status>> results;
    for (int i = 0; i < 8; ++i) {
        results.push_back(std::async(std::launch::async, [&client, &params, gate] {
            gate.wait();
            return client.StartAsyncDataRetrieval(params);
        }));
    }
    start.set_value();
    int started = 0;
    for (auto &result : results) {
        auto status = result.get();
        EXPECT_TRUE(status == E_OK || status == E_IDEMPOTENT_ERROR);
        if (status == E_OK) {
            ++started;
        }
    }
    ASSERT_EQ(started, 1);
    EXPECT_CALL(*service_, ClearAsynProcessByKey(params.query.key)).WillOnce(testing::Return(E_OK));
    EXPECT_EQ(client.Cancel(params.query.key), E_OK);
    ASSERT_TRUE(AuthTaskScheduler::RunLast());
    EXPECT_FALSE(AuthTaskScheduler::RunNext());
}

HWTEST_F(UdmfAsyncAuthBoundaryTest, ListenerCancel_SkipsDatabaseReadAndIgnoresStaleDialog, TestSize.Level1)
{
    auto &client = UdmfAsyncClient::GetInstance();
    GetDataParams params {};
    params.query = { .key = "udmf://drag/com.test.auth/reentrant", .intention = UD_INTENTION_DRAG };
    params.progressIndicator = ProgressIndicator::NONE;
    int notifications = 0;
    params.progressListener = [&](ProgressInfo info, auto) {
        ++notifications;
        EXPECT_EQ(info.progress, 10);
        EXPECT_EQ(client.Cancel(params.query.key), E_OK);
    };
    EXPECT_CALL(*service_, GetDataIfAvailable(testing::_, testing::_, testing::_, testing::_)).Times(0);
    EXPECT_CALL(*service_, ClearAsynProcessByKey(params.query.key)).Times(2).WillRepeatedly(testing::Return(E_OK));
    ASSERT_EQ(client.StartAsyncDataRetrieval(params), E_OK);
    auto first = client.requests_.at(params.query.key);
    ASSERT_TRUE(AuthTaskScheduler::RunNext());
    ASSERT_TRUE(AuthTaskScheduler::RunNext());
    ASSERT_EQ(client.StartAsyncDataRetrieval(params), E_OK);
    EXPECT_EQ(client.CancelSingle(first), E_ERROR);
    ASSERT_TRUE(AuthTaskScheduler::RunNext());
    ASSERT_TRUE(AuthTaskScheduler::RunNext());
    EXPECT_EQ(notifications, 2);
    EXPECT_FALSE(AuthTaskScheduler::RunNext());
}

HWTEST_F(UdmfAsyncAuthBoundaryTest, CancelDuringSync_RemovesScheduledRetry, TestSize.Level1)
{
    auto &client = UdmfAsyncClient::GetInstance();
    GetDataParams params {};
    params.query = { .key = "udmf://drag/com.test.auth/pending-retry", .intention = UD_INTENTION_DRAG };
    params.progressIndicator = ProgressIndicator::NONE;
    params.progressListener = [](auto, auto) { ADD_FAILURE() << "Unexpected listener invocation"; };
    EXPECT_CALL(*service_, ObtainAsynProcess(testing::_)).WillOnce([](AsyncProcessInfo &info) {
        info.syncStatus = AsyncTaskStatus::ASYNC_RUNNING;
        return E_OK;
    });
    EXPECT_CALL(*service_, ClearAsynProcessByKey(params.query.key)).WillOnce(testing::Return(E_OK));
    ASSERT_EQ(client.StartAsyncDataRetrieval(params), E_OK);
    ASSERT_TRUE(AuthTaskScheduler::RunNext());
    EXPECT_EQ(client.CancelOnSingleTask(), E_OK);
    ASSERT_TRUE(AuthTaskScheduler::RunLast());
    EXPECT_FALSE(AuthTaskScheduler::RunNext());
}

HWTEST_F(UdmfAsyncAuthBoundaryTest, DialogUpdate_FinalProgressArrivesDuringIpc, TestSize.Level1)
{
    auto &client = UdmfAsyncClient::GetInstance();
    GetDataParams params {};
    params.query = { .key = "udmf://drag/com.test.auth/dialog", .intention = UD_INTENTION_DRAG };
    params.progressIndicator = ProgressIndicator::DEFAULT;
    std::vector<int32_t> progress;
    params.progressListener = [&](ProgressInfo info, auto) { progress.push_back(info.progress); };
    sptr<IDelayDataCallback> delayed;
    EXPECT_CALL(*service_, GetDataIfAvailable(params.query.key, testing::_, testing::_, testing::_))
        .WillOnce([&](const auto &, const auto &, auto remote, auto) {
            delayed = iface_cast<IDelayDataCallback>(remote);
            return E_OK;
        });
    EXPECT_CALL(*service_, SetData(testing::_, testing::_, testing::_, testing::_))
        .WillOnce([](auto &, auto &, auto &, auto &key) {
            key = "progress";
            return E_OK;
        });
    EXPECT_CALL(*service_, UpdateData(testing::_, testing::_))
        .WillOnce([&](const auto &, auto &) {
            UnifiedData data;
            data.AddRecord(std::make_shared<PlainText>("done", ""));
            delayed->DelayDataCallback(params.query.key, data);
            EXPECT_TRUE(AuthTaskScheduler::RunLast());
            return E_OK;
        })
        .WillOnce(testing::Return(E_OK));
    EXPECT_CALL(*service_, ClearAsynProcessByKey(params.query.key)).WillOnce(testing::Return(E_OK));
    ASSERT_EQ(client.StartAsyncDataRetrieval(params), E_OK);
    ASSERT_TRUE(AuthTaskScheduler::RunLast()); // Set up progress before the read.
    ASSERT_TRUE(AuthTaskScheduler::RunLast());
    ASSERT_NE(delayed, nullptr);
    ASSERT_TRUE(AuthTaskScheduler::RunLast()); // First update gets a result while the IPC is in flight.
    ASSERT_TRUE(AuthTaskScheduler::RunNext()); // Dialog timer releases the key after the final update.
    EXPECT_EQ(progress, (std::vector<int32_t> { 10, 100 }));
    EXPECT_FALSE(AuthTaskScheduler::RunNext());
}

HWTEST_F(UdmfAsyncAuthBoundaryTest, DelayedReads_DoNotOccupyWorkers, TestSize.Level1)
{
    auto &client = UdmfAsyncClient::GetInstance();
    GetDataParams params {};
    params.query.intention = UD_INTENTION_DRAG;
    params.progressIndicator = ProgressIndicator::NONE;
    constexpr int requests = 24;
    std::vector<std::pair<std::string, sptr<IDelayDataCallback>>> delayed;
    int finished = 0;
    params.progressListener = [&](ProgressInfo info, auto) {
        if (info.progress == 100) {
            ++finished;
        }
    };
    EXPECT_CALL(*service_, GetDataIfAvailable(testing::_, testing::_, testing::_, testing::_))
        .Times(requests).WillRepeatedly([&](const auto &key, const auto &, auto remote, auto) {
            delayed.emplace_back(key, iface_cast<IDelayDataCallback>(remote));
            return E_OK;
        });
    EXPECT_CALL(*service_, ClearAsynProcessByKey(testing::_)).Times(requests).WillRepeatedly(testing::Return(E_OK));
    for (int i = 0; i < requests; ++i) {
        params.query.key = "udmf://drag/com.test.auth/pending-" + std::to_string(i);
        ASSERT_EQ(client.StartAsyncDataRetrieval(params), E_OK);
    }
    for (int i = 0; i < requests; ++i) {
        ASSERT_TRUE(AuthTaskScheduler::RunNext());
    }
    ASSERT_EQ(delayed.size(), requests);
    EXPECT_FALSE(AuthTaskScheduler::RunNext());
    UnifiedData data;
    data.AddRecord(std::make_shared<PlainText>("delayed", ""));
    for (auto &[key, callback] : delayed) {
        ASSERT_NE(callback, nullptr);
        callback->DelayDataCallback(key, data);
        callback->DelayDataCallback(key, data);
    }
    for (int i = 0; i < requests * 3; ++i) {
        ASSERT_TRUE(AuthTaskScheduler::RunNext());
    }
    EXPECT_EQ(finished, requests);
    EXPECT_FALSE(AuthTaskScheduler::RunNext());
}

HWTEST_F(UdmfAsyncAuthBoundaryTest, Clear_ReentrantStartWaitsForOldCleanup, TestSize.Level1)
{
    auto &client = UdmfAsyncClient::GetInstance();
    GetDataParams params {};
    params.query = { .key = "udmf://drag/com.test.auth/reuse", .intention = UD_INTENTION_DRAG };
    params.progressIndicator = ProgressIndicator::NONE;
    params.progressListener = [](auto, auto) {};
    EXPECT_CALL(*service_, GetDataIfAvailable(params.query.key, testing::_, testing::_, testing::_))
        .Times(2).WillRepeatedly(testing::Return(E_NOT_FOUND));
    EXPECT_CALL(*service_, ClearAsynProcessByKey(params.query.key))
        .WillOnce([&](const auto &) {
            EXPECT_EQ(client.StartAsyncDataRetrieval(params), E_OK);
            EXPECT_EQ(client.StartAsyncDataRetrieval(params), E_IDEMPOTENT_ERROR);
            EXPECT_FALSE(AuthTaskScheduler::RunNext());
            return E_OK;
        })
        .WillOnce(testing::Return(E_OK));
    ASSERT_EQ(client.StartAsyncDataRetrieval(params), E_OK);
    ASSERT_TRUE(AuthTaskScheduler::RunNext());
    ASSERT_TRUE(AuthTaskScheduler::RunNext());
    ASSERT_TRUE(AuthTaskScheduler::RunNext());
    ASSERT_TRUE(AuthTaskScheduler::RunNext());
    EXPECT_FALSE(AuthTaskScheduler::RunNext());
    EXPECT_EQ(client.Cancel(params.query.key), E_ERROR);
}

HWTEST_F(UdmfAsyncAuthBoundaryTest, Shutdown_RejectsLateCallbacksAndReleasesRequests, TestSize.Level1)
{
    UdmfAsyncClient client;
    GetDataParams params {};
    params.query.key = "pending";
    auto helper = std::make_shared<UdmfAsyncClient::Request>(params);
    client.requests_.emplace(params.query.key, helper);
    client.Shutdown();
    EXPECT_TRUE(helper->canceled.load());
    EXPECT_TRUE(client.requests_.empty());
    client.PushTaskToExecutor([] { ADD_FAILURE() << "Task queued after shutdown"; });
    EXPECT_FALSE(AuthTaskScheduler::RunNext());
    EXPECT_EQ(client.CancelOnSingleTask(), E_ERROR);
}

HWTEST_F(UdmfAsyncAuthBoundaryTest, ServiceUnavailable_CleansUpWithoutExtraCallback, TestSize.Level1)
{
    auto &client = UdmfAsyncClient::GetInstance();
    GetDataParams params {};
    params.query = { .key = "udmf://drag/com.test.auth/unavailable", .intention = UD_INTENTION_DRAG };
    params.progressIndicator = ProgressIndicator::NONE;
    params.progressListener = [](auto, auto) { ADD_FAILURE() << "Unexpected listener invocation"; };
    EXPECT_CALL(*service_, GetInstance()).WillOnce(testing::Return(nullptr)).WillOnce(testing::Return(client_));
    EXPECT_CALL(*service_, ClearAsynProcessByKey(params.query.key)).WillOnce(testing::Return(E_OK));
    ASSERT_EQ(client.StartAsyncDataRetrieval(params), E_OK);
    ASSERT_TRUE(AuthTaskScheduler::RunNext());
    ASSERT_TRUE(AuthTaskScheduler::RunNext());
    EXPECT_EQ(client.Cancel(params.query.key), E_ERROR);
}

HWTEST_F(UdmfAsyncAuthBoundaryTest, ProgressSetupFailure_KeepsRetrievalUntilCompletion, TestSize.Level1)
{
    auto &client = UdmfAsyncClient::GetInstance();
    GetDataParams params {};
    params.query.key = "udmf://drag/com.test.auth/no-dialog";
    params.query.intention = UD_INTENTION_DRAG;
    params.progressIndicator = ProgressIndicator::DEFAULT;
    std::vector<int32_t> progress;
    params.progressListener = [&](ProgressInfo info, auto) { progress.push_back(info.progress); };
    EXPECT_CALL(*service_, SetData(testing::_, testing::_, testing::_, testing::_))
        .WillOnce(testing::Return(E_ERROR));
    EXPECT_CALL(*service_, ClearAsynProcessByKey(params.query.key)).WillOnce(testing::Return(E_OK));
    EXPECT_CALL(*service_, GetDataIfAvailable(params.query.key, testing::_, testing::_, testing::_))
        .WillOnce([](const auto &, const auto &, auto, auto data) {
            data->AddRecord(std::make_shared<PlainText>("text", "abstract"));
            return E_OK;
        });
    ASSERT_EQ(client.StartAsyncDataRetrieval(params), E_OK);
    ASSERT_TRUE(AuthTaskScheduler::RunNext()); // No dialog key yet.
    ASSERT_TRUE(AuthTaskScheduler::RunLast()); // Setup returns without waiting for the data.
    EXPECT_EQ(client.StartAsyncDataRetrieval(params), E_IDEMPOTENT_ERROR);
    ASSERT_TRUE(AuthTaskScheduler::RunNext());
    ASSERT_TRUE(AuthTaskScheduler::RunNext());
    EXPECT_FALSE(AuthTaskScheduler::RunNext());
    EXPECT_EQ(progress, (std::vector<int32_t>{ 10, 100 }));
}

/**
 * @tc.name: StartAsyncDataRetrieval_ClearedDuringSync_NoRetry
 * @tc.desc: Cancel during the sync query and suppress its retry.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(UdmfAsyncAuthBoundaryTest, StartAsyncDataRetrieval_ClearedDuringSync_NoRetry, TestSize.Level1)
{
    auto &client = UdmfAsyncClient::GetInstance();
    GetDataParams params {};
    params.query.key = "udmf://drag/com.test.auth/cancel-sync";
    params.query.intention = UD_INTENTION_DRAG;
    params.progressIndicator = ProgressIndicator::NONE;
    for (auto state : { AsyncTaskStatus::ASYNC_RUNNING, AsyncTaskStatus::ASYNC_SUCCESS }) {
        auto listener = std::make_shared<int>(0);
        std::weak_ptr<int> weak = listener;
        params.progressListener = [listener](auto, auto) { ++*listener; };
        EXPECT_CALL(*service_, ClearAsynProcessByKey(params.query.key)).WillOnce(testing::Return(E_OK));
        EXPECT_CALL(*service_, ObtainAsynProcess(testing::_)).WillOnce([&, state](AsyncProcessInfo &info) {
            info.syncStatus = state;
            EXPECT_EQ(client.Cancel(params.query.key), E_OK);
            EXPECT_TRUE(AuthTaskScheduler::RunNext());
            return E_OK;
        });
        ASSERT_EQ(client.StartAsyncDataRetrieval(params), E_OK);
        params.progressListener = nullptr;
        ASSERT_TRUE(AuthTaskScheduler::RunNext());
        EXPECT_FALSE(AuthTaskScheduler::RunNext());
        EXPECT_EQ(*listener, 0);
        listener.reset();
        EXPECT_TRUE(weak.expired());
    }
}

/**
 * @tc.name:
 * StartAsyncDataRetrieval_EmptyDelayedResult_ReportsNotFoundAndClearsTask
 * @tc.desc: Verify public behavior, failure propagation and observable state.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(UdmfAsyncAuthBoundaryTest, StartAsyncDataRetrieval_EmptyDelayedResult_ReportsNotFoundAndClearsTask,
    TestSize.Level1)
{
    const std::string key = "udmf://drag/com.test.auth/empty-result";
    std::promise<sptr<IRemoteObject>> registered;
    auto notifier = registered.get_future();
    std::promise<void> cleared;
    auto done = cleared.get_future();
    EXPECT_CALL(*service_, GetDataIfAvailable(key, testing::_, testing::_, testing::_))
        .WillOnce([&](const auto &, const auto &, auto callback, auto) {
            registered.set_value(callback);
            return E_OK;
        });
    EXPECT_CALL(*service_, ClearAsynProcessByKey(key)).WillOnce([&](const auto &) {
        cleared.set_value();
        return E_OK;
    });
    std::promise<ProgressInfo> error;
    auto result = error.get_future();
    std::atomic<int> payloads{ 0 };
    GetDataParams params;
    params.query.key = key;
    params.query.intention = UD_INTENTION_DRAG;
    params.progressIndicator = ProgressIndicator::NONE;
    params.progressListener = [&](ProgressInfo progress, auto data) {
        if (data != nullptr) {
            ++payloads;
        }
        if (progress.progress < 0) {
            error.set_value(progress);
        }
    };
    ASSERT_EQ(UdmfAsyncClient::GetInstance().StartAsyncDataRetrieval(params), E_OK);
    ASSERT_TRUE(AuthTaskScheduler::RunNext());
    ASSERT_EQ(notifier.wait_for(std::chrono::seconds(5)), std::future_status::ready);
    auto remote = notifier.get();
    ASSERT_NE(remote, nullptr);
    auto callback = iface_cast<IDelayDataCallback>(remote);
    ASSERT_NE(callback, nullptr);
    callback->DelayDataCallback(key, UnifiedData());
    ASSERT_TRUE(AuthTaskScheduler::RunLast());
    ASSERT_TRUE(AuthTaskScheduler::RunNext());
    ASSERT_EQ(result.wait_for(std::chrono::seconds(5)), std::future_status::ready);
    auto actual = result.get();
    EXPECT_EQ(actual.progress, -1);
    EXPECT_EQ(actual.errorCode, E_NOT_FOUND);
    EXPECT_EQ(actual.progressStatus, ListenerStatus::DATA_NOT_FOUND);
    EXPECT_EQ(payloads.load(), 0);
    ASSERT_EQ(done.wait_for(std::chrono::seconds(5)), std::future_status::ready);
    EXPECT_EQ(UdmfAsyncClient::GetInstance().Cancel(key), E_ERROR);
}
/**
 * @tc.name:
 * StartAsyncDataRetrieval_SynchronousReadFailures_KeepExistingErrorMapping
 * @tc.desc: Verify public behavior, failure propagation and observable state.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(UdmfAsyncAuthBoundaryTest, StartAsyncDataRetrieval_SynchronousReadFailures_KeepExistingErrorMapping,
    TestSize.Level1)
{
    const std::vector<std::pair<Status, ListenerStatus>> failures = { { E_NO_PERMISSION, ListenerStatus::INNER_ERROR },
        { E_INVALID_PARAMETERS, ListenerStatus::INVALID_PARAMETERS },
        { E_NOT_FOUND, ListenerStatus::DATA_NOT_FOUND } };
    for (const auto &entry : failures) {
        const std::string key = "udmf://drag/com.test.auth/failure-" + std::to_string(entry.first);
        std::promise<ProgressInfo> error;
        auto result = error.get_future();
        std::promise<void> cleared;
        auto done = cleared.get_future();
        EXPECT_CALL(*service_, GetDataIfAvailable(key, testing::_, testing::_, testing::_))
            .WillOnce(testing::Return(entry.first));
        EXPECT_CALL(*service_, ClearAsynProcessByKey(key)).WillOnce([&](const auto &) {
            cleared.set_value();
            return E_OK;
        });
        GetDataParams params;
        params.query.key = key;
        params.query.intention = UD_INTENTION_DRAG;
        params.progressIndicator = ProgressIndicator::NONE;
        params.progressListener = [&](ProgressInfo progress, auto data) {
            EXPECT_EQ(data, nullptr);
            if (progress.progress < 0) {
                error.set_value(progress);
            }
        };
        ASSERT_EQ(UdmfAsyncClient::GetInstance().StartAsyncDataRetrieval(params), E_OK);
        ASSERT_TRUE(AuthTaskScheduler::RunNext());
        ASSERT_TRUE(AuthTaskScheduler::RunNext());
        ASSERT_EQ(result.wait_for(std::chrono::seconds(5)), std::future_status::ready);
        auto actual = result.get();
        EXPECT_EQ(actual.progress, -1);
        EXPECT_EQ(actual.errorCode, entry.first);
        EXPECT_EQ(actual.progressStatus, entry.second);
        ASSERT_EQ(done.wait_for(std::chrono::seconds(5)), std::future_status::ready);
    }
}
/**
 * @tc.name:
 * StartAsyncDataRetrieval_ImmediateAcceptedData_DeliversPayloadAndFinishes
 * @tc.desc: Verify public behavior, failure propagation and observable state.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(UdmfAsyncAuthBoundaryTest, StartAsyncDataRetrieval_ImmediateAcceptedData_DeliversPayloadAndFinishes,
    TestSize.Level1)
{
    const std::string key = "udmf://drag/com.test.auth/immediate";
    EXPECT_CALL(*service_, GetDataIfAvailable(key, testing::_, testing::_, testing::_))
        .WillOnce([](const auto &, const auto &, auto, auto output) {
            output->AddRecord(std::make_shared<PlainText>("accepted", ""));
            return E_OK;
        });
    std::promise<void> cleared;
    auto done = cleared.get_future();
    EXPECT_CALL(*service_, ClearAsynProcessByKey(key)).WillOnce([&](const auto &) {
        cleared.set_value();
        return E_OK;
    });
    std::promise<std::shared_ptr<UnifiedData>> finished;
    auto result = finished.get_future();
    GetDataParams params;
    params.query.key = key;
    params.query.intention = UD_INTENTION_DRAG;
    params.progressIndicator = ProgressIndicator::NONE;
    params.progressListener = [&](ProgressInfo progress, auto data) {
        EXPECT_EQ(progress.errorCode, E_OK);
        if (progress.progress == 100) {
            finished.set_value(data);
        }
    };
    ASSERT_EQ(UdmfAsyncClient::GetInstance().StartAsyncDataRetrieval(params), E_OK);
    ASSERT_TRUE(AuthTaskScheduler::RunNext());
    ASSERT_EQ(result.wait_for(std::chrono::seconds(5)), std::future_status::ready);
    auto data = result.get();
    ASSERT_NE(data, nullptr);
    ASSERT_EQ(data->GetRecords().size(), 1u);
    EXPECT_EQ(std::static_pointer_cast<PlainText>(data->GetRecords()[0])->GetContent(), "accepted");
    ASSERT_TRUE(AuthTaskScheduler::RunNext());
    ASSERT_EQ(done.wait_for(std::chrono::seconds(5)), std::future_status::ready);
}

/**
 * @tc.name:
 * StartAsyncDataRetrieval_LateErrorAfterClearOrSameKeyRetry_CannotAffectAnotherTask
 * @tc.desc: Verify public behavior, failure propagation and observable state.
 * @tc.type: FUNC
 * @tc.author: agent
 */
HWTEST_F(UdmfAsyncAuthBoundaryTest, StartAsyncDataRetrieval_LateErrorAfterClearOrSameKeyRetry_CannotAffectAnotherTask,
    TestSize.Level1)
{
    const std::string key = "udmf://drag/com.test.auth/late-error";
    sptr<IDelayDataCallback> oldCallback;
    sptr<IDelayDataCallback> newCallback;
    int oldErrors = 0;
    int newErrors = 0;
    int clears = 0;
    GetDataParams oldParams;
    oldParams.query.key = key;
    oldParams.query.intention = UD_INTENTION_DRAG;
    oldParams.progressIndicator = ProgressIndicator::NONE;
    oldParams.progressListener = [&](ProgressInfo progress, auto data) {
        EXPECT_EQ(data, nullptr);
        if (progress.progress < 0) {
            ++oldErrors;
            EXPECT_EQ(progress.errorCode, E_NOT_FOUND);
        }
    };
    GetDataParams newParams = oldParams;
    newParams.progressListener = [&](ProgressInfo progress, auto data) {
        EXPECT_EQ(data, nullptr);
        if (progress.progress < 0) {
            ++newErrors;
            EXPECT_EQ(progress.errorCode, E_NOT_FOUND);
        }
    };
    EXPECT_CALL(*service_, ClearAsynProcessByKey(key)).Times(2).WillRepeatedly([&](const auto &) {
        ++clears;
        return E_OK;
    });
    EXPECT_CALL(*service_, GetDataIfAvailable(key, testing::_, testing::_, testing::_))
        .WillOnce([&](const auto &, const auto &, auto remote, auto) {
            oldCallback = iface_cast<IDelayDataCallback>(remote);
            oldCallback->DelayDataCallback(key, UnifiedData());
            EXPECT_TRUE(AuthTaskScheduler::RunLast());
            EXPECT_EQ(oldErrors, 1);
            // A duplicate result can arrive before the progress task clears the helper.
            oldCallback->DelayDataCallback(key, UnifiedData());
            EXPECT_TRUE(AuthTaskScheduler::RunLast());
            EXPECT_EQ(oldErrors, 1);
            EXPECT_TRUE(AuthTaskScheduler::RunNext());
            EXPECT_EQ(clears, 0);
            // An early callback cannot release the key before the original IPC returns.
            oldCallback->DelayDataCallback(key, UnifiedData());
            EXPECT_TRUE(AuthTaskScheduler::RunLast());
            EXPECT_EQ(oldErrors, 1);
            EXPECT_EQ(UdmfAsyncClient::GetInstance().StartAsyncDataRetrieval(newParams), E_IDEMPOTENT_ERROR);
            return E_OK;
        })
        .WillOnce([&](const auto &, const auto &, auto remote, auto) {
            newCallback = iface_cast<IDelayDataCallback>(remote);
            return E_OK;
        });
    ASSERT_EQ(UdmfAsyncClient::GetInstance().StartAsyncDataRetrieval(oldParams), E_OK);
    ASSERT_TRUE(AuthTaskScheduler::RunNext());
    ASSERT_NE(oldCallback, nullptr);
    EXPECT_EQ(clears, 1);
    ASSERT_EQ(UdmfAsyncClient::GetInstance().StartAsyncDataRetrieval(newParams), E_OK);
    // The original retrieval returned: only its weak reference remains in the old
    // callback.
    oldCallback->DelayDataCallback(key, UnifiedData());
    ASSERT_TRUE(AuthTaskScheduler::RunLast());
    EXPECT_EQ(oldErrors, 1);
    EXPECT_EQ(newErrors, 0);
    ASSERT_TRUE(AuthTaskScheduler::RunNext());
    ASSERT_NE(newCallback, nullptr);
    newCallback->DelayDataCallback(key, UnifiedData());
    ASSERT_TRUE(AuthTaskScheduler::RunLast());
    EXPECT_EQ(oldErrors, 1);
    EXPECT_EQ(newErrors, 1);
    ASSERT_TRUE(AuthTaskScheduler::RunNext());
    EXPECT_EQ(clears, 2);
    EXPECT_EQ(UdmfAsyncClient::GetInstance().Cancel(key), E_ERROR);
    EXPECT_FALSE(AuthTaskScheduler::RunNext());
}
} // namespace OHOS::Test

#endif
