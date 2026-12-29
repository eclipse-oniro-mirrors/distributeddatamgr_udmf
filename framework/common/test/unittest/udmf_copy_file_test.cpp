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
#define LOG_TAG "CopyFileTest"

#include <unistd.h>
#include <chrono>
#include <future>
#include <gtest/gtest.h>
#include <string>

#include "file_copy_manager_mock.h"
#include "logger.h"
#include "udmf_copy_file.h"
#include "udmf_async_client.h"

using namespace testing::ext;
using namespace OHOS::UDMF;
using namespace OHOS;
namespace OHOS::Test {

class CopyFileTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp() override;
    void TearDown() override;
};

void CopyFileTest::SetUpTestCase()
{
}

void CopyFileTest::TearDownTestCase()
{
}

void CopyFileTest::SetUp()
{
}

void CopyFileTest::TearDown()
{
}

/**
* @tc.name: GetInstance
* @tc.desc: GetInstance Should Return Same Instance
* @tc.type: FUNC
*/
HWTEST_F(CopyFileTest, GetInstance, TestSize.Level1)
{
    auto& instance1 = UdmfCopyFile::GetInstance();
    auto& instance2 = UdmfCopyFile::GetInstance();
    ASSERT_EQ(&instance1, &instance2);
}

/**
* @tc.name: Copy001
* @tc.desc: Copy returns canceled for a canceled request
* @tc.type: FUNC
*/
HWTEST_F(CopyFileTest, Copy001, TestSize.Level1)
{
    auto request = std::make_shared<UdmfAsyncClient::Request>(GetDataParams {});
    request->canceled = true;
    ASSERT_TRUE(request->canceled.load());

    auto result = UdmfCopyFile::GetInstance().Copy(request);
    ASSERT_EQ(result, E_COPY_CANCELED);
}

/**
* @tc.name: Copy002
* @tc.desc: normal copy test
* @tc.type: FUNC
*/
HWTEST_F(CopyFileTest, Copy002, TestSize.Level1)
{
    std::string srcUri = "test_src.txt";
    std::string destUri = "test_dest.txt";
    auto request = std::make_shared<UdmfAsyncClient::Request>(GetDataParams {});
    UdmfCopyFile::CopyContext context(request);

    bool result = UdmfCopyFile::GetInstance().CopyFile(srcUri, destUri, context);
    EXPECT_TRUE(result);
    EXPECT_EQ(context.status, E_OK);
}

/**
* @tc.name: ConstructDestUri
* @tc.desc: Construct DestUri Should Correctly Construct Destination Path
* @tc.type: FUNC
*/
HWTEST_F(CopyFileTest, ConstructDestUri, TestSize.Level1)
{
    std::string destUri = "/destination";
    std::string srcUri = "/source/file.txt";
    auto result = UdmfCopyFile::GetInstance().ConstructDestUri(destUri, srcUri);
    ASSERT_EQ(result, "/destination/file.txt");
}

/**
* @tc.name: GetFileName001
* @tc.desc: GetFileName Should Handle Remote Files Correctly
* @tc.type: FUNC
*/
HWTEST_F(CopyFileTest, GetFileName001, TestSize.Level1)
{
    std::string remoteFile = "file://data/storage/el2/distributedfiles/103.png";
    auto result = UdmfCopyFile::GetInstance().GetFileName(remoteFile);
    ASSERT_EQ(result, "103.png");
}

/**
* @tc.name: GetFileName002
* @tc.desc: GetFileName Should Handle Remote Files Correctly
* @tc.type: FUNC
*/
HWTEST_F(CopyFileTest, GetFileName002, TestSize.Level1)
{
    std::string remoteFile = "file://data/storage/el2/distributedfiles/103.png?networkid=xxx";
    auto result = UdmfCopyFile::GetInstance().GetFileName(remoteFile);
    ASSERT_EQ(result, "103.png");
}

/**
* @tc.name: HandleRecord
* @tc.desc: HandleRecord Should Add To Processed Data For Non FileType
* @tc.type: FUNC
*/
HWTEST_F(CopyFileTest, HandleRecord001, TestSize.Level1)
{
    auto record = std::make_shared<UnifiedRecord>();
    auto helper = std::make_shared<UdmfAsyncClient::Request>(GetDataParams {});
    UdmfCopyFile::CopyContext context(helper);
    bool result = UdmfCopyFile::GetInstance().HandleRecord(record, context);
    ASSERT_TRUE(result);
    ASSERT_EQ(context.processedData->GetRecords().size(), 1);
}

HWTEST_F(CopyFileTest, EmbeddedUrisKeepOneRecordAndOnlyUpdateSuccessfulCopies, TestSize.Level1)
{
    auto request = std::make_shared<UdmfAsyncClient::Request>(GetDataParams {});
    request->destUri = "/destination";
    auto object = std::make_shared<Object>();
    object->value_[HTML_CONTENT] = std::string("a.jpg b.jpg c.jpg");
    auto record = std::make_shared<UnifiedRecord>(HTML, object);
    record->SetUris({{"a.jpg", "/src/a.jpg", "", 0}, {"b.jpg", "/src/b.jpg", "", 6},
        {"c.jpg", "/src/c.jpg", "", 12}});
    request->data->AddRecord(record);
    UdmfCopyFile::CopyContext context(request);
    auto &copier = UdmfCopyFile::GetInstance();
    ASSERT_TRUE(copier.HandleRecord(record, context));
    int copies = 0;
    g_onCopy = [&copies] { return ++copies == 2 ? 1 : 0; };
    copier.HandleUris(context);
    g_onCopy = nullptr;
    EXPECT_EQ(copies, 3);
    EXPECT_EQ(context.status, E_COPY_FILE_FAILED);
    ASSERT_EQ(context.processedData->GetRecords().size(), 1u);
    EXPECT_EQ(context.processedData->GetRecordAt(0), record);
    EXPECT_EQ(object->value_.count(ORI_URI), 0u);
    const auto uris = record->GetUris();
    ASSERT_EQ(uris.size(), 3u);
    EXPECT_EQ(uris[0].dfsUri, "/destination/a.jpg");
    EXPECT_TRUE(uris[1].dfsUri.empty());
    EXPECT_EQ(uris[2].dfsUri, "/destination/c.jpg");
}

/**
* @tc.name: HandleRecord
* @tc.desc: Abnormal test of HandleRecord
* @tc.type: FUNC
*/
HWTEST_F(CopyFileTest, HandleRecord002, TestSize.Level1)
{
    auto record = nullptr;
    auto helper = std::make_shared<UdmfAsyncClient::Request>(GetDataParams {});
    UdmfCopyFile::CopyContext context(helper);
    bool result = UdmfCopyFile::GetInstance().HandleRecord(record, context);
    ASSERT_FALSE(result);
}

/**
* @tc.name: HandleProgress001
* @tc.desc: test HandleProgress with cancel state
* @tc.type: FUNC
*/
HWTEST_F(CopyFileTest, HandleProgress001, TestSize.Level1)
{
    auto request = std::make_shared<UdmfAsyncClient::Request>(GetDataParams {});
    request->progressListener = [](ProgressInfo progressInfo, std::shared_ptr<UnifiedData> data) {};
    request->canceled = true;
    UdmfCopyFile::CopyContext context(request);
    std::string srcUri = "test_src.txt";
    std::string destUri = "test_dest.txt";
    uint64_t processSize = 100;
    
    UdmfCopyFile::FileProgress progress(context);
    UdmfCopyFile::HandleProgress(srcUri, destUri, progress, processSize, processSize);
    ASSERT_TRUE(progress.cancel.valid());
    UdmfCopyFile::HandleProgress(srcUri, destUri, progress, processSize, processSize + 1);
    EXPECT_EQ(progress.fileSize, processSize);
    EXPECT_TRUE(context.request->canceled.load());
}

HWTEST_F(CopyFileTest, HandleProgress_ZeroTotalSize, TestSize.Level1)
{
    auto helper = std::make_shared<UdmfAsyncClient::Request>(GetDataParams {});
    std::vector<int32_t> updates;
    helper->progressListener = [&updates](ProgressInfo info, auto) { updates.push_back(info.progress); };
    UdmfCopyFile::CopyContext context(helper);
    context.totalSize = 0;
    UdmfCopyFile::FileProgress progress(context);
    UdmfCopyFile::HandleProgress("", "", progress, 0, 0);
    UdmfCopyFile::HandleProgress("", "", progress, 1, 0);
    EXPECT_EQ(updates, (std::vector<int32_t> { 20, 99 }));
}

HWTEST_F(CopyFileTest, FinishWaitsForInFlightListenerAndRejectsLateProgress, TestSize.Level1)
{
    auto helper = std::make_shared<UdmfAsyncClient::Request>(GetDataParams {});
    UdmfCopyFile::CopyContext context(helper);
    UdmfCopyFile::FileProgress progress(context);
    std::promise<void> entered;
    std::promise<void> resume;
    auto ready = entered.get_future();
    auto release = resume.get_future().share();
    int count = 0;
    helper->progressListener = [&count, &entered, release](auto, auto) {
        ++count;
        entered.set_value();
        release.wait();
    };
    auto callback = std::async(std::launch::async, [&progress] {
        UdmfCopyFile::HandleProgress("", "", progress, 1, 2);
    });
    if (ready.wait_for(std::chrono::seconds(5)) != std::future_status::ready) {
        resume.set_value();
        FAIL() << "Listener did not start";
    }
    auto finish = std::async(std::launch::async, [&progress] { return progress.Finish(E_OK); });
    EXPECT_EQ(finish.wait_for(std::chrono::milliseconds(50)), std::future_status::timeout);
    resume.set_value();
    callback.get();
    EXPECT_EQ(finish.get(), E_OK);
    UdmfCopyFile::HandleProgress("", "", progress, 2, 2);
    EXPECT_EQ(count, 1);
    EXPECT_EQ(progress.fileSize, 2u);
}

HWTEST_F(CopyFileTest, CancelWithoutProgress_StopsCurrentCopyOnce, TestSize.Level1)
{
    auto &client = UdmfAsyncClient::GetInstance();
    GetDataParams params {};
    params.query.key = "udmf://drag/com.test.copy/cancel";
    auto request = std::make_shared<UdmfAsyncClient::Request>(params);
    {
        std::lock_guard<std::mutex> lock(client.mutex_);
        request->state = UdmfAsyncClient::State::COPYING;
        ASSERT_TRUE(client.requests_.emplace(params.query.key, request).second);
    }
    std::promise<void> canceled;
    auto done = canceled.get_future();
    std::atomic<int> count = 0;
    g_onCancel = [&count, &canceled] {
        if (++count == 1) {
            canceled.set_value();
        }
    };
    g_onCopy = [&client, &params, &done] {
        EXPECT_EQ(client.Cancel(params.query.key), E_OK);
        EXPECT_EQ(client.Cancel(params.query.key), E_OK);
        EXPECT_EQ(done.wait_for(std::chrono::seconds(2)), std::future_status::ready);
        return 204; // DFS canceled.
    };
    UdmfCopyFile::CopyContext context(request);
    EXPECT_FALSE(UdmfCopyFile::GetInstance().CopyFile("src", "dst", context));
    EXPECT_EQ(context.status, E_COPY_CANCELED);
    EXPECT_EQ(count.load(), 1);
    g_onCopy = nullptr;
    g_onCancel = nullptr;
    std::lock_guard<std::mutex> lock(client.mutex_);
    client.requests_.erase(params.query.key);
}

HWTEST_F(CopyFileTest, FinishCopy_UsesCopyResultWhenCancelReturnsLate, TestSize.Level1)
{
    auto helper = std::make_shared<UdmfAsyncClient::Request>(GetDataParams {});
    UdmfCopyFile::CopyContext context(helper);
    constexpr int32_t dfsCanceled = 204;
    for (int32_t cancelResult : { 0, 1 }) {
        for (int32_t copyResult : { 0, 1, dfsCanceled }) {
            UdmfCopyFile::FileProgress progress(context);
            std::promise<int32_t> cancel;
            progress.cancel = cancel.get_future();
            cancel.set_value(cancelResult);
            auto expected = copyResult == 0 ? E_OK : E_COPY_FILE_FAILED;
            EXPECT_EQ(progress.Finish(copyResult), copyResult == dfsCanceled ? E_COPY_CANCELED : expected);
            EXPECT_FALSE(progress.active);
            EXPECT_FALSE(progress.cancel.valid());
        }
    }
}

/**
* @tc.name: CopyFileWithProgress001
* @tc.desc: test CopyFile with progress callback
* @tc.type: FUNC
*/
HWTEST_F(CopyFileTest, CopyFileWithProgress001, TestSize.Level1)
{
    std::string srcUri = "test_src.txt";
    std::string destUri = "test_dest.txt";
    auto request = std::make_shared<UdmfAsyncClient::Request>(GetDataParams {});
    UdmfCopyFile::CopyContext context(request);
    
    bool result = UdmfCopyFile::GetInstance().CopyFile(srcUri, destUri, context);
    EXPECT_TRUE(result);
}

/**
* @tc.name: IsRemote001
* @tc.desc: test IsRemote with network parameter
* @tc.type: FUNC
*/
HWTEST_F(CopyFileTest, IsRemote001, TestSize.Level1)
{
    std::string remoteUri = "file://data/test.txt?networkid=device123";
    bool result = UdmfCopyFile::GetInstance().IsRemote(remoteUri);
    EXPECT_TRUE(result);
}

/**
* @tc.name: IsRemote002
* @tc.desc: test IsRemote without network parameter
* @tc.type: FUNC
*/
HWTEST_F(CopyFileTest, IsRemote002, TestSize.Level1)
{
    std::string localUri = "file://data/test.txt";
    bool result = UdmfCopyFile::GetInstance().IsRemote(localUri);
    EXPECT_FALSE(result);
}

/**
* @tc.name: CopyCanceled001
* @tc.desc: test Copy with canceled state
* @tc.type: FUNC
*/
HWTEST_F(CopyFileTest, CopyCanceled001, TestSize.Level1)
{
    auto request = std::make_shared<UdmfAsyncClient::Request>(GetDataParams {});
    request->canceled = true;
    auto result = UdmfCopyFile::GetInstance().Copy(request);
    ASSERT_EQ(result, E_COPY_CANCELED);
}
} // OHOS::Test