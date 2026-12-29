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

#define LOG_TAG "TlvObjectTest"

#include <memory>
#include "tlv_object.h"
#include "logger.h"
#include <gtest/gtest.h>

using namespace testing::ext;
using namespace OHOS::UDMF;
using namespace OHOS;

namespace OHOS::Test {
class TlvObjectTest : public testing::Test {
public:
    static void SetUpTestCase(void);

    static void TearDownTestCase(void);

    void SetUp();

    void TearDown();
};

void TlvObjectTest::SetUpTestCase(void) {}
void TlvObjectTest::TearDownTestCase(void) {}
void TlvObjectTest::SetUp(void) {}
void TlvObjectTest::TearDown(void) {}

HWTEST_F(TlvObjectTest, FileReadBounds, TestSize.Level1)
{
    std::unique_ptr<std::FILE, decltype(&fclose)> file(tmpfile(), fclose);
    ASSERT_NE(file, nullptr);
    std::vector<uint8_t> buffer;
    TLVObject writer(buffer);
    writer.SetFile(file.get());
    ASSERT_TRUE(writer.Write(TAG::TAG_STRING, std::string("hello")));

    writer.ResetCursor();
    TLVHead writtenHead;
    ASSERT_TRUE(writer.ReadHead(writtenHead));
    std::string written;
    ASSERT_TRUE(writer.Read(written, writtenHead));
    EXPECT_EQ(written, "hello");

    TLVObject reader(buffer);
    reader.SetFile(file.get());
    TLVHead head;
    ASSERT_TRUE(reader.ReadHead(head));
    auto cursor = reader.GetCursor();
    auto longer = head;
    ++longer.len;
    EXPECT_FALSE(reader.Skip(longer));
    EXPECT_EQ(reader.GetCursor(), cursor);
    EXPECT_FALSE(reader.HasExpectBuffer(longer.len));
    std::string value;
    ASSERT_TRUE(reader.Read(value, head));
    EXPECT_EQ(value, "hello");
    EXPECT_FALSE(reader.ReadHead(head));
}

/* *
 * @tc.name: SetFile_001
 * @tc.desc: test for SetFile
 * @tc.type: FUNC
 */
HWTEST_F(TlvObjectTest, SetFile_001, TestSize.Level1)
{
    LOG_INFO(UDMF_TEST, "SetFile_001 begin.");
    std::FILE *file = nullptr;
    std::vector<std::uint8_t> buffer = {1, 2, 3, 4, 5};
    TLVObject tLVObject(buffer);
    EXPECT_NO_FATAL_FAILURE(tLVObject.SetFile(file));
    LOG_INFO(UDMF_TEST, "SetFile_001 end.");
}
}
