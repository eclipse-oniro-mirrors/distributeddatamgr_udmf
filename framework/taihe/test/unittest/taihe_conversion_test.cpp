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

#include "pixel_map.h"
#include "taihe_common_utils.h"
#include "unified_data_taihe.h"
#include "want.h"

using namespace testing::ext;

namespace OHOS::UDMF {
void SetAppShareOptions(taiheChannel::Intention intention, taiheChannel::ShareOptions shareOptions);

namespace {
using RecordData = taiheChannel::RecordData;
using ChannelValue = taiheChannel::ValueType;
using ChannelTag = ChannelValue::tag_t;
using RecordTag = RecordData::tag_t;

class TaiheConversionTest : public TaiheTest {
protected:
    void CheckTimestamp(bool expected)
    {
        UnifiedDataProperties properties {};
        EXPECT_EQ(ConvertUnifiedDataProperties(properties).timestamp.has_value(), expected);
        UnifiedDataTaihe data;
        EXPECT_EQ(data.propertiesValue_.timestamp.has_value(), expected);
        if (!expected) {
            data.propertiesValue_.timestamp.emplace(reinterpret_cast<uintptr_t>(env_.object));
        }
        EXPECT_EQ(data.GetProperties().timestamp.has_value(), expected);
    }
};
} // namespace

/**
 * @tc.name: ConvertTimestamp001
 * @tc.desc: Verify that a failed date conversion clears the timestamp even when a previous value exists.
 * @tc.type: FUNC
 */
HWTEST_F(TaiheConversionTest, ConvertTimestamp001, TestSize.Level1)
{
    CheckTimestamp(true);
    env_.object = nullptr;
    CheckTimestamp(false);
    env_.api.FindClass = [](ani_env *, const char *, ani_class *) { return ANI_ERROR; };
    CheckTimestamp(false);
}

/**
 * @tc.name: ConvertRecordData001
 * @tc.desc: Verify that null objects map to null values both at the top level and inside a record map.
 * @tc.type: FUNC
 */
HWTEST_F(TaiheConversionTest, ConvertRecordData001, TestSize.Level1)
{
    std::shared_ptr<Object> missing;
    EXPECT_EQ(ConvertValueType(ValueType(missing)).get_tag(), ChannelTag::nullType);
    EXPECT_EQ(ConvertRecordData(missing, 0).get_tag(), RecordTag::nullType);
    auto object = std::make_shared<Object>();
    object->value_["nested"] = missing;
    auto result = ConvertValueType(ValueType(object));
    ASSERT_EQ(result.get_tag(), ChannelTag::recordData);
    const auto &record = result.get_recordData_ref();
    ASSERT_EQ(record.get_tag(), RecordTag::recordMap);
    const auto &entries = record.get_recordMap_ref();
    ASSERT_EQ(entries.size(), 1u);
    EXPECT_EQ((*entries.begin()).second.get_tag(), RecordTag::nullType);
}

/**
 * @tc.name: ConvertRecordData002
 * @tc.desc: Verify that a failed string conversion skips only the affected record entry.
 * @tc.type: FUNC
 */
HWTEST_F(TaiheConversionTest, ConvertRecordData002, TestSize.Level1)
{
    auto object = std::make_shared<Object>();
    object->value_["a"] = std::string("failed");
    object->value_["b"] = nullptr;
    env_.api.String_NewUTF8 = [](ani_env *, const char *, ani_size, ani_string *) { return ANI_ERROR; };
    auto result = ConvertRecordData(object, 0);
    ASSERT_EQ(result.get_tag(), RecordTag::recordMap);
    const auto &entries = result.get_recordMap_ref();
    ASSERT_EQ(entries.size(), 1u);
    EXPECT_EQ(std::string((*entries.begin()).first), "b");
}

/**
 * @tc.name: ConvertRecordData003
 * @tc.desc: Verify that a record map keeps null entries and cannot be unwrapped as a PixelMap or Want.
 * @tc.type: FUNC
 */
HWTEST_F(TaiheConversionTest, ConvertRecordData003, TestSize.Level1)
{
    taihe::map<taihe::string, RecordData> entries;
    entries.emplace("child", RecordData::make_nullType());
    auto value = ChannelValue::make_recordData(RecordData::make_recordMap(std::move(entries)));
    auto result = ConvertValueType(&env_, "custom", value);
    auto object = std::get_if<std::shared_ptr<Object>>(&result);
    ASSERT_NE(object, nullptr);
    ASSERT_TRUE(*object);
    ASSERT_EQ((*object)->value_.count("child"), 1u);
    EXPECT_TRUE(std::holds_alternative<std::nullptr_t>((*object)->value_.at("child")));
    EXPECT_TRUE(std::holds_alternative<std::nullptr_t>(ConvertValueType(&env_, "openharmony.pixel-map", value)));
    EXPECT_TRUE(std::holds_alternative<std::nullptr_t>(ConvertValueType(&env_, "openharmony.want", value)));
    EXPECT_EQ(env_.pixelCalls, 0);
    EXPECT_EQ(env_.wantCalls, 0);
}

/**
 * @tc.name: ConvertRecordData004
 * @tc.desc: Verify that primitive values and a byte buffer are boxed as record objects.
 * @tc.type: FUNC
 */
HWTEST_F(TaiheConversionTest, ConvertRecordData004, TestSize.Level1)
{
    uint8_t byte = 0;
    env_.buffer = &byte;
    env_.api.CreateArrayBuffer = [](ani_env *, size_t length, void **data, ani_arraybuffer *out) {
        if (length != sizeof(uint8_t)) {
            return ANI_ERROR;
        }
        *data = CurrentEnv().buffer;
        *out = CurrentEnv().Handle<ani_arraybuffer>();
        return ANI_OK;
    };
    auto object = std::make_shared<Object>();
    object->value_["double"] = 1.0;
    object->value_["int"] = int32_t { 1 };
    object->value_["long"] = int64_t { 1 };
    object->value_["bool"] = true;
    object->value_["string"] = std::string("text");
    object->value_["bytes"] = std::vector<uint8_t> { 1 };
    auto result = ConvertRecordData(object, 0);
    ASSERT_EQ(result.get_tag(), RecordTag::recordMap);
    const auto &entries = result.get_recordMap_ref();
    ASSERT_EQ(entries.size(), object->value_.size());
    for (const auto &entry : entries) {
        EXPECT_EQ(entry.second.get_tag(), RecordTag::object);
    }
    EXPECT_EQ(byte, 1);
}

/**
 * @tc.name: ConvertRecordData005
 * @tc.desc: Verify that Want and PixelMap retain their object and null tags in both conversion paths.
 * @tc.type: FUNC
 */
HWTEST_F(TaiheConversionTest, ConvertRecordData005, TestSize.Level1)
{
    auto object = std::make_shared<Object>();
    object->value_["want"] = std::make_shared<AAFwk::Want>();
    object->value_["pixel"] = std::make_shared<Media::PixelMap>();
    for (const auto &entry : object->value_) {
        EXPECT_EQ(ConvertValueType(entry.second).get_tag(), ChannelTag::object);
    }
    auto result = ConvertRecordData(object, 0);
    ASSERT_EQ(result.get_tag(), RecordTag::recordMap);
    ASSERT_EQ(result.get_recordMap_ref().size(), object->value_.size());
    for (const auto &entry : result.get_recordMap_ref()) {
        EXPECT_EQ(entry.second.get_tag(), RecordTag::object);
    }
    object->value_["want"] = std::shared_ptr<AAFwk::Want>();
    object->value_["pixel"] = std::shared_ptr<Media::PixelMap>();
    for (const auto &entry : object->value_) {
        EXPECT_EQ(ConvertValueType(entry.second).get_tag(), ChannelTag::nullType);
    }
    auto missing = ConvertRecordData(object, 0);
    ASSERT_EQ(missing.get_tag(), RecordTag::recordMap);
    ASSERT_EQ(missing.get_recordMap_ref().size(), object->value_.size());
    for (const auto &entry : missing.get_recordMap_ref()) {
        EXPECT_EQ(entry.second.get_tag(), RecordTag::nullType);
    }
}

/**
 * @tc.name: ConvertValueType001
 * @tc.desc: Verify that nested object handles reach the PixelMap and Want converters even if Want unwrap fails.
 * @tc.type: FUNC
 */
HWTEST_F(TaiheConversionTest, ConvertValueType001, TestSize.Level1)
{
    auto handle = reinterpret_cast<uintptr_t>(env_.object);
    auto nested = ChannelValue::make_recordData(RecordData::make_object(handle));
    ConvertValueType(&env_, "openharmony.pixel-map", nested);
    EXPECT_EQ(env_.pixelCalls, 1);
    for (bool valid : { true, false }) {
        env_.validWant = valid;
        auto value = ConvertValueType(&env_, "openharmony.want", nested);
        EXPECT_TRUE(std::holds_alternative<std::shared_ptr<AAFwk::Want>>(value));
    }
    EXPECT_EQ(env_.wantCalls, 2);
}

/**
 * @tc.name: ConvertValueType002
 * @tc.desc: Verify that ANI null objects yield monostate while missing handles and conversion errors yield nullptr.
 * @tc.type: FUNC
 */
HWTEST_F(TaiheConversionTest, ConvertValueType002, TestSize.Level1)
{
    auto handle = reinterpret_cast<uintptr_t>(env_.object);
    auto direct = ChannelValue::make_object(handle);
    auto nested = RecordData::make_object(handle);
    auto empty = RecordData::make_object(0);
    EXPECT_TRUE(std::holds_alternative<std::nullptr_t>(ConvertRecordData(&env_, empty, 0)));
    env_.api.Object_InstanceOf = [](ani_env *, ani_object, ani_type, ani_boolean *result) {
        *result = ANI_TRUE;
        return ANI_OK;
    };
    EXPECT_TRUE(std::holds_alternative<std::monostate>(ConvertValueType(&env_, "custom", direct)));
    EXPECT_TRUE(std::holds_alternative<std::monostate>(ConvertRecordData(&env_, nested, 0)));
    env_.api.Reference_IsUndefined = [](ani_env *, ani_ref, ani_boolean *) { return ANI_ERROR; };
    EXPECT_TRUE(std::holds_alternative<std::nullptr_t>(ConvertValueType(&env_, "custom", direct)));
    EXPECT_TRUE(std::holds_alternative<std::nullptr_t>(ConvertRecordData(&env_, nested, 0)));
}

/**
 * @tc.name: ConvertPixelMap001
 * @tc.desc: Verify that only a non-null native PixelMap reaches the ANI converter.
 * @tc.type: FUNC
 */
HWTEST_F(TaiheConversionTest, ConvertPixelMap001, TestSize.Level1)
{
    auto object = std::make_shared<Object>();
    EXPECT_EQ(ConvertPixelMap(object).get_tag(), ChannelTag::nullType);
    object->value_[PIXEL_MAP] = std::shared_ptr<Media::PixelMap>();
    EXPECT_EQ(ConvertPixelMap(object).get_tag(), ChannelTag::nullType);
    EXPECT_EQ(env_.pixelCalls, 0);
    object->value_[PIXEL_MAP] = std::make_shared<Media::PixelMap>();
    EXPECT_EQ(ConvertPixelMap(object).get_tag(), ChannelTag::pixelMap);
    EXPECT_EQ(env_.pixelCalls, 1);
}

/**
 * @tc.name: ConvertPixelMap002
 * @tc.desc: Verify that a missing handle skips extraction and a supplied handle adds a PixelMap entry.
 * @tc.type: FUNC
 */
HWTEST_F(TaiheConversionTest, ConvertPixelMap002, TestSize.Level1)
{
    taiheStruct::PixelMap pixel { "openharmony.pixel-map", {}, 0 };
    auto missing = ConvertPixelMap(pixel);
    ASSERT_TRUE(missing);
    EXPECT_EQ(missing->value_.count(PIXEL_MAP), 0u);
    pixel.pixelMap = reinterpret_cast<uintptr_t>(env_.object);
    auto present = ConvertPixelMap(pixel);
    ASSERT_TRUE(present);
    EXPECT_EQ(present->value_.count(PIXEL_MAP), 1u);
    EXPECT_EQ(env_.pixelCalls, 1);
}

/**
 * @tc.name: UnifiedRecord001
 * @tc.desc: Verify that a missing native record reports parameter errors and returns empty type and null value.
 * @tc.type: FUNC
 */
HWTEST_F(TaiheConversionTest, UnifiedRecord001, TestSize.Level1)
{
    UnifiedRecordTaihe record;
    record.value_.reset();
    EXPECT_TRUE(record.GetType().empty());
    EXPECT_EQ(record.GetValue().get_tag(), ChannelTag::nullType);
    EXPECT_EQ(env_.errors, (std::vector<int32_t> { PARAMETERSERROR, PARAMETERSERROR }));
}

/**
 * @tc.name: UnifiedRecord002
 * @tc.desc: Verify that failed virtual entry attachment preserves the record and a later text entry succeeds.
 * @tc.type: FUNC
 */
HWTEST_F(TaiheConversionTest, UnifiedRecord002, TestSize.Level1)
{
    UnifiedRecordTaihe record;
    auto initial = record.value_;
    taiheStruct::FileUri file { {}, "general.file-uri", "file://test/file", "general.file", {}, {} };
    file.virtualEntry.emplace(reinterpret_cast<uintptr_t>(env_.object));
    record.AddEntry("general.file", ChannelValue::make_fileUri(std::move(file)));
    EXPECT_EQ(env_.errors, std::vector<int32_t> { PARAMETERSERROR });
    EXPECT_EQ(record.value_, initial);
    env_.errors.clear();
    record.AddEntry("general.plain-text", ChannelValue::make_string("hello"));
    ASSERT_TRUE(env_.errors.empty());
    EXPECT_EQ(std::string(record.GetType()), "general.plain-text");
    auto value = record.GetValue();
    ASSERT_EQ(value.get_tag(), ChannelTag::string);
    EXPECT_EQ(std::string(value.get_string_ref()), "hello");
}

/**
 * @tc.name: SetAppShareOptions001
 * @tc.desc: Verify the business error for each client failure and confirm that success reports no error.
 * @tc.type: FUNC
 */
HWTEST_F(TaiheConversionTest, SetAppShareOptions001, TestSize.Level1)
{
    const auto intention = taiheChannel::Intention::key_t::DRAG;
    const auto option = taiheChannel::ShareOptions::key_t::IN_APP;
    for (const auto &[status, expected] : std::map<Status, int32_t> {
        { E_NO_PERMISSION, NOPERMISSION }, { E_SETTINGS_EXISTED, ESETTINGSEXISTED }, { E_IPC, PARAMETERSERROR } }) {
        env_.shareStatus = status;
        SetAppShareOptions(intention, option);
        EXPECT_EQ(env_.errors, std::vector<int32_t> { expected });
        env_.errors.clear();
    }
    env_.shareStatus = E_OK;
    SetAppShareOptions(intention, option);
    EXPECT_TRUE(env_.errors.empty());
}
} // namespace OHOS::UDMF
