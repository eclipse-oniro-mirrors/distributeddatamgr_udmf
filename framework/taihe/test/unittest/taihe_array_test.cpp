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

#include <string_view>
#include "taihe_common_utils.h"
#include "unified_record_taihe.h"

using namespace testing::ext;

namespace OHOS::UDMF {
namespace {
constexpr size_t ARRAY_LIMIT = 100 * 1024 * 1024;
using Bytes = taihe::array<uint8_t>;
using ChannelValue = taiheChannel::ValueType;
using RecordData = taiheChannel::RecordData;

class TaiheArrayTest : public TaiheTest {
protected:
    void SetUp() override
    {
        TaiheTest::SetUp();
        env_.api.FindClass = [](ani_env *, const char *name, ani_class *out) {
            *out = CurrentEnv().Handle<ani_class>();
            return std::string_view(name) == "escompat.Uint8Array" ? ANI_OK : ANI_ERROR;
        };
        env_.api.Object_InstanceOf = [](ani_env *, ani_object, ani_type, ani_boolean *out) {
            *out = ANI_TRUE;
            return ANI_OK;
        };
        env_.api.Object_GetPropertyByName_Int = [](ani_env *, ani_object, const char *name, ani_int *out) {
            *out = std::string_view(name) == "byteLength" ? CurrentEnv().viewLength : 0;
            return ANI_OK;
        };
        env_.api.ArrayBuffer_GetInfo = [](ani_env *, ani_arraybuffer, void **out, ani_size *size) {
            *out = CurrentEnv().buffer;
            *size = CurrentEnv().viewLength;
            return ANI_OK;
        };
        env_.viewLength = ARRAY_LIMIT + 1;
    }

    void MockByteField()
    {
        env_.api.String_GetUTF8Size = [](ani_env *, ani_string, ani_size *size) {
            *size = 1;
            return ANI_OK;
        };
        env_.api.String_GetUTF8 = [](ani_env *, ani_string, char *data, ani_size capacity, ani_size *size) {
            if (capacity < sizeof("x")) {
                return ANI_OUT_OF_RANGE;
            }
            data[0] = 'x';
            *size = 1;
            return ANI_OK;
        };
        env_.api.Object_GetPropertyByName_Ref = [](ani_env *, ani_object, const char *, ani_ref *out) {
            *out = CurrentEnv().object;
            return ANI_OK;
        };
    }

    void MockMap()
    {
        MockByteField();
        env_.api.Object_CallMethodByName_Ref_V = [](ani_env *, ani_object, const char *, const char *, ani_ref *out,
            va_list) {
            *out = CurrentEnv().object;
            return ANI_OK;
        };
        env_.api.Object_GetFieldByName_Boolean = [](ani_env *, ani_object, const char *, ani_boolean *done) {
            *done = CurrentEnv().calls++ > 0;
            return ANI_OK;
        };
        env_.api.Object_GetFieldByName_Ref = [](ani_env *, ani_object, const char *, ani_ref *out) {
            *out = CurrentEnv().object;
            return ANI_OK;
        };
    }
};
} // namespace

/**
 * @tc.name: AddEntry001
 * @tc.desc: Verify that a failed conversion preserves the entry and a legal null can replace it.
 * @tc.type: FUNC
 */
HWTEST_F(TaiheArrayTest, AddEntry001, TestSize.Level1)
{
    UnifiedRecordTaihe record;
    record.AddEntry("general.plain-text", ChannelValue::make_string("original"));
    ASSERT_TRUE(env_.errors.empty());
    record.AddEntry("general.plain-text", ChannelValue::make_object(reinterpret_cast<uintptr_t>(env_.object)));
    EXPECT_EQ(env_.errors, std::vector<int32_t> { PARAMETERSERROR });
    auto original = record.value_->GetValue();
    ASSERT_TRUE(std::holds_alternative<std::string>(original));
    EXPECT_EQ(std::get<std::string>(original), "original");
    env_.errors.clear();
    record.AddEntry("general.plain-text", ChannelValue::make_nullType());
    EXPECT_TRUE(env_.errors.empty());
    EXPECT_TRUE(std::holds_alternative<std::nullptr_t>(record.value_->GetValue()));
}

/**
 * @tc.name: ArrayBuffer001
 * @tc.desc: Verify that the exact limit is accepted and an extra byte cannot create or overwrite a record.
 * @tc.type: FUNC
 */
HWTEST_F(TaiheArrayTest, ArrayBuffer001, TestSize.Level1)
{
    UnifiedRecordTaihe record;
    record.AddEntry("custom", ChannelValue::make_ArrayBuffer(Bytes(ARRAY_LIMIT, 7)));
    ASSERT_TRUE(env_.errors.empty());
    {
        auto value = record.value_->GetValue();
        auto bytes = std::get_if<std::vector<uint8_t>>(&value);
        ASSERT_NE(bytes, nullptr);
        ASSERT_EQ(bytes->size(), ARRAY_LIMIT);
        EXPECT_EQ(bytes->back(), 7);
    }
    record.AddEntry("custom", ChannelValue::make_string("original"));
    auto oversized = ChannelValue::make_ArrayBuffer(Bytes(ARRAY_LIMIT + 1));
    EXPECT_EQ(record.GenerateNativeRecord("custom", oversized), nullptr);
    EXPECT_EQ(env_.errors, std::vector<int32_t> { PARAMETERSERROR });
    env_.errors.clear();
    record.AddEntry("custom", std::move(oversized));
    EXPECT_EQ(env_.errors, std::vector<int32_t> { PARAMETERSERROR });
    EXPECT_EQ(record.GetValue().get_tag(), ChannelValue::tag_t::string);
}

/**
 * @tc.name: NestedArray001
 * @tc.desc: Verify that nested array conversion accepts the limit and rejects a larger replacement atomically.
 * @tc.type: FUNC
 */
HWTEST_F(TaiheArrayTest, NestedArray001, TestSize.Level1)
{
    UnifiedRecordTaihe record;
    auto makeValue = [this]() {
        taihe::map<taihe::string, RecordData> entries;
        entries.emplace("bytes", RecordData::make_object(reinterpret_cast<uintptr_t>(env_.object)));
        return ChannelValue::make_recordData(RecordData::make_recordMap(std::move(entries)));
    };
    Bytes bytes(ARRAY_LIMIT + 1, 3);
    env_.viewLength = ARRAY_LIMIT;
    env_.buffer = bytes.data();
    record.AddEntry("custom", makeValue());
    ASSERT_TRUE(env_.errors.empty());
    auto before = std::get<std::shared_ptr<Object>>(record.value_->GetValue());
    ASSERT_TRUE(before);
    EXPECT_EQ(std::get<std::vector<uint8_t>>(before->value_.at("bytes")).size(), ARRAY_LIMIT);
    env_.viewLength = ARRAY_LIMIT + 1;
    record.AddEntry("custom", makeValue());
    EXPECT_EQ(env_.errors, std::vector<int32_t> { PARAMETERSERROR });
    EXPECT_EQ(std::get<std::shared_ptr<Object>>(record.value_->GetValue()), before);
}

/**
 * @tc.name: ConvertArrayBuffer001
 * @tc.desc: Verify that the recursion limit permits ArrayBuffer conversion and rejects deeper values unchanged.
 * @tc.type: FUNC
 */
HWTEST_F(TaiheArrayTest, ConvertArrayBuffer001, TestSize.Level1)
{
    env_.api.FindClass = [](ani_env *, const char *name, ani_class *out) {
        *out = CurrentEnv().Handle<ani_class>();
        return std::string_view(name) == "std.core.ArrayBuffer" ? ANI_OK : ANI_ERROR;
    };
    uint8_t byte = 1;
    env_.buffer = &byte;
    env_.viewLength = sizeof(byte);
    ValueType result;
    ASSERT_EQ(ConverObject(&env_, env_.object, result, MAX_RECURSIVE), ANI_OK);
    ASSERT_TRUE(std::holds_alternative<std::vector<uint8_t>>(result));
    EXPECT_EQ(std::get<std::vector<uint8_t>>(result), std::vector<uint8_t> { byte });
    byte = 0;
    EXPECT_EQ(ConverObject(&env_, env_.object, result, MAX_RECURSIVE + 1), ANI_ERROR);
    EXPECT_EQ(std::get<std::vector<uint8_t>>(result), std::vector<uint8_t> { 1 });
}

/**
 * @tc.name: GetMapArray001
 * @tc.desc: Verify that an oversized map value propagates the range error and a valid value is retained.
 * @tc.type: FUNC
 */
HWTEST_F(TaiheArrayTest, GetMapArray001, TestSize.Level1)
{
    MockMap();
    auto original = std::make_shared<Object>();
    auto result = original;
    EXPECT_EQ(GetMap(&env_, env_.object, result, 0, true), ANI_OUT_OF_RANGE);
    EXPECT_EQ(result, original);
    env_.calls = 0;
    ASSERT_EQ(GetMap(&env_, env_.object, result, 0), ANI_OK);
    ASSERT_TRUE(result);
    EXPECT_TRUE(result->value_.empty());
    env_.calls = 0;
    uint8_t byte = 5;
    env_.buffer = &byte;
    env_.viewLength = 1;
    ASSERT_EQ(GetMap(&env_, env_.object, result, 0, true), ANI_OK);
    ASSERT_TRUE(result);
    ASSERT_EQ(result->value_.count("x"), 1u);
    EXPECT_EQ(std::get<std::vector<uint8_t>>(result->value_.at("x")), std::vector<uint8_t> { 5 });
}

/**
 * @tc.name: GetMapArray002
 * @tc.desc: Verify that key, value and string lookup failures skip the entry and advance the iterator.
 * @tc.type: FUNC
 */
HWTEST_F(TaiheArrayTest, GetMapArray002, TestSize.Level1)
{
    auto checkSkipped = [this]() {
        env_.calls = 0;
        std::shared_ptr<Object> result;
        ASSERT_EQ(GetMap(&env_, env_.object, result, 0, true), ANI_OK);
        ASSERT_TRUE(result);
        EXPECT_TRUE(result->value_.empty());
        EXPECT_GT(env_.calls, 1);
    };
    MockMap();
    env_.api.Object_GetFieldByName_Ref = [](ani_env *, ani_object, const char *, ani_ref *) {
        return ANI_ERROR;
    };
    checkSkipped();
    MockMap();
    env_.api.Object_CallMethodByName_Ref_V = [](ani_env *, ani_object, const char *name, const char *, ani_ref *out,
        va_list) {
        *out = CurrentEnv().object;
        return std::string_view(name) == "$_get" ? ANI_ERROR : ANI_OK;
    };
    checkSkipped();
    MockMap();
    env_.api.String_GetUTF8Size = [](ani_env *, ani_string, ani_size *) { return ANI_ERROR; };
    checkSkipped();
}

/**
 * @tc.name: GetObjectArray001
 * @tc.desc: Verify that an oversized object field fails conversion instead of silently dropping the field.
 * @tc.type: FUNC
 */
HWTEST_F(TaiheArrayTest, GetObjectArray001, TestSize.Level1)
{
    MockByteField();
    env_.api.FindClass = [](ani_env *, const char *name, ani_class *out) {
        *out = CurrentEnv().Handle<ani_class>();
        std::string_view type(name);
        return type == "std.core.Object" || type == "escompat.Uint8Array" ? ANI_OK : ANI_ERROR;
    };
    env_.api.Class_CallStaticMethodByName_Ref_V = [](ani_env *, ani_class, const char *, const char *,
        ani_ref *out, va_list) {
        *out = CurrentEnv().object;
        return ANI_OK;
    };
    env_.api.Array_GetLength = [](ani_env *, ani_array, ani_size *size) {
        *size = 1;
        return ANI_OK;
    };
    env_.api.Array_Get = [](ani_env *, ani_array, ani_size, ani_ref *out) {
        *out = CurrentEnv().object;
        return ANI_OK;
    };
    ValueType result = int32_t { 3 };
    EXPECT_EQ(GetObject(&env_, env_.object, result, 0, true), ANI_OUT_OF_RANGE);
    EXPECT_EQ(std::get<int32_t>(result), 3);
    ASSERT_EQ(GetObject(&env_, env_.object, result, 0), ANI_OK);
    auto skipped = std::get<std::shared_ptr<Object>>(result);
    ASSERT_TRUE(skipped);
    EXPECT_TRUE(skipped->value_.empty());
    env_.viewLength = 0;
    ASSERT_EQ(GetObject(&env_, env_.object, result, 0, true), ANI_OK);
    auto obj = std::get<std::shared_ptr<Object>>(result);
    ASSERT_TRUE(obj);
    EXPECT_EQ(obj->value_.count("x"), 1u);
}

/**
 * @tc.name: ConvertDetails001
 * @tc.desc: Verify that oversized byte fields block writes for each supported structured UnifiedRecord value.
 * @tc.type: FUNC
 */
HWTEST_F(TaiheArrayTest, ConvertDetails001, TestSize.Level1)
{
    using Detail = taiheStruct::DetailsValue;
    UnifiedRecordTaihe record;
    record.AddEntry("general.plain-text", ChannelValue::make_string("original"));
    auto check = [this, &record](ChannelValue value) {
        record.AddEntry("general.plain-text", std::move(value));
        EXPECT_EQ(env_.errors, std::vector<int32_t> { PARAMETERSERROR });
        env_.errors.clear();
        auto original = record.value_->GetValue();
        ASSERT_TRUE(std::holds_alternative<std::string>(original));
        EXPECT_EQ(std::get<std::string>(original), "original");
    };
    auto oversized = []() {
        taihe::map<taihe::string, Detail> details;
        details.emplace("bytes", Detail::make_Uint8Array(Bytes(ARRAY_LIMIT + 1)));
        return details;
    };
    taiheStruct::Form form { "openharmony.form", 1, "name", "bundle", "ability", "module", {} };
    form.details.emplace(oversized());
    check(ChannelValue::make_form(std::move(form)));
    taiheStruct::OpenHarmonyAppItem app { "openharmony.app-item", "id", "app", "icon", "label", "b", "a", {} };
    app.details.emplace(oversized());
    check(ChannelValue::make_openHarmonyAppItem(std::move(app)));
    taiheStruct::FileUri file { {}, "general.file-uri", "file://test", "general.file", {}, {} };
    file.details.emplace(oversized());
    check(ChannelValue::make_fileUri(std::move(file)));
    taiheStruct::PixelMap pixel { "openharmony.pixel-map", {}, 0 };
    pixel.details.emplace(oversized());
    check(ChannelValue::make_pixelMap(std::move(pixel)));
}

/**
 * @tc.name: ConvertDetails002
 * @tc.desc: Verify that scalar details and a byte field at the size limit remain valid.
 * @tc.type: FUNC
 */
HWTEST_F(TaiheArrayTest, ConvertDetails002, TestSize.Level1)
{
    using Detail = taiheStruct::DetailsValue;
    taihe::map<taihe::string, Detail> details;
    details.emplace("name", Detail::make_string("test"));
    details.emplace("bytes", Detail::make_Uint8Array(Bytes(ARRAY_LIMIT, 1)));
    taiheStruct::Form form { "openharmony.form", 1, "name", "bundle", "ability", "module", {} };
    form.details.emplace(std::move(details));
    UnifiedRecordTaihe record;
    record.AddEntry("openharmony.form", ChannelValue::make_form(std::move(form)));
    ASSERT_TRUE(env_.errors.empty());
    EXPECT_EQ(std::string(record.GetType()), "openharmony.form");
}

/**
 * @tc.name: ConvertEntryValue001
 * @tc.desc: Verify that invalid handles and excessive nesting are distinct from an explicit null value.
 * @tc.type: FUNC
 */
HWTEST_F(TaiheArrayTest, ConvertEntryValue001, TestSize.Level1)
{
    UnifiedRecordTaihe record;
    auto initial = record.value_;
    record.AddEntry("custom", ChannelValue::make_object(0));
    EXPECT_EQ(record.value_, initial);
    EXPECT_EQ(env_.errors, std::vector<int32_t> { PARAMETERSERROR });
    ani_status error = ANI_OK;
    auto value = RecordData::make_nullType();
    EXPECT_TRUE(std::holds_alternative<std::nullptr_t>(ConvertRecordData(&env_, value, MAX_RECURSIVE + 1)));
    ConvertRecordData(&env_, value, MAX_RECURSIVE + 1, &error);
    EXPECT_EQ(error, ANI_ERROR);
}
} // namespace OHOS::UDMF
