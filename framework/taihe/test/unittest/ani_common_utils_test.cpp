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

using namespace testing::ext;

namespace OHOS::UDMF {
namespace {
constexpr ani_int OVER_LIMIT = 100 * 1024 * 1024 + 1;
class AniCommonUtilsTest : public TaiheTest {
protected:
    void SetUp() override
    {
        TaiheTest::SetUp();
        env_.api.Object_GetPropertyByName_Int = [](ani_env *, ani_object, const char *key, ani_int *out) {
            *out = std::string_view(key) == "byteLength" ? CurrentEnv().viewLength : 1;
            return ANI_OK;
        };
        env_.api.ArrayBuffer_GetInfo = [](ani_env *env, ani_arraybuffer, void **data, size_t *length) {
            auto mock = static_cast<AniEnvMock *>(env);
            *data = mock->buffer;
            *length = mock->length;
            return ANI_OK;
        };
    }
};
} // namespace

/**
 * @tc.name: GetArrayBuffer001
 * @tc.desc: Verify that conversion copies the buffer bytes and clears the output for an empty buffer.
 * @tc.type: FUNC
 */
HWTEST_F(AniCommonUtilsTest, GetArrayBuffer001, TestSize.Level1)
{
    std::vector<uint8_t> data { 7, 11, 13 };
    std::vector<uint8_t> out;
    env_.buffer = data.data();
    env_.length = data.size();
    ASSERT_EQ(GetArrayBuffer(&env_, env_.object, out), ANI_OK);
    EXPECT_EQ(out, data);
    env_.length = 0;
    env_.buffer = nullptr;
    EXPECT_EQ(GetArrayBuffer(&env_, env_.object, out), ANI_OK);
    EXPECT_TRUE(out.empty());
}

/**
 * @tc.name: GetArrayBuffer002
 * @tc.desc: Verify that a null data pointer with a nonzero length leaves the output unchanged.
 * @tc.type: FUNC
 */
HWTEST_F(AniCommonUtilsTest, GetArrayBuffer002, TestSize.Level1)
{
    std::vector<uint8_t> out { 9 };
    for (size_t length : { 1, OVER_LIMIT }) {
        env_.length = length;
        EXPECT_EQ(GetArrayBuffer(&env_, env_.object, out), ANI_OUT_OF_RANGE);
        EXPECT_EQ(out, std::vector<uint8_t> { 9 });
    }
}

/**
 * @tc.name: GetUint8Array001
 * @tc.desc: Verify that conversion respects the view offset and length and clears an empty view.
 * @tc.type: FUNC
 */
HWTEST_F(AniCommonUtilsTest, GetUint8Array001, TestSize.Level1)
{
    std::vector<uint8_t> bytes { 2, 3, 5 };
    std::vector<uint8_t> out;
    env_.length = bytes.size();
    env_.buffer = bytes.data();
    env_.viewLength = 2;
    ASSERT_EQ(GetUint8Array(&env_, env_.object, out), ANI_OK);
    EXPECT_EQ(out, (std::vector<uint8_t> { 3, 5 }));
    env_.viewLength = 0;
    EXPECT_EQ(GetUint8Array(&env_, env_.object, out), ANI_OK);
    EXPECT_TRUE(out.empty());
}

/**
 * @tc.name: GetUint8Array002
 * @tc.desc: Verify that nonempty views with null backing data return ANI_OUT_OF_RANGE.
 * @tc.type: FUNC
 */
HWTEST_F(AniCommonUtilsTest, GetUint8Array002, TestSize.Level1)
{
    std::vector<uint8_t> out;
    env_.length = OVER_LIMIT + 1;
    for (ani_int length : { 1, OVER_LIMIT }) {
        env_.viewLength = length;
        EXPECT_EQ(GetUint8Array(&env_, env_.object, out), ANI_OUT_OF_RANGE);
        EXPECT_TRUE(out.empty());
    }
}

/**
 * @tc.name: SetArrayBuffer001
 * @tc.desc: Verify that allocation errors propagate and a successful allocation with null data fails.
 * @tc.type: FUNC
 */
HWTEST_F(AniCommonUtilsTest, SetArrayBuffer001, TestSize.Level1)
{
    ani_arraybuffer result {};
    env_.api.CreateArrayBuffer = [](ani_env *, size_t, void **, ani_arraybuffer *) { return ANI_OUT_OF_RANGE; };
    EXPECT_EQ(SetArrayBuffer(&env_, { 1 }, result), ANI_OUT_OF_RANGE);
    env_.api.CreateArrayBuffer = [](ani_env *, size_t, void **data, ani_arraybuffer *) {
        *data = nullptr;
        return ANI_OK;
    };
    EXPECT_EQ(SetArrayBuffer(&env_, { 1 }, result), ANI_ERROR);
}

/**
 * @tc.name: SetSet001
 * @tc.desc: Verify that array initialization and insertion errors prevent set creation.
 * @tc.type: FUNC
 */
HWTEST_F(AniCommonUtilsTest, SetSet001, TestSize.Level1)
{
    std::set<std::string> types { "general.text" };
    ani_object out {};
    auto original = env_.api;
    env_.api.GetUndefined = [](ani_env *, ani_ref *) { return ANI_ERROR; };
    EXPECT_EQ(SetSet(&env_, types, out), ANI_ERROR);
    env_.api = original;
    env_.api.Array_New = [](ani_env *, ani_size, ani_ref, ani_array *) { return ANI_OUT_OF_RANGE; };
    EXPECT_EQ(SetSet(&env_, types, out), ANI_OUT_OF_RANGE);
    env_.api = original;
    env_.api.Array_Set = [](ani_env *, ani_array, ani_size, ani_ref) { return ANI_ERROR; };
    EXPECT_EQ(SetSet(&env_, types, out), ANI_ERROR);
    EXPECT_EQ(env_.objectCount, 0);
    env_.api = original;
    ASSERT_EQ(SetSet(&env_, types, out), ANI_OK);
    EXPECT_EQ(out, env_.object);
}

/**
 * @tc.name: GetObjectKeys001
 * @tc.desc: Verify that class lookup failure returns no keys and an unreadable key is skipped.
 * @tc.type: FUNC
 */
HWTEST_F(AniCommonUtilsTest, GetObjectKeys001, TestSize.Level1)
{
    env_.api.FindClass = [](ani_env *, const char *, ani_class *) { return ANI_ERROR; };
    EXPECT_TRUE(GetObjectKeys(&env_, env_.object).empty());
    env_.api.FindClass = [](ani_env *, const char *, ani_class *out) {
        *out = CurrentEnv().Handle<ani_class>();
        return ANI_OK;
    };
    env_.api.Class_CallStaticMethodByName_Ref_V = [](ani_env *, ani_class, const char *, const char *,
        ani_ref *out, va_list) {
        *out = CurrentEnv().object;
        return ANI_OK;
    };
    env_.api.Array_GetLength = [](ani_env *, ani_array, ani_size *size) {
        *size = 2;
        return ANI_OK;
    };
    env_.api.Array_Get = [](ani_env *, ani_array, ani_size index, ani_ref *out) {
        *out = CurrentEnv().object;
        return index == 0 ? ANI_ERROR : ANI_OK;
    };
    env_.api.String_GetUTF8Size = [](ani_env *, ani_string, ani_size *size) {
        *size = 1;
        return ANI_OK;
    };
    env_.api.String_GetUTF8 = [](ani_env *, ani_string, char *data, ani_size capacity, ani_size *size) {
        if (capacity < 2) {
            return ANI_OUT_OF_RANGE;
        }
        data[0] = 'x';
        *size = 1;
        return ANI_OK;
    };
    EXPECT_EQ(GetObjectKeys(&env_, env_.object), std::vector<std::string> { "x" });
}

/**
 * @tc.name: GetMap001
 * @tc.desc: Verify that iterator errors propagate and a completed iterator yields an empty map.
 * @tc.type: FUNC
 */
HWTEST_F(AniCommonUtilsTest, GetMap001, TestSize.Level1)
{
    std::shared_ptr<Object> result;
    env_.api.Object_CallMethodByName_Ref_V = [](ani_env *, ani_object, const char *name, const char *, ani_ref *out,
        va_list) {
        *out = CurrentEnv().object;
        return std::string_view(name) == "next" ? ANI_OUT_OF_RANGE : ANI_OK;
    };
    EXPECT_EQ(GetMap(&env_, env_.object, result, 0), ANI_OUT_OF_RANGE);
    env_.api.Object_CallMethodByName_Ref_V = [](ani_env *, ani_object, const char *, const char *, ani_ref *out,
        va_list) {
        *out = CurrentEnv().object;
        return ANI_OK;
    };
    env_.api.Object_GetFieldByName_Boolean = [](ani_env *, ani_object, const char *, ani_boolean *) {
        return ANI_ERROR;
    };
    EXPECT_EQ(GetMap(&env_, env_.object, result, 0), ANI_ERROR);
    env_.api.Object_GetFieldByName_Boolean = [](ani_env *, ani_object, const char *, ani_boolean *done) {
        *done = ANI_TRUE;
        return ANI_OK;
    };
    ASSERT_EQ(GetMap(&env_, env_.object, result, 0), ANI_OK);
    ASSERT_TRUE(result);
    EXPECT_TRUE(result->value_.empty());
}

/**
 * @tc.name: SaveCallback001
 * @tc.desc: Verify that callback references are independent and released with their last owner.
 * @tc.type: FUNC
 */
HWTEST_F(AniCommonUtilsTest, SaveCallback001, TestSize.Level1)
{
    auto callback = env_.Handle<ani_fn_object>();
    auto first = SaveCallback(&env_, callback);
    ASSERT_TRUE(first);
    EXPECT_FALSE(SaveCallback(&env_, nullptr));
    env_.undefined = callback;
    EXPECT_FALSE(SaveCallback(&env_, callback));
    env_.undefined = nullptr;
    auto second = SaveCallback(&env_, callback);
    ASSERT_TRUE(second);
    auto copy = first;
    first.reset();
    EXPECT_EQ(env_.releases, 0);
    second.reset();
    EXPECT_EQ(env_.releases, 1);
    copy.reset();
    EXPECT_EQ(env_.releases, 2);
}

/**
 * @tc.name: SaveCallback002
 * @tc.desc: Verify that cleanup skips deletion without an environment and does not retry a failed deletion.
 * @tc.type: FUNC
 */
HWTEST_F(AniCommonUtilsTest, SaveCallback002, TestSize.Level1)
{
    auto first = SaveCallback(&env_, env_.Handle<ani_fn_object>());
    auto second = SaveCallback(&env_, env_.Handle<ani_fn_object>());
    ASSERT_TRUE(first);
    ASSERT_TRUE(second);
    env_.api.GlobalReference_Delete = [](ani_env *, ani_ref) {
        ++CurrentEnv().releases;
        return ANI_ERROR;
    };
    first.reset();
    EXPECT_EQ(env_.releases, 1);
    env_.vmApi.GetEnv = [](ani_vm *, uint32_t, ani_env **) { return ANI_ERROR; };
    env_.vmApi.AttachCurrentThread = [](ani_vm *, const ani_options *, uint32_t, ani_env **) { return ANI_ERROR; };
    second.reset();
    EXPECT_EQ(env_.releases, 1);
}
} // namespace OHOS::UDMF
