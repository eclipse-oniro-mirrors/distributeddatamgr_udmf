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
#include "data_load_params_taihe.h"
#include "get_data_params_taihe.h"
#include "udmf_ani_converter_utils.h"
#include "unified_data_taihe.h"

using namespace testing::ext;

namespace OHOS::UDMF {
class TaiheCallbackTest : public TaiheTest {
protected:
    bool RegisterProgress(GetDataParams &params)
    {
        return GetDataParamsTaihe::Convert2NativeValue(&env_, env_.object, params, "progress");
    }

    void CheckRegistrationFailure()
    {
        GetDataParams progress {};
        EXPECT_FALSE(RegisterProgress(progress));
        EXPECT_FALSE(progress.progressListener);
        DataLoadParams load {};
        EXPECT_FALSE(DataLoadParamsTaihe::Convert2NativeValue(&env_, env_.object, load));
        EXPECT_FALSE(load.loadHandler);
        auto params = AniConverter::UnwrapDataLoadParams(&env_, env_.object);
        EXPECT_TRUE(params.dataLoadInfo.sequenceKey.empty());
        EXPECT_FALSE(params.loadHandler);
        EXPECT_EQ(env_.attaches, 0);
        EXPECT_EQ(env_.calls, 0);
    }
};

/**
 * @tc.name: WrapProgressInfo001
 * @tc.desc: Verify that each supported progress status maps to the expected ANI enum index.
 * @tc.type: FUNC
 */
HWTEST_F(TaiheCallbackTest, WrapProgressInfo001, TestSize.Level1)
{
    ProgressInfo info {};
    ani_size index = 0;
    for (auto status : { FINISHED, PROCESSING, CANCEL, INNER_ERROR, INVALID_PARAMETERS, DATA_NOT_FOUND,
        SYNC_FAILED, COPY_FILE_FAILED }) {
        info.progressStatus = status;
        ASSERT_EQ(AniConverter::WrapProgressInfo(&env_, info), env_.object);
        EXPECT_EQ(env_.enumIndex, index);
        ++index;
    }
}

/**
 * @tc.name: WrapProgressInfo002
 * @tc.desc: Verify that invalid statuses and enum lookup failures prevent progress object creation.
 * @tc.type: FUNC
 */
HWTEST_F(TaiheCallbackTest, WrapProgressInfo002, TestSize.Level1)
{
    ProgressInfo info {};
    info.progressStatus = -1;
    EXPECT_EQ(AniConverter::WrapProgressInfo(&env_, info), nullptr);
    info.progressStatus = PROCESSING;
    auto find = env_.api.FindEnum;
    env_.api.FindEnum = [](ani_env *, const char *, ani_enum *) { return ANI_ERROR; };
    EXPECT_EQ(AniConverter::WrapProgressInfo(&env_, info), nullptr);
    env_.api.FindEnum = find;
    env_.api.Enum_GetEnumItemByIndex = [](ani_env *, ani_enum, ani_size, ani_enum_item *) { return ANI_ERROR; };
    EXPECT_EQ(AniConverter::WrapProgressInfo(&env_, info), nullptr);
    EXPECT_EQ(env_.objectCount, 0);
}

/**
 * @tc.name: SetProgressIndicator001
 * @tc.desc: Verify that null and undefined indicators map to NONE and a valid indicator retains its value.
 * @tc.type: FUNC
 */
HWTEST_F(TaiheCallbackTest, SetProgressIndicator001, TestSize.Level1)
{
    GetDataParams params {};
    env_.indicator = nullptr;
    ASSERT_TRUE(RegisterProgress(params));
    EXPECT_EQ(params.progressIndicator, ProgressIndicator::NONE);
    env_.indicator = reinterpret_cast<ani_ref>(&params);
    env_.undefined = env_.indicator;
    ASSERT_TRUE(RegisterProgress(params));
    EXPECT_EQ(params.progressIndicator, ProgressIndicator::NONE);
    env_.undefined = nullptr;
    ASSERT_TRUE(RegisterProgress(params));
    EXPECT_EQ(params.progressIndicator, ProgressIndicator::DEFAULT);
}

/**
 * @tc.name: SetProgressListener001
 * @tc.desc: Verify that null and undefined callbacks leave the progress listener unset.
 * @tc.type: FUNC
 */
HWTEST_F(TaiheCallbackTest, SetProgressListener001, TestSize.Level1)
{
    GetDataParams params {};
    env_.callback = nullptr;
    EXPECT_FALSE(RegisterProgress(params));
    env_.callback = env_.object;
    env_.undefined = env_.callback;
    EXPECT_FALSE(RegisterProgress(params));
    EXPECT_FALSE(params.progressListener);
}

/**
 * @tc.name: RegisterCallback001
 * @tc.desc: Verify that a failed VM lookup or a null VM prevents progress and load callbacks from running.
 * @tc.type: FUNC
 */
HWTEST_F(TaiheCallbackTest, RegisterCallback001, TestSize.Level1)
{
    env_.api.GetVM = [](ani_env *, ani_vm **) { return ANI_ERROR; };
    CheckRegistrationFailure();
    env_.api.GetVM = [](ani_env *, ani_vm **vm) {
        *vm = nullptr;
        return ANI_OK;
    };
    CheckRegistrationFailure();
}

/**
 * @tc.name: RegisterCallback002
 * @tc.desc: Verify that failed or null global references prevent callback registration.
 * @tc.type: FUNC
 */
HWTEST_F(TaiheCallbackTest, RegisterCallback002, TestSize.Level1)
{
    env_.api.GlobalReference_Create = [](ani_env *, ani_ref, ani_ref *) { return ANI_ERROR; };
    CheckRegistrationFailure();
    env_.api.GlobalReference_Create = [](ani_env *, ani_ref, ani_ref *out) {
        *out = nullptr;
        return ANI_OK;
    };
    CheckRegistrationFailure();
}

/**
 * @tc.name: SetProgressListener002
 * @tc.desc: Verify that only valid progress data is delivered and the last listener releases the reference.
 * @tc.type: FUNC
 */
HWTEST_F(TaiheCallbackTest, SetProgressListener002, TestSize.Level1)
{
    GetDataParams params {};
    ASSERT_TRUE(RegisterProgress(params));
    ASSERT_TRUE(params.progressListener);
    UnifiedDataTaihe wrapped;
    env_.inner = reinterpret_cast<ani_long>(&wrapped);
    env_.api.Object_CallMethodByName_Long_V = [](ani_env *, ani_object, const char *, const char *, ani_long *out,
        va_list) {
        *out = CurrentEnv().inner;
        return ANI_OK;
    };
    ProgressInfo info {};
    info.progressStatus = -1;
    params.progressListener(info, nullptr);
    EXPECT_EQ(env_.calls, 0);
    info.progressStatus = PROCESSING;
    auto find = env_.api.FindClass;
    env_.api.FindClass = [](ani_env *, const char *name, ani_class *out) {
        if (std::string_view(name).find("UnifiedData") != std::string_view::npos) {
            return ANI_ERROR;
        }
        *out = CurrentEnv().Handle<ani_class>();
        return ANI_OK;
    };
    auto data = std::make_shared<UnifiedData>();
    params.progressListener(info, data);
    EXPECT_EQ(env_.calls, 0);
    env_.api.FindClass = find;
    info.progressStatus = FINISHED;
    env_.api.FunctionalObject_Call = [](ani_env *, ani_fn_object, ani_size count, ani_ref *args, ani_ref *out) {
        EXPECT_EQ(count, 2u);
        if (count == 2) {
            EXPECT_EQ(args[1], CurrentEnv().object);
        }
        ++CurrentEnv().calls;
        *out = nullptr;
        return ANI_OK;
    };
    params.progressListener(info, data);
    EXPECT_EQ(wrapped.value_, data);
    EXPECT_EQ(env_.calls, 1);
    auto copy = params.progressListener;
    params.progressListener = nullptr;
    EXPECT_EQ(env_.releases, 0);
    copy = nullptr;
    EXPECT_EQ(env_.releases, 1);
}

/**
 * @tc.name: SetProgressListener003
 * @tc.desc: Verify that progress and failure notifications without data pass an ArkTS null reference.
 * @tc.type: FUNC
 */
HWTEST_F(TaiheCallbackTest, SetProgressListener003, TestSize.Level1)
{
    GetDataParams params {};
    ASSERT_TRUE(RegisterProgress(params));
    ASSERT_TRUE(params.progressListener);
    env_.api.GetNull = [](ani_env *, ani_ref *out) {
        *out = reinterpret_cast<ani_ref>(&CurrentEnv().vm);
        return ANI_OK;
    };
    env_.api.Object_CallMethodByName_Long_V = [](ani_env *, ani_object, const char *, const char *, ani_long *,
        va_list) {
        ADD_FAILURE() << "Absent data must not be wrapped";
        return ANI_ERROR;
    };
    env_.api.FunctionalObject_Call = [](ani_env *, ani_fn_object, ani_size count, ani_ref *args, ani_ref *out) {
        EXPECT_EQ(count, 2u);
        if (count == 2) {
            EXPECT_EQ(args[1], reinterpret_cast<ani_ref>(&CurrentEnv().vm));
        }
        ++CurrentEnv().calls;
        *out = nullptr;
        return ANI_OK;
    };
    ProgressInfo info {};
    for (auto status : { PROCESSING, INNER_ERROR }) {
        info.progressStatus = status;
        params.progressListener(info, nullptr);
    }
    EXPECT_EQ(env_.calls, 2);
    env_.api.GetNull = [](ani_env *, ani_ref *) { return ANI_ERROR; };
    params.progressListener(info, nullptr);
    EXPECT_EQ(env_.calls, 2);
}

/**
 * @tc.name: SetProgressListener004
 * @tc.desc: Verify that an incomplete UnifiedData wrapper is never delivered as a successful result.
 * @tc.type: FUNC
 */
HWTEST_F(TaiheCallbackTest, SetProgressListener004, TestSize.Level1)
{
    GetDataParams params {};
    ASSERT_TRUE(RegisterProgress(params));
    ASSERT_TRUE(params.progressListener);
    ProgressInfo info {};
    info.progressStatus = FINISHED;
    auto data = std::make_shared<UnifiedData>();
    env_.api.Object_CallMethodByName_Long_V = [](ani_env *, ani_object, const char *, const char *, ani_long *,
        va_list) {
        return ANI_ERROR;
    };
    params.progressListener(info, data);
    env_.api.Object_CallMethodByName_Long_V = [](ani_env *, ani_object, const char *, const char *, ani_long *out,
        va_list) {
        *out = 0;
        return ANI_OK;
    };
    params.progressListener(info, data);
    EXPECT_EQ(env_.calls, 0);
}

/**
 * @tc.name: TryWrapUnifiedData001
 * @tc.desc: Verify that a failed constructor or a missing object stops conversion before getInner is called.
 * @tc.type: FUNC
 */
HWTEST_F(TaiheCallbackTest, TryWrapUnifiedData001, TestSize.Level1)
{
    auto data = std::make_shared<UnifiedData>();
    ani_object result = nullptr;
    env_.api.Object_CallMethodByName_Long_V = [](ani_env *, ani_object, const char *, const char *, ani_long *,
        va_list) {
        ADD_FAILURE() << "Cannot get the native instance without an object";
        return ANI_ERROR;
    };
    auto findMethod = env_.api.Class_FindMethod;
    env_.api.Class_FindMethod = [](ani_env *, ani_class, const char *, const char *, ani_method *) {
        return ANI_ERROR;
    };
    EXPECT_FALSE(AniConverter::TryWrapUnifiedData(&env_, data, result));
    env_.api.Class_FindMethod = findMethod;
    env_.api.Object_New_V = [](ani_env *, ani_class, ani_method, ani_object *, va_list) { return ANI_ERROR; };
    EXPECT_FALSE(AniConverter::TryWrapUnifiedData(&env_, data, result));
    env_.api.Object_New_V = [](ani_env *, ani_class, ani_method, ani_object *out, va_list) {
        *out = nullptr;
        return ANI_OK;
    };
    EXPECT_FALSE(AniConverter::TryWrapUnifiedData(&env_, data, result));
}

/**
 * @tc.name: SetLoadHandler001
 * @tc.desc: Verify that attachment failures allow a retry and the load callback runs and releases only once.
 * @tc.type: FUNC
 */
HWTEST_F(TaiheCallbackTest, SetLoadHandler001, TestSize.Level1)
{
    DataLoadParams params {};
    ASSERT_TRUE(DataLoadParamsTaihe::Convert2NativeValue(&env_, env_.object, params));
    ASSERT_TRUE(params.loadHandler);
    auto key = "udmf/" + params.dataLoadInfo.sequenceKey;
    auto attach = env_.vmApi.AttachCurrentThread;
    env_.vmApi.GetEnv = [](ani_vm *, uint32_t, ani_env **) { return ANI_ERROR; };
    env_.vmApi.AttachCurrentThread = [](ani_vm *, const ani_options *, uint32_t, ani_env **) { return ANI_ERROR; };
    params.loadHandler(key, {});
    env_.vmApi.AttachCurrentThread = [](ani_vm *, const ani_options *, uint32_t, ani_env **out) {
        *out = nullptr;
        return ANI_OK;
    };
    params.loadHandler(key, {});
    EXPECT_EQ(env_.calls, 0);
    EXPECT_EQ(env_.releases, 0);
    env_.vmApi.AttachCurrentThread = attach;
    params.loadHandler(key, {});
    params.loadHandler(key, {});
    EXPECT_EQ(env_.calls, 1);
    EXPECT_EQ(env_.releases, 1);
}

/**
 * @tc.name: SetLoadHandler002
 * @tc.desc: Verify that the last copy releases an unused callback even when its key was never requested.
 * @tc.type: FUNC
 */
HWTEST_F(TaiheCallbackTest, SetLoadHandler002, TestSize.Level1)
{
    auto params = AniConverter::UnwrapDataLoadParams(&env_, env_.object);
    ASSERT_TRUE(params.loadHandler);
    auto copy = params.loadHandler;
    params.loadHandler = nullptr;
    EXPECT_EQ(env_.releases, 0);
    copy = nullptr;
    EXPECT_EQ(env_.calls, 0);
    EXPECT_EQ(env_.releases, 1);
}

/**
 * @tc.name: SetLoadHandler003
 * @tc.desc: Verify cleanup after thread attachment fails and the request expires without a retry.
 * @tc.type: FUNC
 */
HWTEST_F(TaiheCallbackTest, SetLoadHandler003, TestSize.Level1)
{
    auto params = AniConverter::UnwrapDataLoadParams(&env_, env_.object);
    ASSERT_TRUE(params.loadHandler);
    auto getEnv = env_.vmApi.GetEnv;
    env_.vmApi.GetEnv = [](ani_vm *, uint32_t, ani_env **) { return ANI_ERROR; };
    env_.vmApi.AttachCurrentThread = [](ani_vm *, const ani_options *, uint32_t, ani_env **) { return ANI_ERROR; };
    params.loadHandler("udmf/" + params.dataLoadInfo.sequenceKey, {});
    EXPECT_EQ(env_.calls, 0);
    EXPECT_EQ(env_.releases, 0);
    env_.vmApi.GetEnv = getEnv;
    params.loadHandler = nullptr;
    EXPECT_EQ(env_.releases, 1);
}

/**
 * @tc.name: SetLoadHandler004
 * @tc.desc: Verify that a mismatched key cannot consume another request and copies share one invocation.
 * @tc.type: FUNC
 */
HWTEST_F(TaiheCallbackTest, SetLoadHandler004, TestSize.Level1)
{
    auto first = AniConverter::UnwrapDataLoadParams(&env_, env_.object);
    auto second = AniConverter::UnwrapDataLoadParams(&env_, env_.object);
    ASSERT_TRUE(first.loadHandler);
    ASSERT_TRUE(second.loadHandler);
    auto copy = first.loadHandler;
    copy("udmf/" + second.dataLoadInfo.sequenceKey, {});
    EXPECT_EQ(env_.calls, 0);
    copy("udmf/" + first.dataLoadInfo.sequenceKey, {});
    first.loadHandler("udmf/" + first.dataLoadInfo.sequenceKey, {});
    EXPECT_EQ(env_.calls, 1);
    EXPECT_EQ(env_.releases, 1);
    second.loadHandler("udmf/" + second.dataLoadInfo.sequenceKey, {});
    EXPECT_EQ(env_.calls, 2);
    EXPECT_EQ(env_.releases, 2);
}

/**
 * @tc.name: SetLoadHandler005
 * @tc.desc: Verify that a failed callback invocation consumes the request and releases its reference once.
 * @tc.type: FUNC
 */
HWTEST_F(TaiheCallbackTest, SetLoadHandler005, TestSize.Level1)
{
    auto params = AniConverter::UnwrapDataLoadParams(&env_, env_.object);
    ASSERT_TRUE(params.loadHandler);
    env_.api.FunctionalObject_Call = [](ani_env *, ani_fn_object, ani_size, ani_ref *, ani_ref *) {
        ++CurrentEnv().calls;
        return ANI_ERROR;
    };
    auto key = "udmf/" + params.dataLoadInfo.sequenceKey;
    params.loadHandler(key, {});
    params.loadHandler(key, {});
    params.loadHandler = nullptr;
    EXPECT_EQ(env_.calls, 1);
    EXPECT_EQ(env_.releases, 1);
}
} // namespace OHOS::UDMF
