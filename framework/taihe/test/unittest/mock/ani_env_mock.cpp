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

#include "ani_env_mock.h"

#include <string_view>
#include "taihe/runtime.hpp"

namespace OHOS::UDMF {
namespace {
thread_local AniEnvMock *g_current = nullptr;
}

void TaiheTest::SetUp()
{
    g_current = &env_;
}

void TaiheTest::TearDown()
{
    g_current = nullptr;
}

AniEnvMock &CurrentEnv()
{
    return *g_current;
}

AniEnvMock::AniEnvMock()
{
    c_api = &api;
    vm.c_api = &vmApi;
    InitObjects();
    InitCallbacks();
    InitArrays();
}

void AniEnvMock::InitObjects()
{
    api.FindClass = [](ani_env *, const char *, ani_class *out) {
        *out = CurrentEnv().Handle<ani_class>();
        return ANI_OK;
    };
    api.Class_FindMethod = [](ani_env *, ani_class, const char *, const char *, ani_method *out) {
        *out = CurrentEnv().Handle<ani_method>();
        return ANI_OK;
    };
    api.Object_New_V = [](ani_env *, ani_class, ani_method, ani_object *out, va_list) {
        ++CurrentEnv().objectCount;
        *out = CurrentEnv().object;
        return ANI_OK;
    };
    api.FindEnum = [](ani_env *, const char *, ani_enum *out) {
        *out = CurrentEnv().Handle<ani_enum>();
        return ANI_OK;
    };
    api.Enum_GetEnumItemByIndex = [](ani_env *, ani_enum, ani_size index, ani_enum_item *out) {
        CurrentEnv().enumIndex = index;
        *out = CurrentEnv().Handle<ani_enum_item>();
        return ANI_OK;
    };
    api.EnumItem_GetValue_Int = [](ani_env *, ani_enum_item, ani_int *out) {
        *out = static_cast<ani_int>(ProgressIndicator::DEFAULT);
        return ANI_OK;
    };
    api.Object_GetPropertyByName_Ref = [](ani_env *, ani_object, const char *name, ani_ref *out) {
        std::string_view property(name);
        if (property == "progressIndicator") {
            *out = CurrentEnv().indicator;
        } else if (property == "dataProgressListener" || property == "loadHandler" || property == "buffer") {
            *out = CurrentEnv().callback;
        } else {
            *out = nullptr;
        }
        return ANI_OK;
    };
    api.Reference_IsNull = [](ani_env *, ani_ref value, ani_boolean *out) {
        *out = value == nullptr;
        return ANI_OK;
    };
    api.Reference_IsUndefined = [](ani_env *, ani_ref value, ani_boolean *out) {
        *out = value == CurrentEnv().undefined;
        return ANI_OK;
    };
}

void AniEnvMock::InitCallbacks()
{
    api.GetVM = [](ani_env *, ani_vm **out) {
        *out = &CurrentEnv().vm;
        return ANI_OK;
    };
    vmApi.GetEnv = [](ani_vm *, uint32_t, ani_env **out) {
        *out = &CurrentEnv();
        return ANI_OK;
    };
    vmApi.AttachCurrentThread = [](ani_vm *, const ani_options *, uint32_t, ani_env **out) {
        ++CurrentEnv().attaches;
        *out = &CurrentEnv();
        return ANI_OK;
    };
    vmApi.DetachCurrentThread = [](ani_vm *) { return ANI_OK; };
    api.GlobalReference_Create = [](ani_env *, ani_ref value, ani_ref *out) {
        *out = value;
        return ANI_OK;
    };
    api.GlobalReference_Delete = [](ani_env *, ani_ref) {
        ++CurrentEnv().releases;
        return ANI_OK;
    };
    api.FunctionalObject_Call = [](ani_env *, ani_fn_object, ani_size, ani_ref *, ani_ref *out) {
        ++CurrentEnv().calls;
        *out = nullptr;
        return ANI_OK;
    };
}

void AniEnvMock::InitArrays()
{
    api.GetUndefined = [](ani_env *, ani_ref *out) {
        *out = CurrentEnv().undefined;
        return ANI_OK;
    };
    api.Array_New = [](ani_env *, ani_size, ani_ref, ani_array *out) {
        *out = CurrentEnv().Handle<ani_array>();
        return ANI_OK;
    };
    api.Array_Set = [](ani_env *, ani_array, ani_size, ani_ref) { return ANI_OK; };
    api.String_NewUTF8 = [](ani_env *, const char *, ani_size, ani_string *out) {
        *out = CurrentEnv().Handle<ani_string>();
        return ANI_OK;
    };
}
} // namespace OHOS::UDMF

namespace taihe {
ani_env *get_env()
{
    return &OHOS::UDMF::CurrentEnv();
}

void set_business_error(int32_t code, common_string_view)
{
    OHOS::UDMF::CurrentEnv().errors.push_back(code);
}
} // namespace taihe
