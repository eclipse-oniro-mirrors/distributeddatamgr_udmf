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

#define LOG_TAG "GET_DDATA_PARAMS_TAIHE"

#include "ani_common_utils.h"
#include "get_data_params_taihe.h"
#include "logger.h"
#include "udmf_ani_converter_utils.h"

namespace OHOS {
namespace UDMF {
namespace {
struct ProgressCallback {
    ~ProgressCallback()
    {
        if (callback == nullptr) {
            return;
        }
        ScopedAniEnv scopedEnv(vm);
        auto env = scopedEnv.Get();
        if (env != nullptr) {
            env->GlobalReference_Delete(callback);
        } else {
            LOG_ERROR(UDMF_ANI, "Cannot release progress listener");
        }
    }

    ani_vm *vm = nullptr;
    ani_ref callback = nullptr;
};
} // namespace

bool GetDataParamsTaihe::Convert2NativeValue(ani_env *env, ani_object in,
    GetDataParams &getDataParams, const std::string &key)
{
    if (!SetProgressIndicator(env, in, getDataParams)) {
        LOG_ERROR(UDMF_ANI, "SetProgressIndicator failed.");
    }
    ani_ref dataProgressListener;
    auto status = env->Object_GetPropertyByName_Ref(in, "dataProgressListener", &dataProgressListener);
    if (status != ANI_OK) {
        LOG_ERROR(UDMF_ANI, "Object_GetPropertyByName_Ref failed.");
        return false;
    }
    if (!SetProgressListener(env, getDataParams, static_cast<ani_fn_object>(dataProgressListener), key)) {
        LOG_ERROR(UDMF_ANI, "SetProgressListener failed.");
        return false;
    }
    if (!SetDestUri(env, in, getDataParams)) {
        LOG_ERROR(UDMF_ANI, "SetDestUri failed.");
    }
    if (!SetFileConflictOptions(env, in, getDataParams)) {
        LOG_ERROR(UDMF_ANI, "SetFileConflictOptions failed.");
    }
    if (!SetAcceptableInfo(env, in, getDataParams)) {
        LOG_ERROR(UDMF_ANI, "SetAcceptableInfo failed.");
    }
    return true;
}

bool GetDataParamsTaihe::SetProgressIndicator(ani_env *env, ani_object in, GetDataParams &getDataParams)
{
    ani_ref progressIndicator {};
    auto status = env->Object_GetPropertyByName_Ref(in, "progressIndicator", &progressIndicator);
    if (status != ANI_OK) {
        LOG_ERROR(UDMF_ANI, "Object_GetPropertyByName_Ref failed.");
        return false;
    }
    if (!progressIndicator || IsNullOrUndefined(env, static_cast<ani_object>(progressIndicator))) {
        LOG_ERROR(UDMF_ANI, "progressIndicator is null or undefined.");
        return false;
    }
    ani_int progressIndicatorValue;
    status = env->EnumItem_GetValue_Int(static_cast<ani_enum_item>(progressIndicator), &progressIndicatorValue);
    if (status != ANI_OK) {
        LOG_ERROR(UDMF_ANI, "EnumItem_GetValue_Int failed.");
        return false;
    }
    getDataParams.progressIndicator = static_cast<ProgressIndicator>(progressIndicatorValue);
    return true;
}

bool GetDataParamsTaihe::SetDestUri(ani_env *env, ani_object in, GetDataParams &getDataParams)
{
    ani_ref destUri;
    auto status = env->Object_GetPropertyByName_Ref(in, "destUri", &destUri);
    if (status != ANI_OK) {
        LOG_ERROR(UDMF_ANI, "Object_GetPropertyByName_Ref failed.");
        return false;
    }
    if (IsNullOrUndefined(env, static_cast<ani_object>(destUri))) {
        LOG_ERROR(UDMF_ANI, "destUri is null or undefined.");
        return false;
    }
    ani_size destUriLength;
    status = env->String_GetUTF8Size(static_cast<ani_string>(destUri), &destUriLength);
    if (status != ANI_OK) {
        LOG_ERROR(UDMF_ANI, "String_GetUTF8Size failed.");
        return false;
    }
    std::vector<char> destUriChars(destUriLength + 1);
    char *utf8Buffer = destUriChars.data();
    ani_size bytesWritten = 0;
    status = env->String_GetUTF8(static_cast<ani_string>(destUri), utf8Buffer, destUriLength + 1, &bytesWritten);
    if (status != ANI_OK) {
        LOG_ERROR(UDMF_ANI, "String_GetUTF8 failed.");
        return false;
    }
    utf8Buffer[bytesWritten] = '\0';
    getDataParams.destUri = std::string(utf8Buffer);
    return true;
}

bool GetDataParamsTaihe::SetFileConflictOptions(ani_env *env, ani_object in, GetDataParams &getDataParams)
{
    ani_ref fileConflictOptions;
    auto status = env->Object_GetPropertyByName_Ref(in, "fileConflictOptions", &fileConflictOptions);
    if (status != ANI_OK) {
        LOG_ERROR(UDMF_ANI, "Object_GetPropertyByName_Ref failed.");
        return false;
    }
    if (IsNullOrUndefined(env, static_cast<ani_object>(fileConflictOptions))) {
        LOG_ERROR(UDMF_ANI, "fileConflictOptions is null or undefined.");
        return false;
    }
    ani_int fileConflictOptionsValue;
    status = env->EnumItem_GetValue_Int(static_cast<ani_enum_item>(fileConflictOptions), &fileConflictOptionsValue);
    if (status != ANI_OK) {
        LOG_ERROR(UDMF_ANI, "EnumItem_GetValue_Int failed.");
        return false;
    }
    getDataParams.fileConflictOptions = static_cast<FileConflictOptions>(fileConflictOptionsValue);
    return true;
}

bool GetDataParamsTaihe::SetAcceptableInfo(ani_env *env, ani_object in, GetDataParams &getDataParams)
{
    ani_ref acceptableInfo;
    auto status = env->Object_GetPropertyByName_Ref(in, "acceptableInfo", &acceptableInfo);
    if (status != ANI_OK) {
        LOG_ERROR(UDMF_ANI, "Object_GetPropertyByName_Ref failed.");
        return false;
    }
    ani_object dataLoadInfo = static_cast<ani_object>(acceptableInfo);
    if (IsNullOrUndefined(env, dataLoadInfo)) {
        LOG_ERROR(UDMF_ANI, "dataLoadInfo is null or undefined.");
        return false;
    }
    status = GetAcceptableInfo(env, dataLoadInfo, getDataParams.acceptableInfo);
    if (status != ANI_OK) {
        LOG_ERROR(UDMF_ANI, "GetAcceptableInfo failed.");
        return false;
    }
    return true;
}

bool GetDataParamsTaihe::SetProgressListener(ani_env *env, GetDataParams &getDataParams,
    ani_fn_object callback, const std::string &)
{
    auto listener = std::make_shared<ProgressCallback>();
    if (!callback || IsNullOrUndefined(env, static_cast<ani_object>(callback)) ||
        env->GetVM(&listener->vm) != ANI_OK || listener->vm == nullptr ||
        env->GlobalReference_Create(callback, &listener->callback) != ANI_OK || !listener->callback) {
        LOG_ERROR(UDMF_ANI, "Create progress listener failed.");
        return false;
    }
    getDataParams.progressListener = [listener](ProgressInfo progressInfo, std::shared_ptr<UnifiedData> data) {
        ScopedAniEnv scopedEnv(listener->vm);
        auto workerEnv = scopedEnv.Get();
        if (workerEnv == nullptr) {
            LOG_ERROR(UDMF_ANI, "AttachCurrentThread failed.");
            return;
        }
        ani_object aniData = AniConverter::WrapUnifiedData(workerEnv, data);
        ani_object aniProgress = AniConverter::WrapProgressInfo(workerEnv, progressInfo);
        if (!aniProgress || !aniData) {
            LOG_ERROR(UDMF_ANI, "Failed to wrap progress notification.");
            return;
        }
        std::vector<ani_ref> listenerArgs({aniProgress, aniData});
        ani_ref result;
        auto status = workerEnv->FunctionalObject_Call(static_cast<ani_fn_object>(listener->callback),
            listenerArgs.size(), listenerArgs.data(), &result);
        if (status != ANI_OK) {
            LOG_ERROR(UDMF_ANI, "FunctionalObject_Call failed, status=%{public}d", status);
        }
    };
    return true;
}
} // namespace UDMF
} // namespace OHOS