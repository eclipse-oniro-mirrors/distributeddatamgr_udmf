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

#include "ani_common_want.h"
#include "pixel_map_taihe_ani.h"
#include "udmf_client.h"
#include "virtual_entry_taihe.h"

namespace OHOS::UDMF {
UdmfClient &UdmfClient::GetInstance()
{
    static UdmfClient client;
    return client;
}

Status UdmfClient::SetAppShareOption(const std::string &, enum ShareOptions)
{
    return CurrentEnv().shareStatus;
}

Status UdmfClient::PushDelayData(const std::string &, UnifiedData &)
{
    ADD_FAILURE() << "Invalid delayed data reached the client";
    return E_INVALID_PARAMETERS;
}

bool VirtualEntryTaihe::Attach(ani_env *, uintptr_t, const std::shared_ptr<File> &)
{
    return false;
}
} // namespace OHOS::UDMF

namespace OHOS::Media {
ani_object PixelMapTaiheAni::CreateEtsPixelMap(ani_env *, std::shared_ptr<PixelMap>)
{
    ++UDMF::CurrentEnv().pixelCalls;
    return UDMF::CurrentEnv().object;
}

std::shared_ptr<PixelMap> PixelMapTaiheAni::GetNativePixelMap(ani_env *, ani_object)
{
    ++UDMF::CurrentEnv().pixelCalls;
    return nullptr;
}
} // namespace OHOS::Media

namespace OHOS::AppExecFwk {
bool UnwrapWant(ani_env *, ani_object, AAFwk::Want &)
{
    ++UDMF::CurrentEnv().wantCalls;
    return UDMF::CurrentEnv().validWant;
}

ani_object WrapWant(ani_env *, const AAFwk::Want &)
{
    return UDMF::CurrentEnv().object;
}

ani_ref WrapWantParams(ani_env *, const AAFwk::WantParams &)
{
    return UDMF::CurrentEnv().object;
}
} // namespace OHOS::AppExecFwk
