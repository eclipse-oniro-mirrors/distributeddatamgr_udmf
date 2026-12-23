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

#ifndef UDMF_VIRTUAL_ENTRY_READ_CALLBACK_PROXY_H
#define UDMF_VIRTUAL_ENTRY_READ_CALLBACK_PROXY_H

#include "iremote_proxy.h"
#include "virtual_entry_read_callback.h"

namespace OHOS::UDMF {
int32_t WriteVirtualEntryReadResult(MessageParcel &parcel, int32_t status, const std::vector<uint8_t> &data);

class VirtualEntryReadCallbackProxy final : public IRemoteProxy<IVirtualEntryReadCallback> {
public:
    explicit VirtualEntryReadCallbackProxy(const sptr<IRemoteObject> &object) : IRemoteProxy(object) {}

    int32_t OnResult(int32_t status, const std::vector<uint8_t> &data) override;
};
} // namespace OHOS::UDMF

#endif // UDMF_VIRTUAL_ENTRY_READ_CALLBACK_PROXY_H
