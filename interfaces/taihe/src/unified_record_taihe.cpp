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

#define LOG_TAG "UDMF_TAIHE_UNIFIEDRECORD"

#include "ani_common_want.h"
#include "ani_common_utils.h"
#include "application_defined_record.h"
#include "audio.h"
#include "folder.h"
#include "html.h"
#include "image.h"
#include "link.h"
#include "logger.h"
#include "pixel_map_taihe_ani.h"
#include "plain_text.h"
#include "system_defined_appitem.h"
#include "system_defined_form.h"
#include "system_defined_pixelmap.h"
#include "taihe_common_utils.h"
#include "taihe/runtime.hpp"
#include "unified_record_taihe.h"
#include "video.h"
#include "virtual_entry_taihe.h"

namespace OHOS {
namespace UDMF {
namespace {
UDType GetNativeRecordType(const ::taihe::string_view &type)
{
    if (UtdUtils::IsValidUtdId(std::string(type))) {
        return static_cast<UDType>(UtdUtils::GetUtdEnumFromUtdId(std::string(type)));
    }
    return APPLICATION_DEFINED_RECORD;
}

uintptr_t GetVirtualEntryHandle(const ::taiheChannel::ValueType &value)
{
    if (value.get_tag() != ::taiheChannel::ValueType::tag_t::fileUri) {
        return 0;
    }
    const auto &fileUri = value.get_fileUri_ref();
    return fileUri.virtualEntry.has_value() ? fileUri.virtualEntry.value() : 0;
}

bool IsDetailsSizeValid(const taihe::optional<taihe::map<taihe::string, taiheStruct::DetailsValue>> &details)
{
    if (!details.has_value()) {
        return true;
    }
    for (const auto &item : details.value()) {
        if (item.second.get_tag() == taiheStruct::DetailsValue::tag_t::Uint8Array &&
            item.second.get_Uint8Array_ref().size() > MAX_DATA_BYTES) {
            return false;
        }
    }
    return true;
}

bool IsEntrySizeValid(const taiheChannel::ValueType &value)
{
    using Tag = taiheChannel::ValueType::tag_t;
    switch (value.get_tag()) {
        case Tag::ArrayBuffer:
            return value.get_ArrayBuffer_ref().size() <= MAX_DATA_BYTES;
        case Tag::form:
            return IsDetailsSizeValid(value.get_form_ref().details);
        case Tag::openHarmonyAppItem:
            return IsDetailsSizeValid(value.get_openHarmonyAppItem_ref().details);
        case Tag::fileUri:
            return IsDetailsSizeValid(value.get_fileUri_ref().details);
        case Tag::pixelMap:
            return IsDetailsSizeValid(value.get_pixelMap_ref().details);
        default:
            return true;
    }
}

bool ConvertEntryValue(const taihe::string_view &type, const taiheChannel::ValueType &value, ValueType &out)
{
    if (!IsEntrySizeValid(value)) {
        taihe::set_business_error(PARAMETERSERROR, "Byte array exceeds the maximum size.");
        return false;
    }
    ani_status error = ANI_OK;
    out = ConvertValueType(taihe::get_env(), type, value, &error);
    if (error != ANI_OK) {
        taihe::set_business_error(PARAMETERSERROR, "Failed to convert record value.");
        return false;
    }
    return true;
}
} // namespace

UnifiedRecordTaihe::UnifiedRecordTaihe()
{
    this->value_ = std::make_shared<UnifiedRecord>();
}

std::shared_ptr<UnifiedRecord> UnifiedRecordTaihe::GenerateNativeRecord(const ::taihe::string_view &type,
    ::taiheChannel::ValueType const& value)
{
    uintptr_t virtualEntry = GetVirtualEntryHandle(value);
    ValueType valueType;
    if (!ConvertEntryValue(type, value, valueType)) {
        return nullptr;
    }
    UDType utdType = GetNativeRecordType(type);
    std::map<UDType, std::function<std::shared_ptr<UnifiedRecord>(
        UDType, ValueType)>> constructors = {
        {TEXT, [](UDType type, ValueType value) { return std::make_shared<Text>(type, value); }},
        {PLAIN_TEXT, [](UDType type, ValueType value) { return std::make_shared<PlainText>(type, value); }},
        {HTML, [](UDType type, ValueType value) { return std::make_shared<Html>(type, value); }},
        {HYPERLINK, [](UDType type, ValueType value) { return std::make_shared<Link>(type, value); }},
        {FILE, [](UDType type, ValueType value) { return std::make_shared<File>(type, value); }},
        {IMAGE, [](UDType type, ValueType value) { return std::make_shared<Image>(type, value); }},
        {VIDEO, [](UDType type, ValueType value) { return std::make_shared<Video>(type, value); }},
        {AUDIO, [](UDType type, ValueType value) { return std::make_shared<Audio>(type, value); }},
        {FOLDER, [](UDType type, ValueType value) { return std::make_shared<Folder>(type, value); }},
        {SYSTEM_DEFINED_RECORD, [](UDType type, ValueType value)
            { return std::make_shared<SystemDefinedRecord>(type, value); }},
        {SYSTEM_DEFINED_APP_ITEM, [](UDType type, ValueType value)
            { return std::make_shared<SystemDefinedAppItem>(type, value); }},
        {SYSTEM_DEFINED_FORM, [](UDType type, ValueType value)
            { return std::make_shared<SystemDefinedForm>(type, value); }},
        {SYSTEM_DEFINED_PIXEL_MAP, [](UDType type, ValueType value)
            { return std::make_shared<SystemDefinedPixelMap>(type, value); }},
        {APPLICATION_DEFINED_RECORD, [](UDType type, ValueType value)
            { return std::make_shared<ApplicationDefinedRecord>(type, value); }},
    };
    if (utdType == FILE_URI && std::holds_alternative<std::shared_ptr<Object>>(valueType)) {
        ObjectUtils::ProcessFileUriType(utdType, valueType);
    }
    auto constructor = constructors.find(utdType);
    if (constructor == constructors.end()) {
        return std::make_shared<UnifiedRecord>(utdType, valueType);
    }
    auto uRecord = constructor->second(utdType, valueType);
    if (utdType == FILE && virtualEntry != 0 &&
        !VirtualEntryTaihe::Attach(::taihe::get_env(), virtualEntry, std::static_pointer_cast<File>(uRecord))) {
        taihe::set_business_error(PARAMETERSERROR, "Parameter error: virtualEntry is invalid");
        return nullptr;
    }
    if (utdType == APPLICATION_DEFINED_RECORD) {
        std::shared_ptr<ApplicationDefinedRecord> applicationDefinedRecord =
            std::static_pointer_cast<ApplicationDefinedRecord>(uRecord);
        applicationDefinedRecord->SetApplicationDefinedType(std::string(type));
    }
    return uRecord;
}

UnifiedRecordTaihe::UnifiedRecordTaihe(const ::taihe::string_view &type,
    ::taiheChannel::ValueType const& value)
{
    this->value_ = GenerateNativeRecord(type, value);
}

::taihe::string UnifiedRecordTaihe::GetType()
{
    if (!this->value_) {
        taihe::set_business_error(PARAMETERSERROR, "invalid object!");
        return ::taihe::string("");
    }
    return ::taihe::string(UtdUtils::GetUtdIdFromUtdEnum(this->value_->GetType()));
}

::taiheChannel::ValueType UnifiedRecordTaihe::GetValue()
{
    if (!this->value_) {
        taihe::set_business_error(PARAMETERSERROR, "invalid object!");
        return ::taiheChannel::ValueType::make_nullType();
    }
    return ConvertValueType(this->value_->GetValue());
}

int64_t UnifiedRecordTaihe::GetInner()
{
    return reinterpret_cast<int64_t>(this);
}

::taihe::array<::taihe::string> UnifiedRecordTaihe::GetTypes()
{
    std::vector<std::string> res;
    if (!this->value_) {
        LOG_ERROR(UDMF_ANI, "Inner value is null.");
        taihe::set_business_error(PARAMETERSERROR, "invalid object!");
        return ::taihe::array<::taihe::string>(taihe::copy_data_t{}, res.data(), res.size());
    }
    res = this->value_->GetTypes();
    return ::taihe::array<::taihe::string>(taihe::copy_data_t{}, res.data(), res.size());
}

void UnifiedRecordTaihe::AddEntry(::taihe::string_view type, ::taiheChannel::ValueType value)
{
    if (type.empty()) {
        LOG_ERROR(UDMF_ANI, "Inner value is empty.");
        taihe::set_business_error(PARAMETERSERROR, "Parameter error: parameter type must be string");
        return;
    }

    if (!this->value_) {
        LOG_ERROR(UDMF_ANI, "Inner value is null.");
        taihe::set_business_error(PARAMETERSERROR, "invalid object!");
        return;
    }
    if (this->value_->GetType() == UD_BUTT) {
        auto record = GenerateNativeRecord(type, value);
        if (!record) {
            return;
        }
        this->value_ = std::move(record);
    } else {
        ValueType valueType;
        if (!ConvertEntryValue(type, value, valueType)) {
            return;
        }
        this->value_->AddEntry(std::string(type), std::move(valueType));
    }
    return;
}

::taiheChannel::ValueType UnifiedRecordTaihe::GetEntry(::taihe::string_view type)
{
    if (!this->value_) {
        LOG_ERROR(UDMF_ANI, "Inner value is null.");
        taihe::set_business_error(PARAMETERSERROR, "invalid object!");
        return ::taiheChannel::ValueType::make_nullType();
    }
    return ConvertValueType(this->value_->GetEntry(std::string(type)));
}

::taihe::map<::taihe::string, ::taiheChannel::ValueType> UnifiedRecordTaihe::GetEntries()
{
    ::taihe::map<::taihe::string, ::taiheChannel::ValueType> res;
    if (!this->value_) {
        LOG_ERROR(UDMF_ANI, "Inner value is null.");
        taihe::set_business_error(PARAMETERSERROR, "invalid object!");
        return res;
    }
    auto entries = this->value_->GetEntries();
    if (!entries) {
        LOG_ERROR(UDMF_ANI, "entries value is null.");
        return res;
    }
    for (auto &entry : *entries) {
        res.emplace(::taihe::string(entry.first), ConvertValueType(entry.second));
    }
    return res;
}

} // namespace UDMF
} // namespace OHOS

::taiheChannel::UnifiedRecordInner CreateUnifiedRecord()
{
    return taihe::make_holder<OHOS::UDMF::UnifiedRecordTaihe, ::taiheChannel::UnifiedRecordInner>();
}

::taiheChannel::UnifiedRecordInner CreateUnifiedRecordWithParams(::taihe::string_view type,
    ::taiheChannel::ValueType const& value)
{
    return taihe::make_holder<OHOS::UDMF::UnifiedRecordTaihe,
        ::taiheChannel::UnifiedRecordInner>(type, value);
}

TH_EXPORT_CPP_API_CreateUnifiedRecord(CreateUnifiedRecord);
TH_EXPORT_CPP_API_CreateUnifiedRecordWithParams(CreateUnifiedRecordWithParams);
