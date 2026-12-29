/*
 * Copyright (c) 2023 Huawei Device Co., Ltd.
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
#define LOG_TAG "UnifiedRecordNapi"
#include "unified_record_napi.h"

#include "plain_text.h"
#include "html.h"
#include "link.h"
#include "image.h"
#include "video.h"
#include "audio.h"
#include "folder.h"
#include "histogram_wrapper.h"
#include "system_defined_appitem.h"
#include "system_defined_form.h"
#include "system_defined_pixelmap.h"
#include "application_defined_record.h"
#include "file_napi.h"
#include "utd_client.h"

namespace OHOS {
namespace UDMF {
namespace {
constexpr const char *VIRTUAL_ENTRY = "virtualEntry";

napi_status ToJsRecordValue(napi_env env, const ValueType &value, napi_value &out)
{
    const auto *bytes = std::get_if<std::vector<uint8_t>>(&value);
    if (bytes == nullptr) {
        return std::visit([&](const auto &item) { return NapiDataUtils::SetValue(env, item, out); }, value);
    }
    void *data = nullptr;
    auto status = napi_create_arraybuffer(env, bytes->size(), &data, &out);
    if (status != napi_ok || bytes->empty()) {
        return status;
    }
    if (memcpy_s(data, bytes->size(), bytes->data(), bytes->size()) != EOK) {
        LOG_ERROR(UDMF_KITS_NAPI, "memcpy_s failed");
        return napi_generic_failure;
    }
    return napi_ok;
}

napi_status CopySerializableFileUri(napi_env env, napi_value source, napi_value &target)
{
    napi_value propertyNames = nullptr;
    uint32_t propertyCount = 0;
    if (napi_create_object(env, &target) != napi_ok ||
        napi_get_property_names(env, source, &propertyNames) != napi_ok ||
        napi_get_array_length(env, propertyNames, &propertyCount) != napi_ok) {
        return napi_invalid_arg;
    }
    for (uint32_t index = 0; index < propertyCount; ++index) {
        napi_value propertyName = nullptr;
        napi_value propertyValue = nullptr;
        std::string name;
        if (napi_get_element(env, propertyNames, index, &propertyName) != napi_ok ||
            NapiDataUtils::GetValue(env, propertyName, name) != napi_ok) {
            return napi_invalid_arg;
        }
        if (name == VIRTUAL_ENTRY) {
            continue;
        }
        if (napi_get_property(env, source, propertyName, &propertyValue) != napi_ok ||
            napi_set_property(env, target, propertyName, propertyValue) != napi_ok) {
            return napi_invalid_arg;
        }
    }
    return napi_ok;
}
} // namespace

napi_value UnifiedRecordNapi::Constructor(napi_env env)
{
    LOG_DEBUG(UDMF_KITS_NAPI, "UnifiedRecordNapi");
    napi_property_descriptor properties[] = {
        /* UnifiedRecord properties */
        DECLARE_NAPI_FUNCTION("getType", GetType),
        DECLARE_NAPI_FUNCTION("getValue", GetValue),
        DECLARE_NAPI_FUNCTION("addEntry", AddEntry),
        DECLARE_NAPI_FUNCTION("getEntry", GetEntry),
        DECLARE_NAPI_FUNCTION("getEntries", GetEntries),
        DECLARE_NAPI_FUNCTION("getTypes", GetTypes),
    };
    size_t count = sizeof(properties) / sizeof(properties[0]);
    return NapiDataUtils::DefineClass(env, "UnifiedRecord", properties, count, UnifiedRecordNapi::New);
}

napi_value UnifiedRecordNapi::New(napi_env env, napi_callback_info info)
{
    LOG_DEBUG(UDMF_KITS_NAPI, "UnifiedRecordNapi");
    auto ctxt = std::make_shared<ContextBase>();
    std::string type;
    napi_value value = nullptr;
    auto input = [env, ctxt, &type, &value](size_t argc, napi_value *argv) {
        ASSERT_BUSINESS_ERR(ctxt, argc == 0 || argc >= 2,
            Status::E_INVALID_PARAMETERS, "Parameter error: Mandatory parameters are left unspecified");
        if (argc >= 2) {
            ctxt->status = NapiDataUtils::GetValue(env, argv[0], type);
            ASSERT_BUSINESS_ERR(ctxt, ctxt->status == napi_ok && !type.empty(),
                Status::E_INVALID_PARAMETERS, "Parameter error: parameter type must be string");
            value = argv[1];
        }
    };
    ctxt->GetCbInfoSync(env, info, input);
    ASSERT_ERR(ctxt->env, ctxt->status == napi_ok, Status::E_ERROR, ctxt->error);

    auto *udRecord = new (std::nothrow) UnifiedRecordNapi();
    ASSERT_ERR(ctxt->env, udRecord != nullptr, Status::E_ERROR, "no memory for unified record!");
    if (value != nullptr) {
        udRecord->value_ = GenerateNativeRecord(env, type, value);
    } else {
        udRecord->value_ = std::make_shared<UnifiedRecord>();
    }
    if (udRecord->value_ == nullptr) {
        delete udRecord;
        ASSERT_ERR(ctxt->env, false, Status::E_INVALID_PARAMETERS,
            "Parameter error: virtualEntry is invalid");
    }
    ASSERT_CALL(env, napi_wrap(env, ctxt->self, udRecord, Destructor, nullptr, nullptr), udRecord);
    return ctxt->self;
}

std::shared_ptr<UnifiedRecord> UnifiedRecordNapi::GenerateNativeRecord(napi_env env, std::string type,
    napi_value valueNapi)
{
    LOG_DEBUG(UDMF_KITS_NAPI, "UnifiedRecordNapi");
    ValueType value;
    if (GetNativeValue(env, type, valueNapi, value) != napi_ok) {
        return nullptr;
    }

    UDType utdType = UtdUtils::IsValidUtdId(type) ?
        static_cast<UDType>(UtdUtils::GetUtdEnumFromUtdId(type)) : APPLICATION_DEFINED_RECORD;

    std::map<UDType, std::function<std::shared_ptr<UnifiedRecord>(UDType, ValueType)>> constructors = {
        {TEXT, [](UDType type, ValueType value) { return std::make_shared<Text>(type, value); }},
        {PLAIN_TEXT, [](UDType type, ValueType value) { return std::make_shared<PlainText>(type, value); }},
        {HTML, [](UDType type, ValueType value) { return std::make_shared<Html>(type, value); }},
        {HYPERLINK, [](UDType type, ValueType value) { return std::make_shared<Link>(type, value); }},
        {FILE, [](UDType type, ValueType value) { return std::make_shared<File>(type, value); }},
        {IMAGE, [](UDType type, ValueType value) { return std::make_shared<Image>(type, value); }},
        {VIDEO, [](UDType type, ValueType value) { return std::make_shared<Video>(type, value); }},
        {AUDIO, [](UDType type, ValueType value) { return std::make_shared<Audio>(type, value); }},
        {FOLDER, [](UDType type, ValueType value) { return std::make_shared<Folder>(type, value); }},
        {SYSTEM_DEFINED_RECORD,
            [](UDType type, ValueType value) { return std::make_shared<SystemDefinedRecord>(type, value); }},
        {SYSTEM_DEFINED_APP_ITEM,
            [](UDType type, ValueType value) { return std::make_shared<SystemDefinedAppItem>(type, value); }},
        {SYSTEM_DEFINED_FORM,
            [](UDType type, ValueType value) { return std::make_shared<SystemDefinedForm>(type, value); }},
        {SYSTEM_DEFINED_PIXEL_MAP,
            [](UDType type, ValueType value) { return std::make_shared<SystemDefinedPixelMap>(type, value); }},
        {APPLICATION_DEFINED_RECORD,
            [](UDType type, ValueType value) { return std::make_shared<ApplicationDefinedRecord>(type, value); }},
    };
    bool isFileUri = utdType == FILE_URI;
    if (isFileUri && std::holds_alternative<std::shared_ptr<Object>>(value)) {
        ObjectUtils::ProcessFileUriType(utdType, value);
    }
    auto constructor = constructors.find(utdType);
    if (constructor == constructors.end()) {
        return std::make_shared<UnifiedRecord>(utdType, value);
    }
    auto uRecord = constructor->second(utdType, value);
    if (isFileUri && utdType == FILE &&
        !FileNapi::AttachVirtualEntry(env, valueNapi, std::static_pointer_cast<File>(uRecord))) {
        return nullptr;
    }
    if (utdType == APPLICATION_DEFINED_RECORD) {
        std::static_pointer_cast<ApplicationDefinedRecord>(uRecord)->SetApplicationDefinedType(type);
    }
    return uRecord;
}

napi_status UnifiedRecordNapi::GetNativeValue(napi_env env, std::string type, napi_value valueNapi, ValueType &value)
{
    bool isArrayBuffer = false;
    NAPI_CALL_BASE(env, napi_is_arraybuffer(env, valueNapi, &isArrayBuffer), napi_invalid_arg);
    if (isArrayBuffer) {
        void *data = nullptr;
        size_t dataLen = 0;
        NAPI_CALL_BASE(env, napi_get_arraybuffer_info(env, valueNapi, &data, &dataLen), napi_invalid_arg);
        value = std::vector<uint8_t>(reinterpret_cast<uint8_t *>(data), reinterpret_cast<uint8_t *>(data) + dataLen);
        return napi_ok;
    }

    napi_status status;
    napi_valuetype valueType = napi_undefined;
    status = napi_typeof(env, valueNapi, &valueType);
    if (status != napi_ok) {
        return status;
    }
    if (valueType == napi_object) {
        status = ProcessNapiObject(env, type, valueNapi, value);
        if (status != napi_ok) {
            return status;
        }
    } else if (valueType == napi_string) {
        value = std::string();
    } else if (valueType == napi_number) {
        value = double();
    } else if (valueType == napi_boolean) {
        value = bool();
    } else if (valueType == napi_undefined) {
        value = std::monostate();
    } else if (valueType == napi_null) {
        value = nullptr;
    } else {
        return napi_invalid_arg;
    }
    napi_value serializableValue = valueNapi;
    if (type == GENERAL_FILE_URI && std::holds_alternative<std::shared_ptr<Object>>(value)) {
        status = CopySerializableFileUri(env, valueNapi, serializableValue);
        if (status != napi_ok) {
            return status;
        }
    }
    return std::visit([&](auto &item) { return NapiDataUtils::GetValue(env, serializableValue, item); }, value);
}

napi_status UnifiedRecordNapi::ProcessNapiObject(napi_env env, std::string type, napi_value valueNapi, ValueType &value)
{
    if (type == "openharmony.pixel-map") {
        napi_value attrName = nullptr;
        napi_value attrVal = nullptr;
        const std::string uniformDataType = "uniformDataType";
        napi_status status = NapiDataUtils::SetValue(env, uniformDataType, attrName);
        if (status != napi_ok) {
            return status;
        }
        status = napi_get_property(env, valueNapi, attrName, &attrVal);
        if (status != napi_ok) {
            return status;
        }
        std::string proVal;
        status = NapiDataUtils::GetValue(env, attrVal, proVal);
        if (status == napi_ok && proVal == "openharmony.pixel-map") {
            value = std::make_shared<Object>();
        } else {
            value = std::shared_ptr<OHOS::Media::PixelMap>(nullptr);
        }
    } else if (type == "openharmony.want") {
        value = std::shared_ptr<OHOS::AAFwk::Want>(nullptr);
    } else {
        value = std::make_shared<Object>();
    }
    return napi_ok;
}

void UnifiedRecordNapi::NewInstance(napi_env env, std::shared_ptr<UnifiedRecord> in, napi_value &out)
{
    LOG_DEBUG(UDMF_KITS_NAPI, "UnifiedRecordNapi");
    ASSERT_CALL_VOID(env, napi_new_instance(env, Constructor(env), 0, nullptr, &out));
    UnifiedRecordNapi *record = nullptr;
    ASSERT_CALL_VOID(env, napi_unwrap(env, out, reinterpret_cast<void **>(&record)));
    ASSERT_ERR_VOID(env, record != nullptr, Status::E_ERROR, "unwrap unified record failed!");
    record->value_ = in;
}

void UnifiedRecordNapi::Destructor(napi_env env, void *data, void *hint)
{
    LOG_DEBUG(UDMF_KITS_NAPI, "UnifiedRecordNapi finalize.");
    auto *uRecord = static_cast<UnifiedRecordNapi *>(data);
    ASSERT_VOID(uRecord != nullptr, "finalize null!");
    delete uRecord;
}

UnifiedRecordNapi *UnifiedRecordNapi::GetUnifiedRecord(
    napi_env env, napi_callback_info info, std::shared_ptr<ContextBase> ctxt)
{
    LOG_DEBUG(UDMF_KITS_NAPI, "UnifiedRecordNapi");
    ctxt->GetCbInfoSync(env, info);
    ASSERT_ERR(ctxt->env, ctxt->status == napi_ok, Status::E_ERROR, ctxt->error);
    return static_cast<UnifiedRecordNapi *>(ctxt->native);
}

napi_value UnifiedRecordNapi::GetType(napi_env env, napi_callback_info info)
{
    HISTOGRAM_BOOLEAN("Udmf.APICall.UnifiedRecord.getType", true);
    LOG_DEBUG(UDMF_KITS_NAPI, "UnifiedRecordNapi");
    auto ctxt = std::make_shared<ContextBase>();
    auto uRecord = GetUnifiedRecord(env, info, ctxt);
    ASSERT_ERR(ctxt->env, (uRecord != nullptr && uRecord->value_ != nullptr), Status::E_ERROR, "invalid object!");
    ctxt->status = NapiDataUtils::SetValue(env, UtdUtils::GetUtdIdFromUtdEnum(uRecord->value_->GetType()),
                                           ctxt->output);
    ASSERT_ERR(ctxt->env, ctxt->status == napi_ok, Status::E_ERROR, "set type failed!");
    return ctxt->output;
}

napi_value UnifiedRecordNapi::GetTypes(napi_env env, napi_callback_info info)
{
    LOG_DEBUG(UDMF_KITS_NAPI, "UnifiedRecordNapi");
    auto ctxt = std::make_shared<ContextBase>();
    auto uRecord = GetUnifiedRecord(env, info, ctxt);
    ASSERT_ERR(ctxt->env, (uRecord != nullptr && uRecord->value_ != nullptr), Status::E_ERROR, "invalid object!");
    ctxt->status = NapiDataUtils::SetValue(env, uRecord->value_->GetTypes(), ctxt->output);
    ASSERT_ERR(ctxt->env, ctxt->status == napi_ok, Status::E_ERROR, "set type failed!");
    return ctxt->output;
}

napi_value UnifiedRecordNapi::GetValue(napi_env env, napi_callback_info info)
{
    HISTOGRAM_BOOLEAN("Udmf.APICall.UnifiedRecord.getValue", true);
    LOG_DEBUG(UDMF_KITS_NAPI, "UnifiedRecordNapi");
    auto ctxt = std::make_shared<ContextBase>();
    auto uRecord = GetUnifiedRecord(env, info, ctxt);
    ASSERT_ERR(ctxt->env, (uRecord != nullptr && uRecord->value_ != nullptr), Status::E_ERROR, "invalid object!");
    NAPI_CALL(env, ToJsRecordValue(env, uRecord->value_->GetValue(), ctxt->output));
    return ctxt->output;
}

napi_value UnifiedRecordNapi::AddEntry(napi_env env, napi_callback_info info)
{
    LOG_DEBUG(UDMF_KITS_NAPI, "UnifiedRecordNapi");
    auto ctxt = std::make_shared<ContextBase>();
    std::string type;
    napi_value napiValue = nullptr;
    auto input = [env, ctxt, &type, &napiValue](size_t argc, napi_value *argv) {
        ASSERT_BUSINESS_ERR(ctxt, argc >= 2,
            Status::E_INVALID_PARAMETERS, "Parameter error: Mandatory parameters are left unspecified");
        ctxt->status = NapiDataUtils::GetValue(env, argv[0], type);
        ASSERT_BUSINESS_ERR(ctxt, ctxt->status == napi_ok && !type.empty(),
            Status::E_INVALID_PARAMETERS, "Parameter error: parameter type must be string");
        napiValue = argv[1];
    };
    ctxt->GetCbInfoSync(env, info, input);
    ASSERT_ERR(ctxt->env, ctxt->status == napi_ok, Status::E_ERROR, ctxt->error);
    auto uRecord = static_cast<UnifiedRecordNapi *>(ctxt->native);
    ASSERT_ERR(ctxt->env, (uRecord != nullptr && uRecord->value_ != nullptr), Status::E_ERROR, "invalid object!");
    if (uRecord->value_->GetType() == UD_BUTT) {
        auto record = GenerateNativeRecord(env, type, napiValue);
        ASSERT_ERR(env, record != nullptr, Status::E_INVALID_PARAMETERS, "Invalid record value");
        uRecord->value_ = std::move(record);
    } else {
        ValueType value;
        ASSERT_ERR(env, GetNativeValue(env, type, napiValue, value) == napi_ok,
            Status::E_INVALID_PARAMETERS, "Invalid entry value");
        uRecord->value_->AddEntry(type, std::move(value));
    }
    return nullptr;
}

napi_value UnifiedRecordNapi::GetEntry(napi_env env, napi_callback_info info)
{
    LOG_DEBUG(UDMF_KITS_NAPI, "UnifiedRecordNapi");
    auto ctxt = std::make_shared<ContextBase>();
    std::string type;
    auto input = [env, ctxt, &type](size_t argc, napi_value *argv) {
        ASSERT_BUSINESS_ERR(ctxt, argc == 0 || argc >= 1,
            Status::E_INVALID_PARAMETERS, "Parameter error: Mandatory parameters are left unspecified");
        if (argc >= 1) {
            ctxt->status = NapiDataUtils::GetValue(env, argv[0], type);
            ASSERT_BUSINESS_ERR(ctxt, ctxt->status == napi_ok && !type.empty(),
                Status::E_INVALID_PARAMETERS, "Parameter error: parameter type must be string");
        }
    };
    ctxt->GetCbInfoSync(env, info, input);
    ASSERT_ERR(ctxt->env, ctxt->status == napi_ok, Status::E_ERROR, ctxt->error);
    auto uRecord = static_cast<UnifiedRecordNapi *>(ctxt->native);
    ASSERT_ERR(ctxt->env, (uRecord != nullptr && uRecord->value_ != nullptr), Status::E_ERROR, "invalid object!");
    NAPI_CALL(env, ToJsRecordValue(env, uRecord->value_->GetEntry(type), ctxt->output));
    return ctxt->output;
}

napi_value UnifiedRecordNapi::GetEntries(napi_env env, napi_callback_info info)
{
    LOG_DEBUG(UDMF_KITS_NAPI, "UnifiedRecordNapi");
    auto ctxt = std::make_shared<ContextBase>();
    auto uRecord = GetUnifiedRecord(env, info, ctxt);
    ASSERT_ERR(ctxt->env, (uRecord != nullptr && uRecord->value_ != nullptr), Status::E_ERROR, "invalid object!");
    std::shared_ptr<std::map<std::string, ValueType>> entries = uRecord->value_->GetEntries();
    NAPI_CALL(env, napi_create_object(env, &ctxt->output));
    for (const auto &[type, value] : *entries) {
        napi_value jsValue = nullptr;
        NAPI_CALL(env, ToJsRecordValue(env, value, jsValue));
        NAPI_CALL(env, napi_set_named_property(env, ctxt->output, type.c_str(), jsValue));
    }
    return ctxt->output;
}
} // namespace UDMF
} // namespace OHOS
