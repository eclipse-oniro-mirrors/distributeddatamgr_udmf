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

#include "system_defined_appitem.h"

namespace OHOS {
namespace UDMF {
static void UpdateStringField(ValueType &value, const char *key, const std::string &field)
{
    auto obj = std::get_if<std::shared_ptr<Object>>(&value);
    if (obj != nullptr && *obj != nullptr) {
        (*obj)->value_[key] = field;
    }
}

SystemDefinedAppItem::SystemDefinedAppItem()
{
    SetType(SYSTEM_DEFINED_APP_ITEM);
}

SystemDefinedAppItem::SystemDefinedAppItem(UDType type, ValueType value) : SystemDefinedRecord(type, value)
{
    SetType(SYSTEM_DEFINED_APP_ITEM);
    if (std::holds_alternative<std::shared_ptr<Object>>(value)) {
        auto object = std::get<std::shared_ptr<Object>>(value);
        if (object == nullptr) {
            return;
        }
        object->GetValue(APP_ID, appId_);
        object->GetValue(APP_NAME, appName_);
        object->GetValue(APP_ICON_ID, appIconId_);
        object->GetValue(APP_LABEL_ID, appLabelId_);
        object->GetValue(BUNDLE_NAME, bundleName_);
        object->GetValue(ABILITY_NAME, abilityName_);
        std::shared_ptr<Object> detailObj = nullptr;
        if (object->GetValue(DETAILS, detailObj)) {
            details_ = ObjectUtils::ConvertToUDDetails(detailObj);
        }
    }
}

int64_t SystemDefinedAppItem::GetSize()
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    return static_cast<int64_t>(UnifiedDataUtils::GetDetailsSize(this->details_) + this->appId_.size() +
        this->appName_.size() + this->appIconId_.size() + this->appLabelId_.size() + this->bundleName_.size() +
        this->abilityName_.size()) + GetInnerEntriesSize();
}

std::string SystemDefinedAppItem::GetAppId() const
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    return this->appId_;
}

void SystemDefinedAppItem::SetAppId(const std::string &appId)
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    this->appId_ = appId;
    UpdateStringField(value_, APP_ID, appId_);
}

std::string SystemDefinedAppItem::GetAppName() const
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    return this->appName_;
}

void SystemDefinedAppItem::SetAppName(const std::string &appName)
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    this->appName_ = appName;
    UpdateStringField(value_, APP_NAME, appName_);
}

std::string SystemDefinedAppItem::GetAppIconId() const
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    return this->appIconId_;
}

void SystemDefinedAppItem::SetAppIconId(const std::string &appIconId)
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    this->appIconId_ = appIconId;
    UpdateStringField(value_, APP_ICON_ID, appIconId_);
}

std::string SystemDefinedAppItem::GetAppLabelId() const
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    return this->appLabelId_;
}

void SystemDefinedAppItem::SetAppLabelId(const std::string &appLabelId)
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    this->appLabelId_ = appLabelId;
    UpdateStringField(value_, APP_LABEL_ID, appLabelId_);
}

std::string SystemDefinedAppItem::GetBundleName() const
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    return this->bundleName_;
}

void SystemDefinedAppItem::SetBundleName(const std::string &bundleName)
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    this->bundleName_ = bundleName;
    UpdateStringField(value_, BUNDLE_NAME, bundleName_);
}

std::string SystemDefinedAppItem::GetAbilityName() const
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    return this->abilityName_;
}

void SystemDefinedAppItem::SetAbilityName(const std::string &abilityName)
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    this->abilityName_ = abilityName;
    UpdateStringField(value_, ABILITY_NAME, abilityName_);
}

void SystemDefinedAppItem::SetItems(UDDetails &details)
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    for (auto &item : details) {
        auto* value = std::get_if<std::string>(&item.second);
        if (value == nullptr) {
            continue;
        }
        if (item.first == APP_ID) {
            SetAppId(*value);
        }
        if (item.first == APP_NAME) {
            SetAppName(*value);
        }
        if (item.first == APP_ICON_ID) {
            SetAppIconId(*value);
        }
        if (item.first == APP_LABEL_ID) {
            SetAppLabelId(*value);
        }
        if (item.first == BUNDLE_NAME) {
            SetBundleName(*value);
        }
        if (item.first == ABILITY_NAME) {
            SetAbilityName(*value);
        }
    }
}

UDDetails SystemDefinedAppItem::GetItems()
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    UDDetails items;
    items[APP_ID] = GetAppId();
    items[APP_NAME] = GetAppName();
    items[APP_ICON_ID] = GetAppIconId();
    items[APP_LABEL_ID] = GetAppLabelId();
    items[BUNDLE_NAME] = GetBundleName();
    items[ABILITY_NAME] = GetAbilityName();
    return items;
}

void SystemDefinedAppItem::InitObject()
{
    std::lock_guard<std::recursive_mutex> lock(mutex_);
    if (!std::holds_alternative<std::shared_ptr<Object>>(value_)) {
        auto value = value_;
        value_ = std::make_shared<Object>();
        auto object = std::get<std::shared_ptr<Object>>(value_);
        object->value_[UNIFORM_DATA_TYPE] = UtdUtils::GetUtdIdFromUtdEnum(dataType_);
        object->value_[APP_ID] = appId_;
        object->value_[APP_NAME] = appName_;
        object->value_[APP_ICON_ID] = appIconId_;
        object->value_[APP_LABEL_ID] = appLabelId_;
        object->value_[BUNDLE_NAME] = bundleName_;
        object->value_[ABILITY_NAME] = abilityName_;
        object->value_[DETAILS] = ObjectUtils::ConvertToObject(details_);
        object->value_.insert_or_assign(VALUE_TYPE, std::move(value));
    }
}
} // namespace UDMF
} // namespace OHOS