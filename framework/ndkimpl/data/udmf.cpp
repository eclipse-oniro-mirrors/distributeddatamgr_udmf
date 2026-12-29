/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
#define LOG_TAG "Udmf"
#include "udmf.h"
#include <utility>
#include "application_defined_record.h"
#include "audio.h"
#include "data_provider_impl.h"
#include "file.h"
#include "folder.h"
#include "html.h"
#include "image.h"
#include "int_wrapper.h"
#include "link.h"
#include "logger.h"
#include "ndk_data_conversion.h"
#include "plain_text.h"
#include "uri_permission_util.h"
#include "securec.h"
#include "string_wrapper.h"
#include "system_defined_appitem.h"
#include "system_defined_pixelmap.h"
#include "udmf_capi_common.h"
#include "udmf_client.h"
#include "udmf_err_code.h"
#include "udmf_meta.h"
#include "unified_meta.h"
#include "unified_data_helper.h"
#include "utd.h"
#include "utd_client.h"
#include "virtual_entry_capi.h"
#include "video.h"

using namespace OHOS::UDMF;

static constexpr uint64_t MAX_RECORDS_COUNT = 4 * 1024 * 1024;
static constexpr uint64_t MAX_KEY_STRING_LEN = 1 * 1024 * 1024;
static constexpr uint64_t MAX_TYPES_COUNT = 10 * 1024;
static constexpr size_t MAX_TYPE_COUNT = 1000;
static const std::map<std::string, UDType> FILE_TYPES = {
    { UDMF_META_GENERAL_FILE, UDType::FILE },
    { UDMF_META_AUDIO, UDType::AUDIO },
    { UDMF_META_FOLDER, UDType::FOLDER },
    { UDMF_META_IMAGE, UDType::IMAGE },
    { UDMF_META_VIDEO, UDType::VIDEO }
};

static const std::map<Udmf_Intention, Intention> VAILD_INTENTIONS = {
    { UDMF_INTENTION_DRAG, Intention::UD_INTENTION_DRAG },
    { UDMF_INTENTION_SYSTEM_SHARE, Intention::UD_INTENTION_SYSTEM_SHARE },
    { UDMF_INTENTION_PICKER, Intention::UD_INTENTION_PICKER },
    { UDMF_INTENTION_MENU, Intention::UD_INTENTION_MENU }
};

static void DestroyUnifiedRecordArray(OH_UdmfRecord**& records, unsigned int& count)
{
    if (records == nullptr) {
        return;
    }
    for (unsigned int i = 0; i < count; i++) {
        OH_UdmfRecord_Destroy(records[i]);
    }
    delete[] records;
    records = nullptr;
    count = 0;
}

static void ClearUnifiedDataCache(OH_UdmfData* data, std::unique_lock<std::mutex> lock)
{
    ++data->cacheVersion;
    auto records = std::exchange(data->records, nullptr);
    auto count = std::exchange(data->recordsCount, 0U);
    auto types = std::exchange(data->typesArray, nullptr);
    auto typesCount = std::exchange(data->typesCount, 0U);
    // Do not wait for record locks while holding the parent data lock.
    lock.unlock();
    NdkDataConversion::DestroyStringArray(types, typesCount);
    DestroyUnifiedRecordArray(records, count);
}

static OH_UdmfRecord** CreateUnifiedDataRecordsArray(OH_UdmfData* unifiedData,
                                                     std::vector<std::shared_ptr<UnifiedRecord>>& records)
{
    unsigned int size = static_cast<unsigned int>(records.size());
    if (unifiedData == nullptr || size == 0 || size > MAX_RECORDS_COUNT) {
        return nullptr;
    }
    OH_UdmfRecord** result = new (std::nothrow) OH_UdmfRecord* [size] { nullptr };
    if (result == nullptr) {
        LOG_ERROR(UDMF_CAPI, "Failed to apply for memory.");
        return nullptr;
    }
    for (unsigned int i = 0; i < size; i++) {
        result[i] = new (std::nothrow) OH_UdmfRecord;
        if (result[i] == nullptr) {
            unsigned int allocatedSize = i;
            DestroyUnifiedRecordArray(result, allocatedSize);
            return nullptr;
        }
        result[i]->record_ = records[i];
    }
    unifiedData->records = result;
    unifiedData->recordsCount = size;
    return unifiedData->records;
}

static bool IsUnifiedDataValid(OH_UdmfData* data)
{
    if (data == nullptr || data->cid != NdkStructId::UDMF_UNIFIED_DATA_STRUCT_ID) {
        return false;
    }
    std::lock_guard<std::mutex> lock(data->mutex);
    return data->unifiedData_ != nullptr;
}

static bool IsUnifiedRecordValid(OH_UdmfRecord* record)
{
    if (record == nullptr || record->cid != NdkStructId::UDMF_UNIFIED_RECORD_STRUCT_ID) {
        return false;
    }
    std::lock_guard<std::recursive_mutex> lock(record->mutex);
    return record->record_ != nullptr;
}

static bool IsUnifiedPropertiesValid(OH_UdmfProperty* properties)
{
    return properties != nullptr && properties->properties_ != nullptr &&
           properties->cid == NdkStructId::UDMF_UNIFIED_DATA_PROPERTIES_ID;
}

static bool IsSummaryValid(const OH_UDMF_Summary* summary)
{
    return summary != nullptr && summary->cid == NdkStructId::UDMF_SUMMARY_STRUCT_ID &&
           summary->summary_ != nullptr;
}

static void AddFileUriTypeIfContains(std::vector<std::string>& types)
{
    if (std::find(types.begin(), types.end(), UDMF_META_GENERAL_FILE_URI) != types.end()) {
        return;
    }
    for (auto type : types) {
        if (FILE_TYPES.find(type) != FILE_TYPES.end()) {
            types.push_back(UDMF_META_GENERAL_FILE_URI);
            break;
        }
    }
    return;
}

OH_UdmfData* OH_UdmfData_Create()
{
    OH_UdmfData* data = new (std::nothrow) OH_UdmfData;
    if (data == nullptr) {
        LOG_ERROR(UDMF_CAPI, "Failed to apply for memory.");
        return nullptr;
    }
    data->unifiedData_ = std::make_shared<UnifiedData>();
    return data;
}

void OH_UdmfData_Destroy(OH_UdmfData* data)
{
    if (data == nullptr) {
        LOG_ERROR(UDMF_CAPI, "Data is nullptr.");
        return;
    }
    ClearUnifiedDataCache(data, std::unique_lock<std::mutex>(data->mutex));
    delete data;
}

int OH_UdmfData_AddRecord(OH_UdmfData* unifiedData, OH_UdmfRecord* record)
{
    if (!IsUnifiedDataValid(unifiedData) || !IsUnifiedRecordValid(record)) {
        LOG_ERROR(UDMF_CAPI, "Invalid unifiedData or record.");
        return UDMF_E_INVALID_PARAM;
    }
    std::unique_lock<std::mutex> dataLock(unifiedData->mutex, std::defer_lock);
    std::unique_lock<std::recursive_mutex> recordLock(record->mutex, std::defer_lock);
    std::lock(dataLock, recordLock);
    unifiedData->unifiedData_->AddRecord(record->record_);
    // A borrowed record can be one of the cached wrappers about to be destroyed.
    recordLock.unlock();
    ClearUnifiedDataCache(unifiedData, std::move(dataLock));
    return UDMF_E_OK;
}

static UnifiedData GetUnifiedDataSnapshot(OH_UdmfData* data)
{
    std::lock_guard<std::mutex> lock(data->mutex);
    return *data->unifiedData_;
}

bool OH_UdmfData_HasType(OH_UdmfData* unifiedData, const char* type)
{
    if (!IsUnifiedDataValid(unifiedData) || type == nullptr) {
        LOG_ERROR(UDMF_CAPI, "Invalid unifiedData or type.");
        return false;
    }
    return GetUnifiedDataSnapshot(unifiedData).HasTypeInEntries(type);
}

char** OH_UdmfData_GetTypes(OH_UdmfData* unifiedData, unsigned int* count)
{
    if (!IsUnifiedDataValid(unifiedData) || count == nullptr) {
        LOG_ERROR(UDMF_CAPI, "Invalid unifiedData or count.");
        return nullptr;
    }
    constexpr unsigned int maxAttempts = 3;
    for (unsigned int attempt = 0; attempt < maxAttempts; ++attempt) {
        UnifiedData snapshot;
        uint64_t version;
        {
            std::lock_guard<std::mutex> lock(unifiedData->mutex);
            if (unifiedData->typesArray != nullptr) {
                LOG_DEBUG(UDMF_CAPI, "return cache value");
                *count = unifiedData->typesCount;
                return unifiedData->typesArray;
            }
            snapshot = *unifiedData->unifiedData_;
            version = unifiedData->cacheVersion;
        }
        // GetEntriesTypes takes native record locks. Keep the parent lock out of that call.
        auto typeLabels = snapshot.GetEntriesTypes();
        AddFileUriTypeIfContains(typeLabels);
        std::lock_guard<std::mutex> lock(unifiedData->mutex);
        if (unifiedData->typesArray == nullptr) {
            if (version != unifiedData->cacheVersion) {
                continue;
            }
            unifiedData->typesArray = NdkDataConversion::StrVectorToTypesArray(typeLabels);
            unifiedData->typesCount = unifiedData->typesArray == nullptr ? 0 : typeLabels.size();
        }
        *count = unifiedData->typesCount;
        return unifiedData->typesArray;
    }
    // Concurrent writers invalidated every snapshot. Do not publish stale types.
    *count = 0;
    return nullptr;
}

char** OH_UdmfRecord_GetTypes(OH_UdmfRecord* record, unsigned int* count)
{
    if (!IsUnifiedRecordValid(record) || count == nullptr) {
        LOG_ERROR(UDMF_CAPI, "Invalid record or count.");
        return nullptr;
    }
    std::lock_guard<std::recursive_mutex> lock(record->mutex);
    if (record->typesArray != nullptr) {
        LOG_DEBUG(UDMF_CAPI, "return cache value");
        *count = record->typesCount;
        return record->typesArray;
    }
    auto types = record->record_->GetUtdIdsWithAddFileType(false);
    std::vector<std::string> typeLabels {types.begin(), types.end()};
    AddFileUriTypeIfContains(typeLabels);
    record->typesArray = NdkDataConversion::StrVectorToTypesArray(typeLabels);
    record->typesArray == nullptr ? record->typesCount = 0 : record->typesCount = typeLabels.size();
    *count = record->typesCount;
    return record->typesArray;
}

OH_UdmfRecord** OH_UdmfData_GetRecords(OH_UdmfData* unifiedData, unsigned int* count)
{
    if (!IsUnifiedDataValid(unifiedData) || count == nullptr) {
        LOG_ERROR(UDMF_CAPI, "Invalid unifiedData or count.");
        return nullptr;
    }
    std::lock_guard<std::mutex> lock(unifiedData->mutex);
    if (unifiedData->records != nullptr) {
        LOG_DEBUG(UDMF_CAPI, "return cache value");
        *count = unifiedData->recordsCount;
        return unifiedData->records;
    }
    std::vector<std::shared_ptr<UnifiedRecord>> records = unifiedData->unifiedData_->GetRecords();
    CreateUnifiedDataRecordsArray(unifiedData, records);
    *count = unifiedData->recordsCount;
    return unifiedData->records;
}

static int GetFirstPlainText(OH_UdmfRecord **records, unsigned int recordCount, OH_UdsPlainText* plainText)
{
    int ret = UDMF_ERR;
    if (records == nullptr || recordCount == 0) {
        return ret;
    }
    for (unsigned int i = 0; i < recordCount; i++) {
        std::lock_guard<std::recursive_mutex> lock(records[i]->mutex);
        const char *type = OH_UdsPlainText_GetType(plainText);
        if (type == nullptr || !records[i]->record_->HasType(type)) {
            continue;
        }
        ret = OH_UdmfRecord_GetPlainText(records[i], plainText);
        if (ret == UDMF_E_OK) {
            return ret;
        }
    }
    return ret;
}

static int GetFirstHtml(OH_UdmfRecord **records, unsigned int recordCount, OH_UdsHtml* html)
{
    int ret = UDMF_ERR;
    if (records == nullptr || recordCount == 0) {
        return ret;
    }
    for (unsigned int i = 0; i < recordCount; i++) {
        std::lock_guard<std::recursive_mutex> lock(records[i]->mutex);
        const char *type = OH_UdsHtml_GetType(html);
        if (type == nullptr || !records[i]->record_->HasType(type)) {
            continue;
        }
        ret = OH_UdmfRecord_GetHtml(records[i], html);
        if (ret == UDMF_E_OK) {
            return ret;
        }
    }
    return ret;
}

int OH_UdmfData_GetPrimaryPlainText(OH_UdmfData* data, OH_UdsPlainText* plainText)
{
    if (!IsUnifiedDataValid(data) || IsInvalidUdsObjectPtr(plainText, UDS_PLAIN_TEXT_STRUCT_ID)) {
        LOG_ERROR(UDMF_CAPI, "Invalid unifiedData or plainText.");
        return UDMF_E_INVALID_PARAM;
    }
    std::lock_guard<std::mutex> lock(data->mutex);
    if (data->records == nullptr) {
        LOG_DEBUG(UDMF_CAPI, "no cache value");
        std::vector<std::shared_ptr<UnifiedRecord>> records = data->unifiedData_->GetRecords();
        CreateUnifiedDataRecordsArray(data, records);
    }
    return GetFirstPlainText(data->records, data->recordsCount, plainText);
}

int OH_UdmfData_GetPrimaryHtml(OH_UdmfData* data, OH_UdsHtml* html)
{
    if (!IsUnifiedDataValid(data) || IsInvalidUdsObjectPtr(html, UDS_HTML_STRUCT_ID)) {
        LOG_ERROR(UDMF_CAPI, "Invalid unifiedData or html.");
        return UDMF_E_INVALID_PARAM;
    }
    std::lock_guard<std::mutex> lock(data->mutex);
    if (data->records == nullptr) {
        LOG_DEBUG(UDMF_CAPI, "no cache value");
        std::vector<std::shared_ptr<UnifiedRecord>> records = data->unifiedData_->GetRecords();
        CreateUnifiedDataRecordsArray(data, records);
    }
    return GetFirstHtml(data->records, data->recordsCount, html);
}

int OH_UdmfData_GetRecordCount(OH_UdmfData *data)
{
    if (!IsUnifiedDataValid(data)) {
        LOG_ERROR(UDMF_CAPI, "Invalid unifiedData.");
        return 0;
    }
    std::lock_guard<std::mutex> lock(data->mutex);
    if (data->records == nullptr) {
        LOG_DEBUG(UDMF_CAPI, "no cache value");
        std::vector<std::shared_ptr<UnifiedRecord>> records = data->unifiedData_->GetRecords();
        CreateUnifiedDataRecordsArray(data, records);
    }
    return static_cast<int>(data->recordsCount);
}

OH_UdmfRecord* OH_UdmfData_GetRecord(OH_UdmfData* data, unsigned int index)
{
    if (!IsUnifiedDataValid(data)) {
        LOG_ERROR(UDMF_CAPI, "Invalid unifiedData.");
        return nullptr;
    }
    std::lock_guard<std::mutex> lock(data->mutex);
    if (data->records == nullptr) {
        LOG_DEBUG(UDMF_CAPI, "no cache value");
        std::vector<std::shared_ptr<UnifiedRecord>> records = data->unifiedData_->GetRecords();
        CreateUnifiedDataRecordsArray(data, records);
    }
    if (index >= data->recordsCount || data->records == nullptr) {
        LOG_ERROR(UDMF_CAPI, "Invalid index.");
        return nullptr;
    }
    return data->records[index];
}

bool OH_UdmfData_IsLocal(OH_UdmfData* data)
{
    if (!IsUnifiedDataValid(data)) {
        return true;
    }
    std::lock_guard<std::mutex> lock(data->mutex);
    auto properties = data->unifiedData_->GetProperties();
    if (properties == nullptr) {
        return true;
    }
    bool isRemote = properties->isRemote;
    return !isRemote;
}

OH_UdmfOptions* OH_UdmfOptions_Create()
{
    OH_UdmfOptions* options = new (std::nothrow) OH_UdmfOptions;
    if (options == nullptr) {
        LOG_ERROR(UDMF_CAPI, "The OH_UdmfOptions create error");
        return nullptr;
    }
    return options;
}

void OH_UdmfOptions_Destroy(OH_UdmfOptions* pThis)
{
    if (pThis != nullptr) {
        delete pThis;
        pThis = nullptr;
    }
}

const char* OH_UdmfOptions_GetKey(OH_UdmfOptions* pThis)
{
    if (pThis == nullptr) {
        LOG_ERROR(UDMF_CAPI, "The OH_UdmfOptions get key error, invaild params!");
        return nullptr;
    }
    return pThis->key.c_str();
}

int OH_UdmfOptions_SetKey(OH_UdmfOptions* pThis, const char* key)
{
    if (pThis == nullptr || key == nullptr) {
        LOG_ERROR(UDMF_CAPI, "The OH_UdmfOptions set key error, invaild params!");
        return UDMF_E_INVALID_PARAM;
    }
    std::string keyStr(key);
    if (keyStr.length() > UDMF_KEY_BUFFER_LEN) {
        LOG_ERROR(UDMF_CAPI, "key length exceeds maximum length, length is %{public}zu", keyStr.length());
        return UDMF_E_INVALID_PARAM;
    }
    pThis->key = keyStr;
    return UDMF_E_OK;
}

Udmf_Intention OH_UdmfOptions_GetIntention(OH_UdmfOptions* pThis)
{
    if (pThis == nullptr) {
        LOG_ERROR(UDMF_CAPI, "The OH_UdmfOptions get intention error, invaild params!");
        return Udmf_Intention {};
    }
    return pThis->intention;
}

int OH_UdmfOptions_SetIntention(OH_UdmfOptions* pThis, Udmf_Intention intention)
{
    if (pThis == nullptr) {
        LOG_ERROR(UDMF_CAPI, "The OH_UdmfOptions set intention error, invaild params!");
        return UDMF_E_INVALID_PARAM;
    }

    pThis->intention = intention;
    return UDMF_E_OK;
}

int OH_UdmfOptions_Reset(OH_UdmfOptions* pThis)
{
    if (pThis == nullptr) {
        LOG_ERROR(UDMF_CAPI, "The OH_UdmfOptions reset error, invaild params!");
        return UDMF_E_INVALID_PARAM;
    }
    pThis->key.clear();
    pThis->intention = Udmf_Intention {};
    return UDMF_E_OK;
}

Udmf_Visibility OH_UdmfOptions_GetVisibility(OH_UdmfOptions* pThis)
{
    if (pThis == nullptr) {
        LOG_ERROR(UDMF_CAPI, "The Udmf_Visibility get visibility error, invaild params!");
        return Udmf_Visibility::UDMF_ALL;
    }
    return pThis->visibility;
}

int OH_UdmfOptions_SetVisibility(OH_UdmfOptions* pThis, Udmf_Visibility visibility)
{
    if (pThis == nullptr) {
        LOG_ERROR(UDMF_CAPI, "The Udmf_Visibility set visibility error, invaild params!");
        return UDMF_E_INVALID_PARAM;
    }
    pThis->visibility = visibility;
    return UDMF_E_OK;
}

int OH_Udmf_GetUnifiedData(const char* key, Udmf_Intention intention, OH_UdmfData* data)
{
    if (!IsUnifiedDataValid(data) || key == nullptr) {
        LOG_ERROR(UDMF_CAPI, "Invalid unifiedData or key.");
        return UDMF_E_INVALID_PARAM;
    }
    Intention queryOptIntent;
    auto it = VAILD_INTENTIONS.find(intention);
    if (it != VAILD_INTENTIONS.end()) {
        queryOptIntent = it->second;
    } else {
        LOG_ERROR(UDMF_CAPI, "The intention is invalid");
        return UDMF_E_INVALID_PARAM;
    }
    QueryOption query = {.key = std::string(key), .intention = queryOptIntent};
    std::shared_ptr<UnifiedData> result;
    if (Intention::UD_INTENTION_DRAG == queryOptIntent) {
        result = std::make_shared<UnifiedData>();
        if (UdmfClient::GetInstance().GetData(query, *result) != E_OK) {
            LOG_ERROR(UDMF_CAPI, "get data error");
            return UDMF_ERR;
        }
    } else if (UnifiedDataUtils::IsFileMangerIntention(UD_INTENTION_MAP.at(queryOptIntent))) {
        std::vector<UnifiedData> unifiedDataSet;
        auto ret = UdmfClient::GetInstance().GetBatchData(query, unifiedDataSet);
        if (ret != E_OK) {
            LOG_ERROR(UDMF_CAPI, "get batchdata error:%{public}d", ret);
            return UDMF_ERR;
        }
        if (unifiedDataSet.empty()) {
            return UDMF_E_OK;
        }
        result = std::make_shared<UnifiedData>(std::move(unifiedDataSet.front()));
    } else {
        return UDMF_E_OK;
    }
    std::unique_lock<std::mutex> lock(data->mutex);
    data->unifiedData_.swap(result);
    ClearUnifiedDataCache(data, std::move(lock));
    return UDMF_E_OK;
}

int OH_Udmf_GetUnifiedDataByOptions(OH_UdmfOptions* options, OH_UdmfData** dataArray, unsigned int* dataSize)
{
    if (options == nullptr || dataSize == nullptr || dataArray == nullptr) {
        LOG_ERROR(UDMF_CAPI, "The input param error");
        return UDMF_E_INVALID_PARAM;
    }
    Intention queryOptIntent;
    switch (options->intention) {
        case UDMF_INTENTION_DATA_HUB:
            queryOptIntent = Intention::UD_INTENTION_DATA_HUB;
            break;
        case UDMF_INTENTION_SYSTEM_SHARE:
            queryOptIntent = Intention::UD_INTENTION_SYSTEM_SHARE;
            break;
        case UDMF_INTENTION_PICKER:
            queryOptIntent = Intention::UD_INTENTION_PICKER;
            break;
        case UDMF_INTENTION_MENU:
            queryOptIntent = Intention::UD_INTENTION_MENU;
            break;
        default:
            LOG_ERROR(UDMF_CAPI, "Intention error, it's not one of the above enumerations");
            return UDMF_E_INVALID_PARAM;
    }
    QueryOption query = {.key = std::string(options->key), .intention = queryOptIntent};

    std::vector<UnifiedData> unifiedData;
    int32_t ret = UdmfClient::GetInstance().GetBatchData(query, unifiedData);
    if (ret != E_OK) {
        LOG_ERROR(UDMF_CAPI, "Get batch data error,ret = %{public}d", ret);
        return UDMF_ERR;
    }
    *dataSize = unifiedData.size();
    if (*dataSize == 0) {
        return E_OK;
    }
    *dataArray = new (std::nothrow) OH_UdmfData[*dataSize];
    if (*dataArray == nullptr) {
        LOG_ERROR(UDMF_CAPI, "New dataArray error");
        *dataSize = 0;
        return UDMF_ERR;
    }
    for (unsigned int i = 0; i < *dataSize; i++) {
        (*dataArray)[i].unifiedData_ = std::make_shared<UnifiedData>(unifiedData[i]);
    }
    return UDMF_E_OK;
}

int OH_Udmf_SetUnifiedData(Udmf_Intention intention, OH_UdmfData* unifiedData, char* key, unsigned int keyLen)
{
    if (!IsUnifiedDataValid(unifiedData) || key == nullptr || keyLen < UDMF_KEY_BUFFER_LEN) {
        LOG_ERROR(UDMF_CAPI, "Invalid unifiedData, key or keyLen.");
        return UDMF_E_INVALID_PARAM;
    }
    Intention customOptIntent;
    auto it = VAILD_INTENTIONS.find(intention);
    if (it != VAILD_INTENTIONS.end()) {
        customOptIntent = it->second;
    } else {
        LOG_ERROR(UDMF_CAPI, "The intention is invalid");
        return UDMF_E_INVALID_PARAM;
    }
    CustomOption option = {.intention = customOptIntent};
    std::string keyStr;
    auto nativeData = GetUnifiedDataSnapshot(unifiedData);
    int32_t status = UdmfClient::GetInstance().SetData(option, nativeData, keyStr);
    if (status != E_OK) {
        LOG_ERROR(UDMF_CAPI, "Set data error, status = %{public}d", status);
        return UDMF_ERR;
    }
    if (strcpy_s(key, keyLen, keyStr.c_str()) != EOK) {
        LOG_ERROR(UDMF_CAPI, "String copy failed");
        return UDMF_ERR;
    }
    return UDMF_E_OK;
}

int OH_Udmf_SetUnifiedDataByOptions(OH_UdmfOptions* options, OH_UdmfData* unifiedData, char* key, unsigned int keyLen)
{
    if (!IsUnifiedDataValid(unifiedData) || key == nullptr || keyLen < UDMF_KEY_BUFFER_LEN || options == nullptr) {
        LOG_ERROR(UDMF_CAPI, "The set param invalid");
        return UDMF_E_INVALID_PARAM;
    }
    Intention customOptIntent;
    switch (options->intention) {
        case UDMF_INTENTION_DATA_HUB:
            customOptIntent = Intention::UD_INTENTION_DATA_HUB;
            break;
        case UDMF_INTENTION_SYSTEM_SHARE:
            customOptIntent = Intention::UD_INTENTION_SYSTEM_SHARE;
            break;
        case UDMF_INTENTION_PICKER:
            customOptIntent = Intention::UD_INTENTION_PICKER;
            break;
        case UDMF_INTENTION_MENU:
            customOptIntent = Intention::UD_INTENTION_MENU;
            break;
        default:
            LOG_ERROR(UDMF_CAPI, "Intention error, it's not one of the above enumerations");
            return UDMF_E_INVALID_PARAM;
    }
    Visibility customOptVisibility;
    switch (options->visibility) {
        case UDMF_ALL:
            customOptVisibility = Visibility::VISIBILITY_ALL;
            break;
        case UDMF_OWN_PROCESS:
            customOptVisibility = Visibility::VISIBILITY_OWN_PROCESS;
            break;
        default:
            LOG_ERROR(UDMF_CAPI, "Invalid visibility value: %{public}d", options->visibility);
            return UDMF_E_INVALID_PARAM;
    }
    CustomOption option = {.intention = customOptIntent, .visibility = customOptVisibility};
    std::string keyStr;
    auto nativeData = GetUnifiedDataSnapshot(unifiedData);
    int32_t ret = UdmfClient::GetInstance().SetData(option, nativeData, keyStr);
    if (ret != E_OK) {
        LOG_ERROR(UDMF_CAPI, "Set data error, ret = %{public}d", ret);
        return UDMF_ERR;
    }
    if (strcpy_s(key, keyLen, keyStr.c_str()) != E_OK) {
        LOG_ERROR(UDMF_CAPI, "String copy failed");
        return UDMF_ERR;
    }
    return UDMF_E_OK;
}

int OH_Udmf_UpdateUnifiedData(OH_UdmfOptions* options, OH_UdmfData* unifiedData)
{
    if (!IsUnifiedDataValid(unifiedData) || options == nullptr || options->key.empty()) {
        LOG_ERROR(UDMF_CAPI, "The update error, lnvaild params!");
        return UDMF_E_INVALID_PARAM;
    }
    if (options->intention != UDMF_INTENTION_DATA_HUB) {
        LOG_ERROR(UDMF_CAPI, "Intention error, Intention is %{public}d", options->intention);
        return UDMF_E_INVALID_PARAM;
    }
    QueryOption query = {.key = options->key};
    auto nativeData = GetUnifiedDataSnapshot(unifiedData);
    int32_t ret = UdmfClient::GetInstance().UpdateData(query, nativeData);
    if (ret != E_OK) {
        LOG_ERROR(UDMF_CAPI, "Updata error,ret = %{public}d", ret);
        return UDMF_ERR;
    }
    return UDMF_E_OK;
}

int OH_Udmf_DeleteUnifiedData(OH_UdmfOptions* options, OH_UdmfData** dataArray, unsigned int* dataSize)
{
    if (options == nullptr || dataSize == nullptr || dataArray == nullptr) {
        LOG_ERROR(UDMF_CAPI, "The delete param invalid");
        return UDMF_E_INVALID_PARAM;
    }
    Intention queryOptIntent;
    switch (options->intention) {
        case UDMF_INTENTION_DATA_HUB:
            queryOptIntent = Intention::UD_INTENTION_DATA_HUB;
            break;
        case UDMF_INTENTION_SYSTEM_SHARE:
            queryOptIntent = Intention::UD_INTENTION_SYSTEM_SHARE;
            break;
        case UDMF_INTENTION_PICKER:
            queryOptIntent = Intention::UD_INTENTION_PICKER;
            break;
        case UDMF_INTENTION_MENU:
            queryOptIntent = Intention::UD_INTENTION_MENU;
            break;
        default:
            LOG_ERROR(UDMF_CAPI, "Intention error, it's not one of the above enumerations");
            return UDMF_E_INVALID_PARAM;
    }
    QueryOption query = {.key = options->key, .intention = queryOptIntent};
    std::vector<UnifiedData> unifiedData;
    int32_t ret = UdmfClient::GetInstance().DeleteData(query, unifiedData);
    if (ret != E_OK) {
        LOG_ERROR(UDMF_CAPI, "Delete data error,key is %{public}s, ret = %{public}d",
            query.key.c_str(), ret);
        return UDMF_ERR;
    }
    *dataSize = unifiedData.size();
    *dataArray = new (std::nothrow) OH_UdmfData[*dataSize];
    if (*dataArray == nullptr) {
        LOG_ERROR(UDMF_CAPI, "New dataArray error");
        return UDMF_ERR;
    }
    for (unsigned int i = 0; i < *dataSize; i++) {
        (*dataArray)[i].unifiedData_ = std::make_shared<UnifiedData>(unifiedData[i]);
    }
    return UDMF_E_OK;
}

void OH_Udmf_DestroyDataArray(OH_UdmfData** dataArray, unsigned int dataSize)
{
    if (dataArray == nullptr || *dataArray == nullptr) {
        LOG_ERROR(UDMF_CAPI, "The DestroyDataArray error, invaild params!");
        return;
    }
    for (unsigned int i = 0; i < dataSize; ++i) {
        auto &data = (*dataArray)[i];
        ClearUnifiedDataCache(&data, std::unique_lock<std::mutex>(data.mutex));
    }
    delete[] *dataArray;
    *dataArray = nullptr;
}

OH_UdmfRecord* OH_UdmfRecord_Create()
{
    OH_UdmfRecord* record = new (std::nothrow) OH_UdmfRecord;
    if (record == nullptr) {
        LOG_ERROR(UDMF_CAPI, "Failed to apply for memory.");
        return nullptr;
    }
    record->record_ = std::make_shared<UnifiedRecord>();
    return record;
}

void OH_UdmfRecord_Destroy(OH_UdmfRecord* record)
{
    if (record == nullptr) {
        LOG_ERROR(UDMF_CAPI, "Record is nullptr.");
        return;
    }
    {
        std::lock_guard<std::recursive_mutex> lock(record->mutex);
        if (record->recordData != nullptr) {
            delete[] record->recordData;
            record->recordData = nullptr;
        }
        NdkDataConversion::DestroyStringArray(record->typesArray, record->typesCount);
    }
    delete record;
}

int OH_UdmfRecord_AddGeneralEntry(OH_UdmfRecord* record, const char* typeId,
                                  const unsigned char* entry, unsigned int count)
{
    if (!IsUnifiedRecordValid(record) || typeId == nullptr || entry == nullptr || count == 0 ||
        count > MAX_GENERAL_ENTRY_SIZE || strlen(typeId) > MAX_KEY_STRING_LEN) {
        LOG_ERROR(UDMF_CAPI, "Invalid record, typeId, entry or count.");
        return UDMF_E_INVALID_PARAM;
    }
    std::vector<uint8_t> recordValue(entry, entry + count);
    auto obj = std::make_shared<Object>();
    obj->value_[UNIFORM_DATA_TYPE] = typeId;
    obj->value_[ARRAY_BUFFER] = std::move(recordValue);
    obj->value_[ARRAY_BUFFER_LENGTH] = static_cast<int>(count);
    std::lock_guard<std::recursive_mutex> lock(record->mutex);
    if (record->record_->GetType() == UD_BUTT) {
        record->record_ = std::make_shared<ApplicationDefinedRecord>(APPLICATION_DEFINED_RECORD, obj);
        record->record_->SetUtdId(typeId);
    } else {
        record->record_->AddEntry(typeId, obj);
    }
    delete[] record->recordData;
    record->recordData = nullptr;
    record->recordDataLen = 0;
    record->lastType.clear();
    return UDMF_E_OK;
}

static int ReadGeneralEntry(const std::shared_ptr<UnifiedRecord>& nativeRecord, const char* typeId,
    std::vector<uint8_t>& bytes)
{
    auto value = nativeRecord->GetEntry(typeId);
    if (!std::holds_alternative<std::shared_ptr<Object>>(value)) {
        LOG_ERROR(UDMF_CAPI, "Not contains right data type.");
        return UDMF_ERR;
    }
    auto object = std::get<std::shared_ptr<Object>>(value);
    if (object == nullptr) {
        LOG_ERROR(UDMF_CAPI, "object is nullptr!");
        return UDMF_ERR;
    }
    if (!object->GetValue(ARRAY_BUFFER, bytes) || bytes.empty()) {
        LOG_ERROR(UDMF_CAPI, "Array buffer data is missing or empty.");
        return UDMF_ERR;
    }
    if (bytes.size() > MAX_GENERAL_ENTRY_SIZE) {
        LOG_INFO(UDMF_CAPI, "data size exceeds maximum size");
        return UDMF_ERR;
    }
    return UDMF_E_OK;
}

static void ReturnGeneralEntry(OH_UdmfRecord* record, unsigned char** entry, unsigned int* count,
    std::vector<uint8_t>* copy)
{
    *entry = record->recordData;
    *count = record->recordDataLen;
    if (copy != nullptr) {
        copy->assign(record->recordData, record->recordData + record->recordDataLen);
    }
}

static std::unique_ptr<unsigned char[]> CopyGeneralEntryBuffer(const std::vector<uint8_t>& bytes)
{
    // Preserve the C API's allocation-failure return when exceptions are disabled.
    auto data = new (std::nothrow) unsigned char[bytes.size()];
    if (data == nullptr) {
        return nullptr;
    }
    std::unique_ptr<unsigned char[]> buffer(data);
    std::copy(bytes.begin(), bytes.end(), buffer.get());
    return buffer;
}

static int GetGeneralEntry(OH_UdmfRecord* record, const char* typeId, unsigned char** entry, unsigned int* count,
    std::vector<uint8_t>* copy)
{
    if (!IsUnifiedRecordValid(record) || typeId == nullptr || entry == nullptr || count == nullptr) {
        LOG_ERROR(UDMF_CAPI, "Invalid record, typeId, entry or count.");
        return UDMF_E_INVALID_PARAM;
    }
    std::lock_guard<std::recursive_mutex> lock(record->mutex);
    if (!record->record_->HasType(typeId)) {
        LOG_ERROR(UDMF_CAPI, "not has typeId");
        return UDMF_E_INVALID_PARAM;
    }
    if (record->recordData != nullptr && record->lastType == typeId) {
        LOG_DEBUG(UDMF_CAPI, "return cache value");
        ReturnGeneralEntry(record, entry, count, copy);
        return UDMF_E_OK;
    }
    auto nativeRecord = record->record_;
    nativeRecord->InitObject();
    std::vector<uint8_t> bytes;
    int status = ReadGeneralEntry(nativeRecord, typeId, bytes);
    if (status != UDMF_E_OK) {
        LOG_ERROR(UDMF_CAPI, "Get value from valueType failed. result: %{public}d", status);
        return status;
    }
    auto buffer = CopyGeneralEntryBuffer(bytes);
    if (buffer == nullptr) {
        LOG_ERROR(UDMF_CAPI, "Failed to apply for memory.");
        return UDMF_ERR;
    }
    delete[] record->recordData;
    record->recordData = buffer.release();
    record->recordDataLen = bytes.size();
    record->lastType = typeId;
    ReturnGeneralEntry(record, entry, count, nullptr);
    if (copy != nullptr) {
        copy->swap(bytes);
    }
    return UDMF_E_OK;
}

int OH_UdmfRecord_GetGeneralEntry(OH_UdmfRecord* record, const char* typeId, unsigned char** entry, unsigned int* count)
{
    return GetGeneralEntry(record, typeId, entry, count, nullptr);
}

template<typename T>
void AddUds(OH_UdmfRecord* record, UdsObject* udsObject, UDType type)
{
    std::shared_ptr<Object> object;
    {
        std::lock_guard<std::mutex> lock(udsObject->mutex);
        object = udsObject->obj;
    }
    std::lock_guard<std::recursive_mutex> lock(record->mutex);
    if (record->record_->GetType() == UD_BUTT) {
        record->record_ = std::make_shared<T>(type, object);
    } else {
        record->record_->AddEntry(UtdUtils::GetUtdIdFromUtdEnum(type), object);
    }
}

static std::shared_ptr<File> CreateVirtualFileRecord(UDType type, const ValueType &value)
{
    switch (type) {
        case UDType::FILE:
            return std::make_shared<File>(type, value);
        case UDType::IMAGE:
            return std::make_shared<Image>(type, value);
        case UDType::VIDEO:
            return std::make_shared<Video>(type, value);
        case UDType::AUDIO:
            return std::make_shared<Audio>(type, value);
        case UDType::FOLDER:
            return std::make_shared<Folder>(type, value);
        default:
            return nullptr;
    }
}

int OH_UdmfRecord_AddPlainText(OH_UdmfRecord* record, OH_UdsPlainText* plainText)
{
    if (!IsUnifiedRecordValid(record) || IsInvalidUdsObjectPtr(plainText, UDS_PLAIN_TEXT_STRUCT_ID)) {
        LOG_ERROR(UDMF_CAPI, "Invalid record or plainText.");
        return UDMF_E_INVALID_PARAM;
    }
    AddUds<PlainText>(record, plainText, PLAIN_TEXT);
    return UDMF_E_OK;
}

int OH_UdmfRecord_AddHyperlink(OH_UdmfRecord* record, OH_UdsHyperlink* hyperlink)
{
    if (!IsUnifiedRecordValid(record) || IsInvalidUdsObjectPtr(hyperlink, UDS_HYPERLINK_STRUCT_ID)) {
        LOG_ERROR(UDMF_CAPI, "Invalid record or hyperlink.");
        return UDMF_E_INVALID_PARAM;
    }
    AddUds<Link>(record, hyperlink, HYPERLINK);
    return UDMF_E_OK;
}

int OH_UdmfRecord_AddHtml(OH_UdmfRecord* record, OH_UdsHtml* html)
{
    if (!IsUnifiedRecordValid(record) || IsInvalidUdsObjectPtr(html, UDS_HTML_STRUCT_ID)) {
        LOG_ERROR(UDMF_CAPI, "Invalid record or html.");
        return UDMF_E_INVALID_PARAM;
    }
    AddUds<Html>(record, html, HTML);
    return UDMF_E_OK;
}

int OH_UdmfRecord_AddAppItem(OH_UdmfRecord* record, OH_UdsAppItem* appItem)
{
    if (!IsUnifiedRecordValid(record) || IsInvalidUdsObjectPtr(appItem, UDS_APP_ITEM_STRUCT_ID)) {
        LOG_ERROR(UDMF_CAPI, "Invalid record or appItem.");
        return UDMF_E_INVALID_PARAM;
    }
    AddUds<SystemDefinedAppItem>(record, appItem, SYSTEM_DEFINED_APP_ITEM);
    return UDMF_E_OK;
}

static int AddVirtualFileUri(OH_UdmfRecord* record, UDType type, const std::shared_ptr<Object>& object,
    const std::shared_ptr<NdkVirtualEntryInfo>& virtualEntry)
{
    std::lock_guard<std::recursive_mutex> lock(record->mutex);
    if (record->record_->GetType() != UD_BUTT) {
        LOG_ERROR(UDMF_CAPI, "Virtual file URI must be the primary entry of a record");
        return UDMF_E_INVALID_PARAM;
    }
    auto file = CreateVirtualFileRecord(type, object);
    if (file == nullptr || !AttachNdkVirtualEntry(file, virtualEntry)) {
        LOG_ERROR(UDMF_CAPI, "Attach virtual file entry failed");
        return UDMF_ERR;
    }
    record->record_ = std::move(file);
    return UDMF_E_OK;
}

int OH_UdmfRecord_AddFileUri(OH_UdmfRecord* record, OH_UdsFileUri* fileUri)
{
    if (!IsUnifiedRecordValid(record) || IsInvalidUdsObjectPtr(fileUri, UDS_FILE_URI_STRUCT_ID)) {
        LOG_ERROR(UDMF_CAPI, "Invalid record or fileUri.");
        return UDMF_E_INVALID_PARAM;
    }
    std::string fileType;
    std::shared_ptr<Object> object;
    std::shared_ptr<NdkVirtualEntryInfo> virtualEntry;
    {
        std::lock_guard<std::mutex> lock(fileUri->mutex);
        auto value = fileUri->obj->value_.find(FILE_TYPE);
        if (value == fileUri->obj->value_.end() || !std::holds_alternative<std::string>(value->second)) {
            LOG_ERROR(UDMF_CAPI, "FileType is missing or invalid.");
            return UDMF_ERR;
        }
        fileType = std::get<std::string>(value->second);
        object = fileUri->obj;
        virtualEntry = fileUri->virtualEntry_;
    }
    std::map<UDType, std::function<void(OH_UdmfRecord*, OH_UdsFileUri*)>> addFileUriFuncs = {
        {UDType::FILE, [](OH_UdmfRecord* record, OH_UdsFileUri* fileUri)
            { AddUds<File>(record, fileUri, UDType::FILE); }},
        {UDType::IMAGE, [](OH_UdmfRecord* record, OH_UdsFileUri* fileUri)
            { AddUds<Image>(record, fileUri, UDType::IMAGE); }},
        {UDType::VIDEO, [](OH_UdmfRecord* record, OH_UdsFileUri* fileUri)
            {  AddUds<Video>(record, fileUri, UDType::VIDEO); }},
        {UDType::AUDIO, [](OH_UdmfRecord* record, OH_UdsFileUri* fileUri)
            {  AddUds<Audio>(record, fileUri, UDType::AUDIO); }},
        {UDType::FOLDER, [](OH_UdmfRecord* record, OH_UdsFileUri* fileUri)
            {  AddUds<Folder>(record, fileUri, UDType::FOLDER); }},
    };
    int32_t utdId = UDType::FILE;
    std::string subFileType = UnifiedDataUtils::GetBelongsToFileType(fileType);
    if (!subFileType.empty()) {
        utdId = static_cast<UDType>(UtdUtils::GetUtdEnumFromUtdId(subFileType));
    }
    UDType type = static_cast<UDType>(utdId);
    if (virtualEntry != nullptr) {
        return AddVirtualFileUri(record, type, object, virtualEntry);
    }
    auto function = addFileUriFuncs.find(type);
    if (function == addFileUriFuncs.end()) {
        LOG_ERROR(UDMF_CAPI, "Unsupported file type.");
        return UDMF_E_INVALID_PARAM;
    }
    function->second(record, fileUri);
    return UDMF_E_OK;
}

int OH_UdmfRecord_AddPixelMap(OH_UdmfRecord* record, OH_UdsPixelMap* pixelMap)
{
    if (!IsUnifiedRecordValid(record) || IsInvalidUdsObjectPtr(pixelMap, UDS_PIXEL_MAP_STRUCT_ID)) {
        LOG_ERROR(UDMF_CAPI, "Invalid record or pixelMap.");
        return UDMF_E_INVALID_PARAM;
    }
    AddUds<SystemDefinedPixelMap>(record, pixelMap, UDType::SYSTEM_DEFINED_PIXEL_MAP);
    return UDMF_E_OK;
}

int GetUds(OH_UdmfRecord* record, UdsObject* udsObject, UDType type)
{
    std::lock_guard<std::recursive_mutex> recordLock(record->mutex);
    auto nativeRecord = record->record_;
    nativeRecord->InitObject();
    auto value = nativeRecord->GetEntry(UtdUtils::GetUtdIdFromUtdEnum(type));
    if (!std::holds_alternative<std::shared_ptr<Object>>(value)) {
        LOG_ERROR(UDMF_CAPI, "Entry value is invalid.");
        return UDMF_ERR;
    }
    std::lock_guard<std::mutex> objectLock(udsObject->mutex);
    udsObject->obj = std::get<std::shared_ptr<Object>>(value);
    return UDMF_E_OK;
}

int OH_UdmfRecord_AddArrayBuffer(OH_UdmfRecord* record, const char* type, OH_UdsArrayBuffer* buffer)
{
    if (!IsUnifiedRecordValid(record) || type == nullptr || strlen(type) > MAX_KEY_STRING_LEN ||
        IsInvalidUdsObjectPtr(buffer, UDS_ARRAY_BUFFER_STRUCT_ID)) {
        LOG_ERROR(UDMF_CAPI, "Invalid record, type or buffer.");
        return UDMF_E_INVALID_PARAM;
    }
    std::vector<uint8_t> bytes;
    {
        std::lock_guard<std::mutex> lock(buffer->mutex);
        auto entry = buffer->obj->value_.find(ARRAY_BUFFER);
        if (entry == buffer->obj->value_.end() ||
            !std::holds_alternative<std::vector<uint8_t>>(entry->second)) {
            LOG_ERROR(UDMF_CAPI, "Array buffer entry is missing.");
            return UDMF_E_INVALID_PARAM;
        }
        const auto& value = std::get<std::vector<uint8_t>>(entry->second);
        if (value.empty() || value.size() > MAX_GENERAL_ENTRY_SIZE) {
            LOG_ERROR(UDMF_CAPI, "Array buffer is empty or exceeds maximum size.");
            return UDMF_E_INVALID_PARAM;
        }
        bytes.assign(value.begin(), value.end());
        buffer->obj->value_[UNIFORM_DATA_TYPE] = type;
    }
    return OH_UdmfRecord_AddGeneralEntry(record, type, bytes.data(), bytes.size());
}

int OH_UdmfRecord_AddContentForm(OH_UdmfRecord* record, OH_UdsContentForm* contentForm)
{
    if (!IsUnifiedRecordValid(record) || IsInvalidUdsObjectPtr(contentForm, UDS_CONTENT_FORM_STRUCT_ID)) {
        LOG_ERROR(UDMF_CAPI, "Invalid record or contentForm.");
        return UDMF_E_INVALID_PARAM;
    }
    AddUds<UnifiedRecord>(record, contentForm, UDType::CONTENT_FORM);
    return UDMF_E_OK;
}

int OH_UdmfRecord_GetPlainText(OH_UdmfRecord* record, OH_UdsPlainText* plainText)
{
    if (!IsUnifiedRecordValid(record) || IsInvalidUdsObjectPtr(plainText, UDS_PLAIN_TEXT_STRUCT_ID)) {
        LOG_ERROR(UDMF_CAPI, "Invalid record or plainText.");
        return UDMF_E_INVALID_PARAM;
    }
    return GetUds(record, plainText, PLAIN_TEXT);
}

int OH_UdmfRecord_GetHyperlink(OH_UdmfRecord* record, OH_UdsHyperlink* hyperlink)
{
    if (!IsUnifiedRecordValid(record) || IsInvalidUdsObjectPtr(hyperlink, UDS_HYPERLINK_STRUCT_ID)) {
        LOG_ERROR(UDMF_CAPI, "Invalid record or hyperlink.");
        return UDMF_E_INVALID_PARAM;
    }
    return GetUds(record, hyperlink, HYPERLINK);
}

int OH_UdmfRecord_GetHtml(OH_UdmfRecord* record, OH_UdsHtml* html)
{
    if (!IsUnifiedRecordValid(record) || IsInvalidUdsObjectPtr(html, UDS_HTML_STRUCT_ID)) {
        LOG_ERROR(UDMF_CAPI, "Invalid record or html.");
        return UDMF_E_INVALID_PARAM;
    }
    return GetUds(record, html, HTML);
}

int OH_UdmfRecord_GetAppItem(OH_UdmfRecord* record, OH_UdsAppItem* appItem)
{
    if (!IsUnifiedRecordValid(record) || IsInvalidUdsObjectPtr(appItem, UDS_APP_ITEM_STRUCT_ID)) {
        LOG_ERROR(UDMF_CAPI, "Invalid record or appItem.");
        return UDMF_E_INVALID_PARAM;
    }
    return GetUds(record, appItem, SYSTEM_DEFINED_APP_ITEM);
}

int OH_UdmfRecord_GetFileUri(OH_UdmfRecord* record, OH_UdsFileUri* fileUri)
{
    if (!IsUnifiedRecordValid(record) || IsInvalidUdsObjectPtr(fileUri, UDS_FILE_URI_STRUCT_ID)) {
        LOG_ERROR(UDMF_CAPI, "Invalid record or fileUri.");
        return UDMF_E_INVALID_PARAM;
    }
    std::lock_guard<std::recursive_mutex> recordLock(record->mutex);
    if (GetUds(record, fileUri, UDType::FILE_URI) == UDMF_E_OK) {
        return UDMF_E_OK;
    }
    for (auto fileType : FILE_TYPES) {
        int ret = GetUds(record, fileUri, fileType.second);
        if (ret == UDMF_E_OK) {
            std::lock_guard<std::mutex> objectLock(fileUri->mutex);
            fileUri->obj->value_[UNIFORM_DATA_TYPE] = UDMF_META_GENERAL_FILE_URI;
            fileUri->obj->value_[FILE_TYPE] = UtdUtils::GetUtdIdFromUtdEnum(fileType.second);
            return UDMF_E_OK;
        }
    }
    LOG_ERROR(UDMF_CAPI, "could't find file uri");
    return UDMF_E_INVALID_PARAM;
}

int OH_UdmfRecord_GetPixelMap(OH_UdmfRecord* record, OH_UdsPixelMap* pixelMap)
{
    if (!IsUnifiedRecordValid(record) || IsInvalidUdsObjectPtr(pixelMap, UDS_PIXEL_MAP_STRUCT_ID)) {
        LOG_ERROR(UDMF_CAPI, "Invalid record or pixelMap.");
        return UDMF_E_INVALID_PARAM;
    }
    return GetUds(record, pixelMap, UDType::SYSTEM_DEFINED_PIXEL_MAP);
}

int OH_UdmfRecord_GetArrayBuffer(OH_UdmfRecord* record, const char* type, OH_UdsArrayBuffer* buffer)
{
    if (record == nullptr || type == nullptr || buffer == nullptr) {
        LOG_ERROR(UDMF_CAPI, "Invalid record, type or buffer.");
        return UDMF_E_INVALID_PARAM;
    }
    unsigned char* entry = nullptr;
    unsigned int count = 0;
    std::vector<uint8_t> bytes;
    int status = GetGeneralEntry(record, type, &entry, &count, &bytes);
    if (status != UDMF_E_OK) {
        LOG_ERROR(UDMF_CAPI, "OH_UdmfRecord_GetGeneralEntry ret: %{public}d.", status);
        return status;
    }
    return OH_UdsArrayBuffer_SetData(buffer, bytes.data(), count);
}

int OH_UdmfRecord_GetContentForm(OH_UdmfRecord* record, OH_UdsContentForm* contentForm)
{
    if (!IsUnifiedRecordValid(record) || IsInvalidUdsObjectPtr(contentForm, UDS_CONTENT_FORM_STRUCT_ID)) {
        LOG_ERROR(UDMF_CAPI, "Invalid record or contentForm.");
        return UDMF_E_INVALID_PARAM;
    }
    return GetUds(record, contentForm, UDType::CONTENT_FORM);
}

OH_UdmfProperty* OH_UdmfProperty_Create(OH_UdmfData* data)
{
    if (!IsUnifiedDataValid(data)) {
        LOG_ERROR(UDMF_CAPI, "Invalid unifiedData.");
        return nullptr;
    }
    OH_UdmfProperty* properties = new (std::nothrow) OH_UdmfProperty;
    if (properties == nullptr) {
        LOG_ERROR(UDMF_CAPI, "Failed to apply for memory.");
        return nullptr;
    }
    std::lock_guard<std::mutex> lock(data->mutex);
    properties->properties_ = data->unifiedData_->GetProperties();
    return properties;
}

void OH_UdmfProperty_Destroy(OH_UdmfProperty* properties)
{
    if (properties != nullptr) {
        delete properties;
    }
}

const char* OH_UdmfProperty_GetTag(OH_UdmfProperty* properties)
{
    if (!IsUnifiedPropertiesValid(properties)) {
        LOG_ERROR(UDMF_CAPI, "Invalid properties.");
        return nullptr;
    }
    std::lock_guard<std::mutex> lock(properties->mutex);
    return properties->properties_->tag.c_str();
}

int64_t OH_UdmfProperty_GetTimestamp(OH_UdmfProperty* properties)
{
    if (!IsUnifiedPropertiesValid(properties)) {
        LOG_ERROR(UDMF_CAPI, "Invalid properties.");
        return -1;
    }
    return properties->properties_->timestamp;
}

Udmf_ShareOption OH_UdmfProperty_GetShareOption(OH_UdmfProperty* properties)
{
    if (!IsUnifiedPropertiesValid(properties)) {
        LOG_ERROR(UDMF_CAPI, "Invalid properties.");
        return Udmf_ShareOption::SHARE_OPTIONS_INVALID;
    }
    std::lock_guard<std::mutex> lock(properties->mutex);
    switch (properties->properties_->shareOptions) {
        case ShareOptions::IN_APP:
            return Udmf_ShareOption::SHARE_OPTIONS_IN_APP;
        case ShareOptions::CROSS_APP:
        case ShareOptions::CROSS_DEVICE:
            return Udmf_ShareOption::SHARE_OPTIONS_CROSS_APP;
        default:
            return Udmf_ShareOption::SHARE_OPTIONS_INVALID;
    }
}

int OH_UdmfProperty_GetExtrasIntParam(OH_UdmfProperty* properties, const char* key, const int defaultValue)
{
    if (!IsUnifiedPropertiesValid(properties) || key == nullptr) {
        LOG_ERROR(UDMF_CAPI, "Invalid properties or key.");
        return defaultValue;
    }
    std::lock_guard<std::mutex> lock(properties->mutex);
    return properties->properties_->extras.GetIntParam(key, defaultValue);
}

const char* OH_UdmfProperty_GetExtrasStringParam(OH_UdmfProperty* properties, const char* key)
{
    if (!IsUnifiedPropertiesValid(properties) || key == nullptr) {
        LOG_ERROR(UDMF_CAPI, "Invalid properties or key.");
        return nullptr;
    }
    std::lock_guard<std::mutex> lock(properties->mutex);
    properties->extraStr = properties->properties_->extras.GetStringParam(key);
    return properties->extraStr.c_str();
}

int OH_UdmfProperty_SetTag(OH_UdmfProperty* properties, const char* tag)
{
    if (!IsUnifiedPropertiesValid(properties) || tag == nullptr) {
        LOG_ERROR(UDMF_CAPI, "Invalid properties or tag.");
        return UDMF_E_INVALID_PARAM;
    }
    std::lock_guard<std::mutex> lock(properties->mutex);
    properties->properties_->tag = tag;
    return UDMF_E_OK;
}

int OH_UdmfProperty_SetShareOption(OH_UdmfProperty* properties, Udmf_ShareOption option)
{
    if (!IsUnifiedPropertiesValid(properties)) {
        LOG_ERROR(UDMF_CAPI, "Invalid properties.");
        return UDMF_E_INVALID_PARAM;
    }
    std::lock_guard<std::mutex> lock(properties->mutex);
    switch (option) {
        case Udmf_ShareOption::SHARE_OPTIONS_IN_APP:
            properties->properties_->shareOptions = ShareOptions::IN_APP;
            break;
        case Udmf_ShareOption::SHARE_OPTIONS_CROSS_APP:
            properties->properties_->shareOptions = ShareOptions::CROSS_APP;
            break;
        default:
            LOG_ERROR(UDMF_CAPI, "Invalid share option.");
            return UDMF_E_INVALID_PARAM;
    }
    return UDMF_E_OK;
}

int OH_UdmfProperty_SetExtrasIntParam(OH_UdmfProperty* properties, const char* key, int param)
{
    if (!IsUnifiedPropertiesValid(properties) || key == nullptr) {
        LOG_ERROR(UDMF_CAPI, "Invalid properties or key.");
        return UDMF_E_INVALID_PARAM;
    }
    std::lock_guard<std::mutex> lock(properties->mutex);
    properties->properties_->extras.SetParam(key, OHOS::AAFwk::Integer::Box(param));
    return UDMF_E_OK;
}

int OH_UdmfProperty_SetExtrasStringParam(OH_UdmfProperty* properties, const char* key, const char* param)
{
    if (!IsUnifiedPropertiesValid(properties) || key == nullptr || param == nullptr) {
        LOG_ERROR(UDMF_CAPI, "Invalid properties, key or param.");
        return UDMF_E_INVALID_PARAM;
    }
    std::lock_guard<std::mutex> lock(properties->mutex);
    properties->properties_->extras.SetParam(key, OHOS::AAFwk::String::Box(param));
    return UDMF_E_OK;
}

int OH_UdmfProperty_SetAuthPermission(OH_UdmfProperty* properties, uint32_t authPolicy)
{
    if (!IsUnifiedPropertiesValid(properties)) {
        LOG_ERROR(UDMF_CAPI, "Invalid properties.");
        return UDMF_E_INVALID_PARAM;
    }
    std::lock_guard<std::mutex> lock(properties->mutex);
    if (!IsAuthPolicyValid(authPolicy)) {
        LOG_ERROR(UDMF_CAPI, "invalid auth policy.");
        properties->properties_->uriAuthorizationPolicies.emplace_back(UriPermission::NONE);
        return UDMF_E_INVALID_PARAM;
    }
    properties->properties_->uriAuthorizationPolicies = UriPermissionUtil::FromMask(NormalizeAuthPolicy(authPolicy));
    return UDMF_E_OK;
}

OH_UdmfRecordProvider* OH_UdmfRecordProvider_Create()
{
    OH_UdmfRecordProvider* provider = new (std::nothrow) OH_UdmfRecordProvider();
    if (provider == nullptr) {
        LOG_ERROR(UDMF_CAPI, "allocate OH_UdmfRecordProvider memory fail");
    }
    return provider;
}

int OH_UdmfRecordProvider_Destroy(OH_UdmfRecordProvider* provider)
{
    if (provider == nullptr) {
        LOG_ERROR(UDMF_CAPI, "Provider is nullptr.");
        return UDMF_E_INVALID_PARAM;
    }
    if (provider->context != nullptr && provider->finalize != nullptr) {
        (provider->finalize)(provider->context);
        LOG_INFO(UDMF_CAPI, "free context finished");
    }
    delete provider;
    return UDMF_E_OK;
}

int OH_UdmfRecordProvider_SetData(OH_UdmfRecordProvider* provider, void* context,
    const OH_UdmfRecordProvider_GetData callback, const UdmfData_Finalize finalize)
{
    if (provider == nullptr || callback == nullptr) {
        LOG_ERROR(UDMF_CAPI, "Provider or callback is nullptr.");
        return UDMF_E_INVALID_PARAM;
    }
    provider->callback = callback;
    if (context != nullptr && finalize == nullptr) {
        LOG_ERROR(UDMF_CAPI, "finalize function is null when context not null");
        return UDMF_E_INVALID_PARAM;
    }
    provider->context = context;
    provider->finalize = finalize;
    return UDMF_E_OK;
}

int OH_UdmfRecord_SetProvider(OH_UdmfRecord* record, const char* const* types, unsigned int count,
    OH_UdmfRecordProvider* provider)
{
    if (!IsUnifiedRecordValid(record) || types == nullptr || count == 0
        || count > MAX_TYPES_COUNT || provider == nullptr) {
        LOG_ERROR(UDMF_CAPI, "Invalid record, types or provider.");
        return UDMF_E_INVALID_PARAM;
    }
    std::shared_ptr<DataProviderImpl> providerBox = std::make_shared<DataProviderImpl>();
    providerBox->SetInnerProvider(provider);
    std::vector<std::string> udTypes;
    std::set<std::string> udTypeSet;
    for (unsigned int i = 0; i < count; ++i) {
        if (types[i] == nullptr) {
            LOG_ERROR(UDMF_CAPI, "The type with index %{public}d is empty", i);
            continue;
        }
        if (udTypeSet.count(types[i]) == 0) {
            udTypeSet.emplace(types[i]);
            udTypes.emplace_back(types[i]);
        }
    }
    std::lock_guard<std::recursive_mutex> lock(record->mutex);
    record->record_->SetEntryGetter(udTypes, providerBox);
    return UDMF_E_OK;
}

int OH_UdmfProgressInfo_GetProgress(OH_Udmf_ProgressInfo* progressInfo)
{
    if (progressInfo == nullptr) {
        LOG_ERROR(UDMF_CAPI, "progressInfo is nullptr");
        return UDMF_E_INVALID_PARAM;
    }
    return progressInfo->progress;
}

int OH_UdmfProgressInfo_GetStatus(OH_Udmf_ProgressInfo* progressInfo)
{
    if (progressInfo == nullptr) {
        LOG_ERROR(UDMF_CAPI, "progressInfo is nullptr");
        return UDMF_E_INVALID_PARAM;
    }
    return progressInfo->status;
}

OH_UdmfGetDataParams* OH_UdmfGetDataParams_Create()
{
    OH_UdmfGetDataParams *params =  new (std::nothrow) OH_UdmfGetDataParams();
    if (params == nullptr) {
        LOG_ERROR(UDMF_CAPI, "allocate OH_UdmfGetDataParams memory fail");
        return nullptr;
    }
    return params;
}

void OH_UdmfGetDataParams_Destroy(OH_UdmfGetDataParams* pThis)
{
    if (pThis == nullptr) {
        return;
    }
    delete pThis;
}

void OH_UdmfGetDataParams_SetDestUri(OH_UdmfGetDataParams* params, const char* destUri)
{
    if (params == nullptr || destUri == nullptr) {
        LOG_ERROR(UDMF_CAPI, "Params or destUri is nullptr.");
        return;
    }
    params->destUri = std::string(destUri);
}

void OH_UdmfGetDataParams_SetFileConflictOptions(OH_UdmfGetDataParams* params, const Udmf_FileConflictOptions options)
{
    if (params == nullptr) {
        LOG_ERROR(UDMF_CAPI, "Params is nullptr.");
        return;
    }
    params->fileConflictOptions = options;
}

void OH_UdmfGetDataParams_SetProgressIndicator(OH_UdmfGetDataParams* params,
    const Udmf_ProgressIndicator progressIndicator)
{
    if (params == nullptr) {
        LOG_ERROR(UDMF_CAPI, "Params is nullptr.");
        return;
    }
    params->progressIndicator = progressIndicator;
}

void OH_UdmfGetDataParams_SetDataProgressListener(OH_UdmfGetDataParams* params,
    const OH_Udmf_DataProgressListener dataProgressListener)
{
    if (params == nullptr) {
        LOG_ERROR(UDMF_CAPI, "Params is nullptr.");
        return;
    }
    params->dataProgressListener = dataProgressListener;
}

void OH_UdmfGetDataParams_SetAcceptableInfo(OH_UdmfGetDataParams* params, OH_UdmfDataLoadInfo* acceptableInfo)
{
    if (params == nullptr || acceptableInfo == nullptr) {
        LOG_ERROR(UDMF_CAPI, "Params or acceptableInfo is nullptr.");
        return;
    }
    std::lock_guard<std::mutex> lock(*acceptableInfo->mutex);
    params->acceptableInfo = *acceptableInfo;
}

OH_UdmfDataLoadParams* OH_UdmfDataLoadParams_Create()
{
    OH_UdmfDataLoadParams *params = new (std::nothrow) OH_UdmfDataLoadParams;
    if (params == nullptr) {
        LOG_ERROR(UDMF_CAPI, "Allocate OH_UdmfDataLoadParams memory failed.");
        return nullptr;
    }
    return params;
}

void OH_UdmfDataLoadParams_Destroy(OH_UdmfDataLoadParams* pThis)
{
    if (pThis == nullptr) {
        LOG_ERROR(UDMF_CAPI, "Params is nullptr.");
        return;
    }
    delete pThis;
}

void OH_UdmfDataLoadParams_SetLoadHandler(OH_UdmfDataLoadParams* params, const OH_Udmf_DataLoadHandler dataLoadHandler)
{
    if (params == nullptr) {
        LOG_ERROR(UDMF_CAPI, "Params is nullptr.");
        return;
    }
    params->dataLoadHandler = dataLoadHandler;
}

void OH_UdmfDataLoadParams_SetDataLoadInfo(OH_UdmfDataLoadParams* params, OH_UdmfDataLoadInfo* dataLoadInfo)
{
    if (params == nullptr || dataLoadInfo == nullptr) {
        LOG_ERROR(UDMF_CAPI, "Params or dataLoadInfo is nullptr.");
        return;
    }
    std::lock_guard<std::mutex> lock(*dataLoadInfo->mutex);
    params->dataLoadInfo = *dataLoadInfo;
}

OH_UdmfDataLoadInfo* OH_UdmfDataLoadInfo_Create()
{
    OH_UdmfDataLoadInfo *params = new (std::nothrow) OH_UdmfDataLoadInfo;
    if (params == nullptr) {
        LOG_ERROR(UDMF_CAPI, "Allocate OH_UdmfDataLoadInfo memory failed.");
        return nullptr;
    }
    return params;
}

void OH_UdmfDataLoadInfo_Destroy(OH_UdmfDataLoadInfo* dataLoadInfo)
{
    if (dataLoadInfo == nullptr) {
        LOG_ERROR(UDMF_CAPI, "DataLoadInfo is nullptr.");
        return;
    }
    NdkDataConversion::DestroyStringArray(dataLoadInfo->typesArray, dataLoadInfo->typesCount);
    delete dataLoadInfo;
}

char** OH_UdmfDataLoadInfo_GetTypes(OH_UdmfDataLoadInfo* dataLoadInfo, unsigned int* count)
{
    if (dataLoadInfo == nullptr || count == nullptr) {
        LOG_ERROR(UDMF_CAPI, "DataLoadInfo or count is nullptr.");
        return nullptr;
    }
    std::lock_guard<std::mutex> lock(*dataLoadInfo->mutex);
    *count = dataLoadInfo->typesCount;
    return dataLoadInfo->typesArray;
}

void OH_UdmfDataLoadInfo_SetType(OH_UdmfDataLoadInfo* dataLoadInfo, const char* type)
{
    if (dataLoadInfo == nullptr || type == nullptr) {
        LOG_ERROR(UDMF_CAPI, "DataLoadInfo or type is nullptr.");
        return;
    }
    std::lock_guard<std::mutex> lock(*dataLoadInfo->mutex);
    if (dataLoadInfo->typesCount >= MAX_TYPE_COUNT) {
        LOG_ERROR(UDMF_CAPI, "Types count exceeds limit.");
        return;
    }
    if (dataLoadInfo->typesCount > 0 && dataLoadInfo->typesArray == nullptr) {
        LOG_ERROR(UDMF_CAPI, "Types array is null with a nonzero types count.");
        return;
    }
    std::set<std::string> types;
    for (unsigned int i = 0; i < dataLoadInfo->typesCount; ++i) {
        types.insert(dataLoadInfo->typesArray[i]);
    }
    types.insert(type);
    std::vector<std::string> typeLabels {types.begin(), types.end()};
    NdkDataConversion::DestroyStringArray(dataLoadInfo->typesArray, dataLoadInfo->typesCount);
    dataLoadInfo->typesArray = NdkDataConversion::StrVectorToTypesArray(typeLabels);
    if (dataLoadInfo->typesArray == nullptr) {
        dataLoadInfo->typesCount = 0;
    } else {
        dataLoadInfo->typesCount = typeLabels.size();
    }
}

int OH_UdmfDataLoadInfo_GetRecordCount(OH_UdmfDataLoadInfo* dataLoadInfo)
{
    if (dataLoadInfo == nullptr) {
        LOG_ERROR(UDMF_CAPI, "DataLoadInfo is nullptr.");
        return 0;
    }
    std::lock_guard<std::mutex> lock(*dataLoadInfo->mutex);
    return static_cast<int>(dataLoadInfo->recordsCount);
}

void OH_UdmfDataLoadInfo_SetRecordCount(OH_UdmfDataLoadInfo* dataLoadInfo, unsigned int recordCount)
{
    if (dataLoadInfo == nullptr) {
        LOG_ERROR(UDMF_CAPI, "DataLoadInfo is nullptr.");
        return;
    }
    std::lock_guard<std::mutex> lock(*dataLoadInfo->mutex);
    dataLoadInfo->recordsCount = recordCount;
}

// This function does not prevent array out-of-bounds access, and users must ensure it themselves.
OH_UdmfData* OH_UDMF_GetDataElementAt(OH_UdmfData** dataArray, unsigned int index)
{
    if (dataArray == nullptr) {
        LOG_ERROR(UDMF_CAPI, "DataArray is nullptr.");
        return nullptr;
    }
    return &((*dataArray)[index]);
}

OH_UDMF_Summary* OH_UDMF_CreateSummary()
{
    OH_UDMF_Summary* summary = new (std::nothrow) OH_UDMF_Summary();
    if (summary == nullptr) {
        LOG_ERROR(UDMF_CAPI, "Memory allocation failed.");
        return nullptr;
    }

    summary->summary_ = std::make_shared<Summary>();
    return summary;
}

void OH_UDMF_DestroySummary(OH_UDMF_Summary* summary)
{
    if (summary == nullptr) {
        LOG_ERROR(UDMF_CAPI, "Summary is nullptr.");
        return;
    }
    delete summary;
}

int OH_UDMF_GetSummaryOverviewTypes(const OH_UDMF_Summary* summary, const char* const** types, int64_t* count)
{
    if (!IsSummaryValid(summary) || types == nullptr || count == nullptr) {
        LOG_ERROR(UDMF_CAPI, "Invalid summary, types or count.");
        return UDMF_E_INVALID_PARAM;
    }
    if (summary->overviewTypePtrs_.empty()) {
        *types = nullptr;
        *count = 0;
        return UDMF_E_OK;
    }
    *types = summary->overviewTypePtrs_.data();
    *count = static_cast<int64_t>(summary->overviewTypePtrs_.size());
    return UDMF_E_OK;
}

int OH_UDMF_GetSummaryOverviewSize(const OH_UDMF_Summary* summary, const char* type, int64_t* dataSize)
{
    if (!IsSummaryValid(summary) || type == nullptr || dataSize == nullptr) {
        LOG_ERROR(UDMF_CAPI, "Invalid summary, type or dataSize.");
        return UDMF_E_INVALID_PARAM;
    }
    auto it = summary->summary_->summary.find(std::string(type));
    if (it == summary->summary_->summary.end()) {
        LOG_ERROR(UDMF_CAPI, "Type is not found in summary.");
        *dataSize = -1;
        return UDMF_ERR;
    }
    *dataSize = it->second;
    return UDMF_E_OK;
}

int OH_UDMF_GetSummaryFilenameExtensions(const OH_UDMF_Summary* summary, const char* const** filenameExtensions,
    int64_t* count)
{
    if (!IsSummaryValid(summary) || filenameExtensions == nullptr || count == nullptr) {
        LOG_ERROR(UDMF_CAPI, "Invalid summary, filenameExtensions or count.");
        return UDMF_E_INVALID_PARAM;
    }
    if (summary->filenameExtensionPtrs_.empty()) {
        *filenameExtensions = nullptr;
        *count = 0;
        return UDMF_E_OK;
    }
    *filenameExtensions = summary->filenameExtensionPtrs_.data();
    *count = static_cast<int64_t>(summary->filenameExtensionPtrs_.size());
    return UDMF_E_OK;
}
