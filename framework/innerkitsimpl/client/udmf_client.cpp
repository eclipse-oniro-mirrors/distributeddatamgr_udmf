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
#define LOG_TAG "UdmfClient"
#include "udmf_client.h"

#include <mutex>
#include <unordered_map>

#include "dds_trace.h"
#include "file.h"
#include "udmf_conversion.h"
#include "udmf_radar_reporter.h"

#include "logger.h"
#include "udmf_service_client.h"
#include "udmf_utils.h"
#include "accesstoken_kit.h"
#include "ipc_skeleton.h"
#include "udmf_notifier_stub.h"
#include "unified_data_helper.h"
#include "utd_client.h"
#include "virtual_entry_attachment_registry.h"

namespace OHOS {
namespace UDMF {
constexpr const char *TAG = "UdmfClient::";
constexpr const char *BUNDLE_IN_APP = "udmf.inapp.data";
static std::mutex g_cacheMutex;
static constexpr int KEY_LEN = 32;
static constexpr int FILE_TYPES_MAX_SIZE = 1024;
static constexpr std::initializer_list<std::string_view> FILE_TOP_TYPES = { "general.file-uri", "general.file" };
using namespace OHOS::DistributedDataDfx;
using namespace RadarReporter;
namespace {
struct VirtualEntryAttachment {
    VirtualEntry entry;
    std::weak_ptr<File> owner;
    sptr<IRemoteObject> provider;
    const void *ownerContext = nullptr;
};

struct VirtualEntryRegistration {
    VirtualEntry entry;
    std::shared_ptr<File> file;
    sptr<IRemoteObject> provider;
    uint32_t recordIndex = 0;
    bool found = false;
};

std::mutex g_virtualEntryMutex;
std::unordered_map<const File *, VirtualEntryAttachment> g_virtualEntrySources;

void PurgeExpiredVirtualEntries()
{
    for (auto it = g_virtualEntrySources.begin(); it != g_virtualEntrySources.end();) {
        if (it->second.owner.expired()) {
            it = g_virtualEntrySources.erase(it);
        } else {
            ++it;
        }
    }
}

bool IsFileRecord(UDType type)
{
    return type == UDType::FILE || type == UDType::IMAGE || type == UDType::VIDEO || type == UDType::AUDIO ||
           type == UDType::FOLDER;
}

Status FindVirtualEntryRegistration(const UnifiedData &data, VirtualEntryRegistration &registration)
{
    uint32_t providerCount = 0;
    uint32_t recordIndex = 0;
    std::lock_guard<std::mutex> lock(g_virtualEntryMutex);
    if (g_virtualEntrySources.empty()) {
        return E_OK;
    }
    for (const auto &record : data.GetRecords()) {
        auto file = record != nullptr && IsFileRecord(record->GetType()) ? std::static_pointer_cast<File>(record)
                                                                         : nullptr;
        if (file != nullptr) {
            auto source = g_virtualEntrySources.find(file.get());
            auto owner = source == g_virtualEntrySources.end() ? nullptr : source->second.owner.lock();
            if (owner == file && source->second.provider != nullptr) {
                ++providerCount;
                registration = { source->second.entry, file, source->second.provider, recordIndex, true };
            } else if (source != g_virtualEntrySources.end() && owner == nullptr) {
                g_virtualEntrySources.erase(source);
            }
        }
        ++recordIndex;
    }
    return providerCount <= 1 ? E_OK : E_INVALID_PARAMETERS;
}

Status SetDataToService(const std::shared_ptr<UdmfServiceClient> &service, CustomOption &option,
    UnifiedData &unifiedData, std::string &key, const VirtualEntryRegistration &registration)
{
    UDDetails originalDetails;
    if (registration.found) {
        originalDetails = registration.file->GetDetails();
        auto markedDetails = originalDetails;
        markedDetails[VIRTUAL_ENTRY_FLAG] = true;
        registration.file->SetDetails(markedDetails);
    }
    Summary summary;
    UnifiedDataHelper::GetSummary(unifiedData, summary);
    auto status = static_cast<Status>(service->SetData(option, unifiedData, summary, key));
    if (registration.found) {
        registration.file->SetDetails(originalDetails);
    }
    if (status != E_OK || !registration.found) {
        return status;
    }
    status = static_cast<Status>(service->RegisterVirtualEntry(
        key, registration.recordIndex, registration.entry, registration.provider));
    if (status != E_OK) {
        key.clear();
    }
    return status;
}
} // namespace

UdmfClient &UdmfClient::GetInstance()
{
    static UdmfClient instance;
    return instance;
}

void UdmfClient::ProcessDragIfInApp(UnifiedData &unifiedData, std::string &intentionDrag, std::string &key)
{
    std::string bundleName = BUNDLE_IN_APP;
    UnifiedKey udKey = UnifiedKey(intentionDrag, bundleName, UTILS::GenerateId());
    key = udKey.GetUnifiedKey();
    {
        std::lock_guard<std::mutex> lock(g_cacheMutex);
        dataCache_.Clear();
        dataCache_.Insert(key, unifiedData);
    }
    LOG_INFO(UDMF_CLIENT, "SetData in app success, bundleName:%{public}s.", bundleName.c_str());
    RadarReporterAdapter::ReportNormal(std::string(__FUNCTION__),
        BizScene::SET_DATA, SetDataStage::SET_DATA_END, StageRes::SUCCESS, BizState::DFX_END);
}

Status UdmfClient::ProcessDragData(const CustomOption &option, UnifiedData &unifiedData, std::string &key,
    bool hasVirtualEntry, bool &isFinished)
{
    isFinished = false;
    if (option.intention != UD_INTENTION_DRAG) {
        return E_OK;
    }
    ShareOptions shareOption = SHARE_OPTIONS_BUTT;
    auto intentionDrag = UD_INTENTION_MAP.at(option.intention);
    auto status = GetAppShareOption(intentionDrag, shareOption);
    if (status != E_NOT_FOUND && status != E_OK) {
        LOG_ERROR(UDMF_CLIENT, "get appShareOption fail, intention:%{public}s", intentionDrag.c_str());
        return status;
    }
    if (shareOption != ShareOptions::IN_APP) {
        return E_OK;
    }
    if (hasVirtualEntry) {
        LOG_ERROR(UDMF_CLIENT, "Virtual entry is not supported for in-app drag");
        return E_INVALID_PARAMETERS;
    }
    ProcessDragIfInApp(unifiedData, intentionDrag, key);
    isFinished = true;
    return E_OK;
}

Status UdmfClient::SetData(CustomOption &option, UnifiedData &unifiedData, std::string &key)
{
    DdsTrace trace(
        std::string(TAG) + std::string(__FUNCTION__), TraceSwitch::BYTRACE_ON | TraceSwitch::TRACE_CHAIN_ON);
    RadarReporterAdapter::ReportNormal(std::string(__FUNCTION__),
        BizScene::SET_DATA, SetDataStage::SET_DATA_BEGIN, StageRes::IDLE, BizState::DFX_BEGIN);
    if (!UnifiedDataUtils::IsValidIntention(option.intention)) {
        LOG_ERROR(UDMF_SERVICE, "Invalid intention");
        return E_INVALID_PARAMETERS;
    }
    VirtualEntryRegistration registration;
    auto registrationStatus = FindVirtualEntryRegistration(unifiedData, registration);
    if (registrationStatus != E_OK) {
        LOG_ERROR(UDMF_CLIENT, "Only one virtual entry provider is supported");
        return registrationStatus;
    }
    if (registration.found && option.intention != UD_INTENTION_DRAG) {
        LOG_ERROR(UDMF_CLIENT, "Virtual entry is supported only for drag data");
        return E_INVALID_PARAMETERS;
    }
    auto service = UdmfServiceClient::GetInstance();
    if (service == nullptr) {
        LOG_ERROR(UDMF_CLIENT, "Service unavailable");
        RadarReporterAdapter::ReportFail(std::string(__FUNCTION__),
            BizScene::SET_DATA, SetDataStage::SET_DATA_BEGIN, StageRes::FAILED, E_IPC, BizState::DFX_END);
        return E_IPC;
    }
    RadarReporterAdapter::ReportNormal(std::string(__FUNCTION__),
        BizScene::SET_DATA, SetDataStage::SET_DATA_BEGIN, StageRes::SUCCESS);
    bool isFinished = false;
    auto status = ProcessDragData(option, unifiedData, key, registration.found, isFinished);
    if (status == E_OK && !isFinished) {
        status = SetDataToService(service, option, unifiedData, key, registration);
    }
    if (status != E_OK) {
        RadarReporterAdapter::ReportFail(std::string(__FUNCTION__),
            BizScene::SET_DATA, SetDataStage::SET_DATA_END, StageRes::FAILED, status, BizState::DFX_END);
        LOG_ERROR(UDMF_CLIENT, "Set data failed! ret = %{public}d", status);
        return status;
    }
    if (isFinished) {
        return E_OK;
    }
    RadarReporterAdapter::ReportNormal(std::string(__FUNCTION__),
        BizScene::SET_DATA, SetDataStage::SET_DATA_END, StageRes::SUCCESS, BizState::DFX_END);
    return E_OK;
}

Status UdmfClient::GetData(const QueryOption &query, UnifiedData &unifiedData)
{
    DdsTrace trace(
        std::string(TAG) + std::string(__FUNCTION__), TraceSwitch::BYTRACE_ON | TraceSwitch::TRACE_CHAIN_ON);
    RadarReporterAdapter::ReportNormal(std::string(__FUNCTION__),
        BizScene::GET_DATA, GetDataStage::GET_DATA_BEGIN, StageRes::IDLE, BizState::DFX_BEGIN);
    auto service = UdmfServiceClient::GetInstance();
    if (service == nullptr) {
        LOG_ERROR(UDMF_CLIENT, "Service unavailable");
        RadarReporterAdapter::ReportFail(std::string(__FUNCTION__),
            BizScene::GET_DATA, GetDataStage::GET_DATA_BEGIN, StageRes::FAILED, E_IPC, BizState::DFX_END);
        return E_IPC;
    }
    RadarReporterAdapter::ReportNormal(std::string(__FUNCTION__),
        BizScene::GET_DATA, GetDataStage::GET_DATA_BEGIN, StageRes::SUCCESS);
    if (GetDataFromCache(query, unifiedData) == E_OK) {
        RadarReporterAdapter::ReportNormal(std::string(__FUNCTION__),
            BizScene::GET_DATA, GetDataStage::GET_DATA_END, StageRes::SUCCESS, BizState::DFX_END);
        return E_OK;
    }
    LOG_INFO(UDMF_CLIENT, "Data not found in cache. key = %{public}s", query.key.c_str());
    int32_t ret = service->GetData(query, unifiedData);
    if (ret != E_OK) {
        RadarReporterAdapter::ReportFail(std::string(__FUNCTION__),
            BizScene::GET_DATA, GetDataStage::GET_DATA_END, StageRes::FAILED, ret, BizState::DFX_END);
        LOG_ERROR(UDMF_CLIENT, "failed! ret = %{public}d", ret);
        return static_cast<Status>(ret);
    }
    RadarReporterAdapter::ReportNormal(std::string(__FUNCTION__),
        BizScene::GET_DATA, GetDataStage::GET_DATA_END, StageRes::SUCCESS, BizState::DFX_END);
    return E_OK;
}

bool VirtualEntryAttachmentRegistry::Attach(const std::shared_ptr<File> &file, const VirtualEntry &entry,
    const sptr<IRemoteObject> &provider, const void *owner)
{
    if (file == nullptr || provider == nullptr || owner == nullptr || !entry.HasValidFileSizes()) {
        return false;
    }
    std::lock_guard<std::mutex> lock(g_virtualEntryMutex);
    PurgeExpiredVirtualEntries();
    g_virtualEntrySources[file.get()] = { entry, file, provider, owner };
    return true;
}

void VirtualEntryAttachmentRegistry::Detach(const void *owner)
{
    std::lock_guard<std::mutex> lock(g_virtualEntryMutex);
    for (auto it = g_virtualEntrySources.begin(); it != g_virtualEntrySources.end();) {
        if (it->second.ownerContext == owner) {
            it = g_virtualEntrySources.erase(it);
        } else {
            ++it;
        }
    }
}

Status UdmfClient::GetBatchData(const QueryOption &query, std::vector<UnifiedData> &unifiedDataSet)
{
    DdsTrace trace(
        std::string(TAG) + std::string(__FUNCTION__), TraceSwitch::BYTRACE_ON | TraceSwitch::TRACE_CHAIN_ON);
    auto service = UdmfServiceClient::GetInstance();
    if (service == nullptr) {
        LOG_ERROR(UDMF_CLIENT, "Service unavailable");
        return E_IPC;
    }
    int32_t ret = service->GetBatchData(query, unifiedDataSet);
    if (ret != E_OK) {
        LOG_ERROR(UDMF_CLIENT, "failed! ret = %{public}d", ret);
    }
    for (auto &data : unifiedDataSet) {
        data.ClearUriInfo();
    }
    return static_cast<Status>(ret);
}

Status UdmfClient::UpdateData(const QueryOption &query, UnifiedData &unifiedData)
{
    DdsTrace trace(
        std::string(TAG) + std::string(__FUNCTION__), TraceSwitch::BYTRACE_ON | TraceSwitch::TRACE_CHAIN_ON);
    auto service = UdmfServiceClient::GetInstance();
    if (service == nullptr) {
        LOG_ERROR(UDMF_CLIENT, "Service unavailable");
        return E_IPC;
    }
    int32_t ret = service->UpdateData(query, unifiedData);
    if (ret != E_OK) {
        LOG_ERROR(UDMF_CLIENT, "failed! ret = %{public}d", ret);
    }
    return static_cast<Status>(ret);
}

Status UdmfClient::DeleteData(const QueryOption &query, std::vector<UnifiedData> &unifiedDataSet)
{
    DdsTrace trace(
        std::string(TAG) + std::string(__FUNCTION__), TraceSwitch::BYTRACE_ON | TraceSwitch::TRACE_CHAIN_ON);
    auto service = UdmfServiceClient::GetInstance();
    if (service == nullptr) {
        LOG_ERROR(UDMF_CLIENT, "Service unavailable");
        return E_IPC;
    }
    int32_t ret = service->DeleteData(query, unifiedDataSet);
    if (ret != E_OK) {
        LOG_ERROR(UDMF_CLIENT, "failed! ret = %{public}d", ret);
    }
    return static_cast<Status>(ret);
}

Status UdmfClient::GetSummary(const QueryOption &query, Summary &summary)
{
    DdsTrace trace(
        std::string(TAG) + std::string(__FUNCTION__), TraceSwitch::BYTRACE_ON | TraceSwitch::TRACE_CHAIN_ON);
    auto service = UdmfServiceClient::GetInstance();
    if (service == nullptr) {
        LOG_ERROR(UDMF_CLIENT, "Service unavailable");
        return E_IPC;
    }
    std::unique_lock<std::mutex> cacheLock(g_cacheMutex);
    auto it = dataCache_.Find(query.key);
    cacheLock.unlock();
    if (it.first) {
        UdmfConversion::InitValueObject(it.second);
        UnifiedDataHelper::GetSummary(it.second, summary);
        LOG_INFO(UDMF_CLIENT, "GetSummary in cache! key = %{public}s", query.key.c_str());
        return E_OK;
    }

    int32_t ret = service->GetSummary(query, summary);
    if (ret != E_OK) {
        LOG_ERROR(UDMF_CLIENT, "failed! ret = %{public}d", ret);
    }
    return static_cast<Status>(ret);
}

Status UdmfClient::AddPrivilege(const QueryOption &query, Privilege &privilege)
{
    DdsTrace trace(
        std::string(TAG) + std::string(__FUNCTION__), TraceSwitch::BYTRACE_ON | TraceSwitch::TRACE_CHAIN_ON);
    auto service = UdmfServiceClient::GetInstance();
    if (service == nullptr) {
        LOG_ERROR(UDMF_CLIENT, "Service unavailable");
        return E_IPC;
    }
    int32_t ret = service->AddPrivilege(query, privilege);
    if (ret != E_OK) {
        LOG_ERROR(UDMF_CLIENT, "failed! ret = %{public}d", ret);
    }
    return static_cast<Status>(ret);
}

Status UdmfClient::Sync(const QueryOption &query, const std::vector<std::string> &devices)
{
    DdsTrace trace(
        std::string(TAG) + std::string(__FUNCTION__), TraceSwitch::BYTRACE_ON | TraceSwitch::TRACE_CHAIN_ON);
    auto service = UdmfServiceClient::GetInstance();
    if (service == nullptr) {
        LOG_ERROR(UDMF_CLIENT, "Service unavailable");
        return E_IPC;
    }
    int32_t ret = service->Sync(query, devices);
    if (ret != E_OK) {
        LOG_ERROR(UDMF_CLIENT, "failed! ret = %{public}d", ret);
    }
    return static_cast<Status>(ret);
}

Status UdmfClient::IsRemoteData(const QueryOption &query, bool &result)
{
    DdsTrace trace(
        std::string(TAG) + std::string(__FUNCTION__), TraceSwitch::BYTRACE_ON | TraceSwitch::TRACE_CHAIN_ON);
    auto service = UdmfServiceClient::GetInstance();
    if (service == nullptr) {
        LOG_ERROR(UDMF_CLIENT, "Service unavailable");
        return E_IPC;
    }
    int32_t ret = service->IsRemoteData(query, result);
    if (ret != E_OK) {
        LOG_ERROR(UDMF_CLIENT, "failed! ret = %{public}d", ret);
    }
    return static_cast<Status>(ret);
}

Status UdmfClient::SetAppShareOption(const std::string &intention, enum ShareOptions shareOption)
{
    DdsTrace trace(
        std::string(TAG) + std::string(__FUNCTION__), TraceSwitch::BYTRACE_ON | TraceSwitch::TRACE_CHAIN_ON);
    auto service = UdmfServiceClient::GetInstance();
    if (service == nullptr) {
        LOG_ERROR(UDMF_CLIENT, "Service unavailable");
        return E_IPC;
    }
    int32_t ret = service->SetAppShareOption(intention, shareOption);
    if (ret != E_OK) {
        LOG_ERROR(UDMF_CLIENT, "failed! ret = %{public}d", ret);
    }
    return static_cast<Status>(ret);
}

Status UdmfClient::GetAppShareOption(const std::string &intention, enum ShareOptions &shareOption)
{
    DdsTrace trace(
        std::string(TAG) + std::string(__FUNCTION__), TraceSwitch::BYTRACE_ON | TraceSwitch::TRACE_CHAIN_ON);
    auto service = UdmfServiceClient::GetInstance();
    if (service == nullptr) {
        LOG_ERROR(UDMF_CLIENT, "Service unavailable");
        return E_IPC;
    }
    int32_t shareOptionRet = SHARE_OPTIONS_BUTT;
    int32_t ret = service->GetAppShareOption(intention, shareOptionRet);
    if (ShareOptionsUtil::IsValid(shareOptionRet)) {
        shareOption = static_cast<ShareOptions>(shareOptionRet);
    } else if (ret == E_OK) {
        return E_READ_PARCEL_ERROR;
    }
    if (ret != E_OK) {
        LOG_INFO(UDMF_CLIENT, "No share option was obtained, ret = %{public}d", ret);
    }
    return static_cast<Status>(ret);
}


Status UdmfClient::RemoveAppShareOption(const std::string &intention)
{
    DdsTrace trace(
        std::string(TAG) + std::string(__FUNCTION__), TraceSwitch::BYTRACE_ON | TraceSwitch::TRACE_CHAIN_ON);
    auto service = UdmfServiceClient::GetInstance();
    if (service == nullptr) {
        LOG_ERROR(UDMF_CLIENT, "Service unavailable");
        return E_IPC;
    }
    int32_t ret = service->RemoveAppShareOption(intention);
    if (ret != E_OK) {
        LOG_ERROR(UDMF_CLIENT, "failed! ret = %{public}d", ret);
    }
    return static_cast<Status>(ret);
}

Status UdmfClient::GetDataFromCache(const QueryOption &query, UnifiedData &unifiedData)
{
    std::unique_lock<std::mutex> cacheLock(g_cacheMutex);
    auto it = dataCache_.Find(query.key);
    if (it.first) {
        unifiedData = it.second;
        dataCache_.Erase(query.key);
        cacheLock.unlock();
        auto records = unifiedData.GetRecords();
        for (auto &record : records) {
            // Native file subclasses use a specific primary UTD and expose GENERAL_FILE_URI through GetUtdId2().
            if (record != nullptr && record->GetUtdId() == GENERAL_FILE_URI && IsFileRecord(record->GetType())) {
                UdmfConversion::ConvertRecordToSubclass(record);
            }
        }
        unifiedData.SetRecords(std::move(records));
        return E_OK;
    }
    return E_NOT_FOUND;
}

Status UdmfClient::GetParentType(Summary &oldSummary, Summary &newSummary)
{
    std::map<std::string, int64_t> tmpSummary;
    for (const auto &[type, size] : oldSummary.summary) {
        std::string fileType = UnifiedDataUtils::GetBelongsToFileType(type);
        if (fileType.empty()) {
            tmpSummary[type] = size;
            continue;
        }
        if (tmpSummary.find(fileType) != tmpSummary.end()) {
            tmpSummary[fileType] += size;
        } else {
            tmpSummary[fileType] = size;
        }
    }
    newSummary.summary = std::move(tmpSummary);
    newSummary.totalSize = oldSummary.totalSize;
    return E_OK;
}

Status UdmfClient::SetDelayInfo(const DataLoadParams &dataLoadParams, std::string &key)
{
    if (!dataLoadParams.loadHandler || dataLoadParams.dataLoadInfo.sequenceKey.length() != KEY_LEN) {
        LOG_ERROR(UDMF_CLIENT, "Invalid key=%{public}s", dataLoadParams.dataLoadInfo.sequenceKey.c_str());
        return E_INVALID_PARAMETERS;
    }
    auto service = UdmfServiceClient::GetInstance();
    if (service == nullptr) {
        LOG_ERROR(UDMF_CLIENT, "Service unavailable");
        return E_IPC;
    }
    sptr<IRemoteObject> iUdmfNotifier = new (std::nothrow) UdmfNotifierClient(dataLoadParams.loadHandler);
    if (iUdmfNotifier == nullptr) {
        LOG_ERROR(UDMF_CLIENT, "IUdmfNotifier unavailable");
        return E_IPC;
    }
    auto ret = service->SetDelayInfo(dataLoadParams.dataLoadInfo, iUdmfNotifier, key);
    if (ret != E_OK) {
        LOG_ERROR(UDMF_CLIENT, "Failed, ret = %{public}d, udkey = %{public}s.", ret, key.c_str());
    }
    return static_cast<Status>(ret);
}

Status UdmfClient::PushDelayData(const std::string &key, UnifiedData &unifiedData)
{
    if (key.empty()) {
        LOG_ERROR(UDMF_CLIENT, "Empty key");
        return E_INVALID_PARAMETERS;
    }
    auto service = UdmfServiceClient::GetInstance();
    if (service == nullptr) {
        LOG_ERROR(UDMF_CLIENT, "Service unavailable");
        return E_IPC;
    }
    Summary summary;
    UnifiedDataHelper::GetSummary(unifiedData, summary);
    auto status = service->PushDelayData(key, unifiedData, summary);
    if (status != E_OK) {
        LOG_ERROR(UDMF_CLIENT, "Failed, ret = %{public}d", status);
    }
    return static_cast<Status>(status);
}

Status UdmfClient::GetDataIfAvailable(const std::string &key, const DataLoadInfo &dataLoadInfo,
    sptr<IRemoteObject> iUdmfNotifier, std::shared_ptr<UnifiedData> unifiedData)
{
    if (key.empty() || iUdmfNotifier == nullptr) {
        LOG_ERROR(UDMF_CLIENT, "Empty key or notifier");
        return E_INVALID_PARAMETERS;
    }
    auto service = UdmfServiceClient::GetInstance();
    if (service == nullptr) {
        LOG_ERROR(UDMF_CLIENT, "Service unavailable");
        return E_IPC;
    }
    int32_t ret = service->GetDataIfAvailable(key, dataLoadInfo, iUdmfNotifier, unifiedData);
    if (ret != E_OK) {
        LOG_ERROR(UDMF_CLIENT, "Failed! ret = %{public}d", ret);
        return static_cast<Status>(ret);
    }
    return E_OK;
}

std::string UdmfClient::GetBundleNameByUdKey(const std::string &key)
{
    UnifiedKey udkey(key);
    if (!udkey.IsValid()) {
        LOG_ERROR(UDMF_CLIENT, "IsValid udkey:%{public}s", key.c_str());
        return "";
    }
    return udkey.bundleName;
}

bool UdmfClient::IsAppropriateType(const Summary &summary, const std::vector<std::string> &allowTypes)
{
    for (const auto &allowType : allowTypes) {
        if (summary.summary.find(allowType) != summary.summary.end()
            || summary.specificSummary.find(allowType) != summary.specificSummary.end()) {
            return true;
        }
    }
    if (summary.version < SUMMARY_VERSION_FORMAT) {
        return false;
    }
    // when the summary format version is greater than 0, we need to check the file type
    return CheckFileUtdType(summary, allowTypes);
}

bool UdmfClient::CheckFileUtdType(const Summary &summary, const std::vector<std::string> &allowTypes)
{
    std::set<std::string> fileUtdTypes;
    for (const auto &[type, formats] : summary.summaryFormat) {
        if (!type.empty() && std::find(formats.begin(), formats.end(), Uds_Type::UDS_FILE_URI) != formats.end()) {
            fileUtdTypes.emplace(type);
        }
        if (fileUtdTypes.size() > FILE_TYPES_MAX_SIZE) {
            LOG_WARN(UDMF_CLIENT, "Exceeding the maximum size");
            break;
        }
    }
    for (const auto &type : allowTypes) {
        if (std::find(FILE_TOP_TYPES.begin(), FILE_TOP_TYPES.end(), type) != FILE_TOP_TYPES.end()) {
            // If the supported file type falls into, return true when the file is included
            if (!fileUtdTypes.empty()) {
                return true;
            }
            continue;
        }
        if (!UnifiedDataUtils::IsFilterFileType(type)) {
            continue;
        }
        for (const auto &fileUtdType : fileUtdTypes) {
            std::shared_ptr<TypeDescriptor> descriptor;
            UtdClient::GetInstance().GetTypeDescriptor(fileUtdType, descriptor);
            if (descriptor == nullptr) {
                continue;
            }
            bool isSpecificType = false;
            descriptor->BelongsTo(type, isSpecificType);
            if (isSpecificType) {
                return true;
            }
        }
    }
    LOG_INFO(UDMF_CLIENT, "Not appropriate type");
    return false;
}
} // namespace UDMF
} // namespace OHOS
