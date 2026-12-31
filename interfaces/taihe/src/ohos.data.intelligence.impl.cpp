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

#define LOG_TAG "AniIntelligenceImpl"

#include <algorithm>
#include <climits>
#include <mutex>
#include "data_intelligence_impl.h"
#include "logger.h"

namespace intelligence {
using namespace OHOS::UDMF;
const int32_t ERR_OK = 0;
static constexpr int PARAMETERS_ERROR = 401;
static constexpr int DEVICE_EXCEPTION_ERROR = 801;
static constexpr int RET_INNER_ERROR = 31300000;
static constexpr uint8_t NUM_0 = 0;
static constexpr uint8_t NUM_1 = 1;
#ifdef __aarch64__
constexpr const char *AIP_MANAGER_PATH = "/system/lib64/platformsdk/libaip_core.z.so";
#else
constexpr const char *AIP_MANAGER_PATH = "/system/lib/platformsdk/libaip_core.z.so";
#endif
namespace {
bool LoadAlgoLibrary(const std::string &fileName, OHOS::DataIntelligence::AipCoreManagerHandle &managerHandle)
{
    if (managerHandle.handle != nullptr) {
        LOG_ERROR(UDMF_ANI, "handle has exists");
        return false;
    }
    if (fileName.empty()) {
        LOG_ERROR(UDMF_ANI, "algoPath is empty");
        return false;
    }
    char libRealPath[PATH_MAX] = {};
    if (realpath(fileName.c_str(), libRealPath) == nullptr) {
        LOG_ERROR(UDMF_ANI, "get absolute algoPath error, %{public}d", errno);
        return false;
    }
    managerHandle.handle = dlopen(libRealPath, RTLD_LAZY);
    if (managerHandle.handle == nullptr) {
        LOG_ERROR(UDMF_ANI, "cannot load lib error: %{public}s", dlerror());
        return false;
    }
    managerHandle.create = reinterpret_cast<OHOS::DataIntelligence::IAipCoreManager *(*)()>(
        dlsym(managerHandle.handle, "Create"));
    managerHandle.destroy = reinterpret_cast<void (*)(const OHOS::DataIntelligence::IAipCoreManager *)>
        (dlsym(managerHandle.handle, "Destroy"));
    if (managerHandle.create == nullptr || managerHandle.destroy == nullptr) {
        dlclose(managerHandle.handle);
        managerHandle.Clear();
        LOG_ERROR(UDMF_ANI, "Failed to create and destroy algo");
        return false;
    }
    managerHandle.pAipManager = managerHandle.create();
    if (managerHandle.pAipManager == nullptr) {
        dlclose(managerHandle.handle);
        managerHandle.Clear();
        return false;
    }
    return true;
}

std::shared_ptr<OHOS::DataIntelligence::IAipCoreManager> CreateManager()
{
    OHOS::DataIntelligence::AipCoreManagerHandle handle;
    if (!LoadAlgoLibrary(AIP_MANAGER_PATH, handle)) {
        LOG_ERROR(UDMF_ANI, "LoadAlgoLibrary failed");
        return std::make_shared<OHOS::DataIntelligence::IAipCoreManagerImpl>();
    }
    return {handle.pAipManager, [handle](OHOS::DataIntelligence::IAipCoreManager *manager) {
        handle.destroy(manager);
        dlclose(handle.handle);
    }};
}

// Share each model manager only while a holder or a synchronous operation needs it.
template<typename Model>
std::shared_ptr<OHOS::DataIntelligence::IAipCoreManager> GetManager()
{
    static std::mutex mutex;
    static std::weak_ptr<OHOS::DataIntelligence::IAipCoreManager> cached;
    std::lock_guard<std::mutex> lock(mutex);
    auto manager = cached.lock();
    if (!manager) {
        manager = CreateManager();
        cached = manager;
    }
    return manager;
}
} // namespace

TextEmbeddingImpl::TextEmbeddingImpl() : TextEmbeddingImpl(GetManager<TextEmbeddingImpl>()) {}

TextEmbeddingImpl::~TextEmbeddingImpl() = default;

void TextEmbeddingImpl::loadModel()
{
    if (!textAipCoreManager_) {
        LOG_ERROR(UDMF_ANI, "textAipCoreManager_ is nullptr");
        taihe::set_business_error(PARAMETERS_ERROR, "check param error.");
        return;
    }
    auto ret = textAipCoreManager_->LoadTextModel();
    if (ret != ERR_OK) {
        LOG_ERROR(UDMF_ANI, "LoadTextModel failed! ret:%{public}d", ret);
        if (ret == DEVICE_EXCEPTION_ERROR) {
            taihe::set_business_error(DEVICE_EXCEPTION_ERROR, "The device does not support this API.");
        } else {
            taihe::set_business_error(RET_INNER_ERROR, "Inner error.");
        }
    }
}

void TextEmbeddingImpl::releaseModel()
{
    if (!textAipCoreManager_) {
        LOG_ERROR(UDMF_ANI, "textAipCoreManager_ is nullptr");
        taihe::set_business_error(PARAMETERS_ERROR, "check param error.");
        return;
    }
    auto ret = textAipCoreManager_->ReleaseTextModel();
    if (ret != ERR_OK) {
        LOG_ERROR(UDMF_ANI, "ReleaseTextModel failed! ret:%{public}d", ret);
        if (ret == DEVICE_EXCEPTION_ERROR) {
            taihe::set_business_error(DEVICE_EXCEPTION_ERROR, "The device does not support this API.");
        } else {
            taihe::set_business_error(RET_INNER_ERROR, "Inner error.");
        }
    }
}

::taihe::array<double> TextEmbeddingImpl::getEmbedding(::taihe::string_view text)
{
    if (!textAipCoreManager_) {
        LOG_ERROR(UDMF_ANI, "textAipCoreManager_ is nullptr");
        taihe::set_business_error(PARAMETERS_ERROR, "check param error.");
        return ::taihe::array<double>(nullptr, 0);
    }
    std::vector<float> result;
    int32_t ret = textAipCoreManager_->GetTextEmbedding(std::string(text), result);
    if (ret != ERR_OK) {
        LOG_ERROR(UDMF_ANI, "GetTextEmbedding string failed! ret:%{public}d", ret);
        if (ret == DEVICE_EXCEPTION_ERROR) {
            taihe::set_business_error(DEVICE_EXCEPTION_ERROR, "The device does not support this API.");
        } else {
            taihe::set_business_error(RET_INNER_ERROR, "Inner error.");
        }
        return ::taihe::array<double>(nullptr, 0);
    }
    std::vector<double> res(result.size());
    std::transform(result.begin(), result.end(), res.begin(), [](float val) { return static_cast<double>(val); });
    return ::taihe::array<double>(res);
}

::taihe::array<::taihe::array<double>> TextEmbeddingImpl::getEmbeddingArray(
    ::taihe::array_view<::taihe::string> batchTexts)
{
    if (!textAipCoreManager_) {
        LOG_ERROR(UDMF_ANI, "textAipCoreManager_ is nullptr");
        taihe::set_business_error(PARAMETERS_ERROR, "check param error.");
        return ::taihe::array<::taihe::array<double>>(nullptr, 0);
    }
    std::vector<std::vector<float>> result;
    std::vector<std::string> texts(batchTexts.size());
    std::transform(batchTexts.begin(), batchTexts.end(), texts.begin(),
        [](::taihe::string val) { return std::string(val); });
    int32_t ret = textAipCoreManager_->GetTextEmbedding(texts, result);
    if (ret != ERR_OK) {
        LOG_ERROR(UDMF_ANI, "GetTextEmbedding Array failed! ret:%{public}d", ret);
        if (ret == DEVICE_EXCEPTION_ERROR) {
            taihe::set_business_error(DEVICE_EXCEPTION_ERROR, "The device does not support this API.");
        } else {
            taihe::set_business_error(RET_INNER_ERROR, "Inner error.");
        }
        return ::taihe::array<::taihe::array<double>>(nullptr, 0);
    }
    std::vector<::taihe::array<double>> res;
    for (size_t i = 0; i < result.size(); ++i) {
        std::vector<double> node(result[i].size());
        std::transform(result[i].begin(), result[i].end(), node.begin(),
            [](float val) { return static_cast<double>(val); });
        res.push_back(::taihe::array<double>(node));
    }
    return ::taihe::array<::taihe::array<double>>(res);
}

ImageEmbeddingImpl::ImageEmbeddingImpl() : ImageEmbeddingImpl(GetManager<ImageEmbeddingImpl>()) {}

ImageEmbeddingImpl::~ImageEmbeddingImpl() = default;

void ImageEmbeddingImpl::loadModel()
{
    if (!imageAipCoreManager_) {
        LOG_ERROR(UDMF_ANI, "imageAipCoreManager_ is nullptr");
        taihe::set_business_error(PARAMETERS_ERROR, "check param error.");
        return;
    }
    auto ret = imageAipCoreManager_->LoadImageModel();
    if (ret != ERR_OK) {
        LOG_ERROR(UDMF_ANI, "LoadImageModel failed! ret:%{public}d", ret);
        if (ret == DEVICE_EXCEPTION_ERROR) {
            taihe::set_business_error(DEVICE_EXCEPTION_ERROR, "The device does not support this API.");
        } else {
            taihe::set_business_error(RET_INNER_ERROR, "Inner error.");
        }
    }
}

void ImageEmbeddingImpl::releaseModel()
{
    if (!imageAipCoreManager_) {
        LOG_ERROR(UDMF_ANI, "imageAipCoreManager_ is nullptr");
        taihe::set_business_error(PARAMETERS_ERROR, "check param error.");
        return;
    }
    auto ret = imageAipCoreManager_->ReleaseImageModel();
    if (ret != ERR_OK) {
        LOG_ERROR(UDMF_ANI, "ReleaseImageModel failed! ret:%{public}d", ret);
        if (ret == DEVICE_EXCEPTION_ERROR) {
            taihe::set_business_error(DEVICE_EXCEPTION_ERROR, "The device does not support this API.");
        } else {
            taihe::set_business_error(RET_INNER_ERROR, "Inner error.");
        }
    }
}

::taihe::array<double> ImageEmbeddingImpl::getEmbedding(::taihe::string_view image)
{
    if (!imageAipCoreManager_) {
        LOG_ERROR(UDMF_ANI, "imageAipCoreManager_ is nullptr");
        taihe::set_business_error(PARAMETERS_ERROR, "check param error.");
        return ::taihe::array<double>(nullptr, 0);
    }
    std::vector<float> result;
    int32_t ret = imageAipCoreManager_->GetImageEmbedding(std::string(image), result);
    if (ret != ERR_OK) {
        LOG_ERROR(UDMF_ANI, "GetImageEmbedding failed! ret:%{public}d", ret);
        if (ret == DEVICE_EXCEPTION_ERROR) {
            taihe::set_business_error(DEVICE_EXCEPTION_ERROR, "The device does not support this API.");
        } else {
            taihe::set_business_error(RET_INNER_ERROR, "Inner error.");
        }
        return ::taihe::array<double>(nullptr, 0);
    }
    std::vector<double> res(result.size());
    std::transform(result.begin(), result.end(), res.begin(), [](float val) { return static_cast<double>(val); });
    return ::taihe::array<double>(res);
}

OHOS::DataIntelligence::NetworkSyncPolicy ConvertNetworkSyncPolicy(::ohos::data::intelligence::NetworkPolicy policy)
{
    switch (policy.get_key()) {
        case ::ohos::data::intelligence::NetworkPolicy::key_t::WIFI_ONLY:
            return OHOS::DataIntelligence::NetworkSyncPolicy::SYNC_WIFI_ONLY;
        case ::ohos::data::intelligence::NetworkPolicy::key_t::WIFI_AND_CELLULAR:
            return OHOS::DataIntelligence::NetworkSyncPolicy::SYNC_WIFI_AND_CELLULAR;
        default:
            return OHOS::DataIntelligence::NetworkSyncPolicy::SYNC_WIFI_ONLY;
    }
}

::ohos::data::intelligence::TextEmbedding getTextEmbeddingModelSync(
    ::ohos::data::intelligence::ModelConfig const& config)
{
    auto manager = GetManager<TextEmbeddingImpl>();
    if (!manager) {
        LOG_ERROR(UDMF_ANI, "manager is nullptr");
        taihe::set_business_error(PARAMETERS_ERROR, "check param error.");
        return ::taihe::make_holder<TextEmbeddingImpl, ::ohos::data::intelligence::TextEmbedding>(manager);
    }
    OHOS::DataIntelligence::ModelConfigData cfgData {
        .versionValue = static_cast<int32_t>(config.version),
        .isNPUAvailableValue = config.isNpuAvailable,
        .cachePathValue = ""
    };
    if (config.isNpuAvailable && config.cachePath.has_value()) {
        cfgData.cachePathValue = std::string(config.cachePath.value());
    }
    if (config.modelInfo.has_value()) {
        cfgData.modelInfo.modelType = std::string(config.modelInfo.value().modelType);
        if (config.modelInfo.value().modelVersionCode.has_value()) {
            cfgData.modelInfo.modelVersion = std::string(config.modelInfo.value().modelVersionCode.value());
        }
    }
    if (config.networkPolicy.has_value()) {
        cfgData.syncPolicyValue = ConvertNetworkSyncPolicy(config.networkPolicy.value());
    }
    int32_t ret = manager->InitTextModel(cfgData);
    if (ret != ERR_OK) {
        LOG_ERROR(UDMF_ANI, "GetTextEmbeddingModel failed! ret:%{public}d", ret);
        if (ret == DEVICE_EXCEPTION_ERROR) {
            taihe::set_business_error(DEVICE_EXCEPTION_ERROR, "The device does not support this API.");
        } else {
            taihe::set_business_error(RET_INNER_ERROR, "Inner error.");
        }
        return taihe::make_holder<TextEmbeddingImpl, ::ohos::data::intelligence::TextEmbedding>(manager);
    }
    return taihe::make_holder<TextEmbeddingImpl, ::ohos::data::intelligence::TextEmbedding>(manager);
}

::taihe::array<::ohos::data::intelligence::CloudModelInfo> getSupportedCloudModelSync()
{
    auto manager = GetManager<TextEmbeddingImpl>();
    if (!manager) {
        LOG_ERROR(UDMF_ANI, "manager is nullptr");
        taihe::set_business_error(PARAMETERS_ERROR, "check param error.");
        return ::taihe::array<::ohos::data::intelligence::CloudModelInfo>(nullptr, 0);
    }

    std::vector<OHOS::DataIntelligence::CloudModelInfo> result;
    int32_t ret = manager->GetSupportedCloudModel(result);
    if (ret != ERR_OK) {
        LOG_ERROR(UDMF_ANI, "GetSupportedCloudModel failed! ret:%{public}d", ret);
        if (ret == DEVICE_EXCEPTION_ERROR) {
            taihe::set_business_error(DEVICE_EXCEPTION_ERROR, "The device does not support this API.");
        } else {
            taihe::set_business_error(RET_INNER_ERROR, "Inner error.");
        }
        return ::taihe::array<::ohos::data::intelligence::CloudModelInfo>(nullptr, 0);
    }

    std::vector<::ohos::data::intelligence::CloudModelInfo> res;
    for (auto const &modelInfo : result) {
        ::taihe::optional<::taihe::string> modelVersion;
        if (!modelInfo.modelVersion.empty()) {
            ::taihe::string modelVersionT = ::taihe::string(std::move(modelInfo.modelVersion));
            modelVersion.emplace(std::move(modelVersionT));
        }
        taihe::string modelType = ::taihe::string(modelInfo.modelType);
        ::ohos::data::intelligence::CloudModelInfo modelIndoT =
            ::ohos::data::intelligence::CloudModelInfo{std::move(modelType), std::move(modelVersion)};
        res.push_back(modelIndoT);
    }
    return ::taihe::array<::ohos::data::intelligence::CloudModelInfo>(res);
}

::ohos::data::intelligence::ImageEmbedding getImageEmbeddingModelSync(
    ::ohos::data::intelligence::ModelConfig const& config)
{
    auto manager = GetManager<ImageEmbeddingImpl>();
    if (config.modelInfo.has_value() || config.networkPolicy.has_value()) {
        LOG_ERROR(UDMF_ANI, "config param check failed, modelInfo or networkPolicy should not have value");
        taihe::set_business_error(PARAMETERS_ERROR, "check param error.");
        return taihe::make_holder<ImageEmbeddingImpl, ::ohos::data::intelligence::ImageEmbedding>(manager);
    }
    if (!manager) {
        LOG_ERROR(UDMF_ANI, "manager is nullptr");
        taihe::set_business_error(PARAMETERS_ERROR, "check param error.");
        return taihe::make_holder<ImageEmbeddingImpl, ::ohos::data::intelligence::ImageEmbedding>(manager);
    }
    OHOS::DataIntelligence::ModelConfigData cfgData {
        .versionValue = static_cast<int32_t>(config.version),
        .isNPUAvailableValue = config.isNpuAvailable,
        .cachePathValue = ""
    };
    if (config.isNpuAvailable && config.cachePath.has_value()) {
        cfgData.cachePathValue = std::string(config.cachePath.value());
    }
    int32_t ret = manager->InitImageModel(cfgData);
    if (ret != ERR_OK) {
        LOG_ERROR(UDMF_ANI, "getImageEmbeddingModel failed! ret:%{public}d", ret);
        if (ret == DEVICE_EXCEPTION_ERROR) {
            taihe::set_business_error(DEVICE_EXCEPTION_ERROR, "The device does not support this API.");
        } else {
            taihe::set_business_error(RET_INNER_ERROR, "Inner error.");
        }
        return taihe::make_holder<ImageEmbeddingImpl, ::ohos::data::intelligence::ImageEmbedding>(manager);
    }
    return taihe::make_holder<ImageEmbeddingImpl, ::ohos::data::intelligence::ImageEmbedding>(manager);
}

::taihe::array<::taihe::string> splitTextSync(::taihe::string_view text,
    ::ohos::data::intelligence::SplitConfig const& config)
{
    auto manager = GetManager<TextEmbeddingImpl>();
    if (!manager) {
        LOG_ERROR(UDMF_ANI, "manager is nullptr");
        taihe::set_business_error(PARAMETERS_ERROR, "check param error.");
        return ::taihe::array<::taihe::string>(nullptr, 0);
    }
    if (!manager->CheckDeviceType()) {
        LOG_ERROR(UDMF_ANI, "CheckDeviceType failed");
        taihe::set_business_error(DEVICE_EXCEPTION_ERROR, "The device does not support this API.");
        return ::taihe::array<::taihe::string>(nullptr, 0);
    }
    if (config.size <= NUM_0 || config.overlapRatio < NUM_0 || config.overlapRatio >= NUM_1) {
        LOG_ERROR(UDMF_ANI, "The parameter value range is incorrect");
        taihe::set_business_error(PARAMETERS_ERROR, "check param error.");
        return ::taihe::array<::taihe::string>(nullptr, 0);
    }
    std::vector<std::string> result;
    int32_t ret = manager->SplitText(std::string(text), config.size, config.overlapRatio, result);
    if (ret != ERR_OK) {
        LOG_ERROR(UDMF_ANI, "SplitText failed! ret:%{public}d", ret);
        if (ret == DEVICE_EXCEPTION_ERROR) {
            taihe::set_business_error(DEVICE_EXCEPTION_ERROR, "The device does not support this API.");
        } else {
            taihe::set_business_error(RET_INNER_ERROR, "Inner error.");
        }
        return ::taihe::array<::taihe::string>(nullptr, 0);
    }
    std::vector<::taihe::string> res;
    for (auto str : result) {
        res.push_back(::taihe::string(str));
    }
    return ::taihe::array<::taihe::string>(res);
}
}  // namespace

// Since these macros are auto-generate, lint will cause false positive.
// NOLINTBEGIN
TH_EXPORT_CPP_API_getTextEmbeddingModelSync(intelligence::getTextEmbeddingModelSync);
TH_EXPORT_CPP_API_getSupportedCloudModelSync(intelligence::getSupportedCloudModelSync);
TH_EXPORT_CPP_API_getImageEmbeddingModelSync(intelligence::getImageEmbeddingModelSync);
TH_EXPORT_CPP_API_splitTextSync(intelligence::splitTextSync);
// NOLINTEND
