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

#define LOG_TAG "TempUDataLoader"

#include "temp_udata_loader.h"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <sys/stat.h>
#include <unistd.h>

#include "file_uri.h"
#include "logger.h"
#include "sandbox_helper.h"
#include "tlv_util.h"
#include "unified_data_extension.h"

namespace OHOS {
namespace UDMF {
static constexpr int64_t FILE_SIZE_OVERHEAD = 10 * 1024 * 1024;
static constexpr const char *TEMP_FILE_SUFFIX = ".ud";

bool TempUDataLoader::FileClose(std::FILE *file, bool status)
{
    if (file == nullptr) {
        return false;
    }
    if (fclose(file) == EOF) {
        LOG_ERROR(UDMF_FRAMEWORK, "fclose is failed");
        return false;
    }
    return status;
}

bool TempUDataLoader::IsTempUData(const UnifiedData &data)
{
    const auto records = data.GetRecords();
    if (records.size() != 1 || records[0] == nullptr || records[0]->GetType() != UDType::FILE ||
        !HasTempUnifiedDataFlag(records[0])) {
        return false;
    }
    LOG_DEBUG(UDMF_FRAMEWORK, "exist temp unified data flag!");
    return true;
}

static bool IsTempPath(const std::filesystem::path &file, const std::string &rootPath)
{
    if (rootPath.empty() || file.extension() != TEMP_FILE_SUFFIX) {
        return false;
    }
    // Compare the logical path before the file service maps it into a different user's sandbox.
    std::filesystem::path root("/");
    root.append(rootPath);
    if (!root.has_filename()) {
        root = root.parent_path();
    }
    const auto parent = file.parent_path();
    if (parent == root) {
        return true;
    }
    // Legacy files are named udata<timestamp>.ud next to the default directory.
    if (rootPath != TempUDataLoader::defaultRoot || parent != root.parent_path()) {
        return false;
    }
    const auto stem = file.stem().string();
    const auto prefix = root.filename().string();
    return stem.size() > prefix.size() && stem.rfind(prefix, 0) == 0 &&
        stem.find_first_not_of("0123456789", prefix.size()) == std::string::npos;
}

static bool ResolveTempPath(const std::string &uri, int32_t userId, const std::string &rootPath, std::string &path)
{
    if (uri.empty() || uri.find('\0') != std::string::npos) {
        LOG_ERROR(UDMF_FRAMEWORK, "Invalid file record!");
        return false;
    }
    AppFileService::ModuleFileUri::FileUri fileUri(uri);
    if (!IsTempPath(fileUri.GetPath(), rootPath)) {
        return false;
    }
    if (userId <= 0) {
        path = fileUri.GetRealPath();
    } else {
        int32_t ret = AppFileService::SandboxHelper::GetPhysicalPath(uri, std::to_string(userId), path);
        if (ret != 0) {
            LOG_ERROR(UDMF_FRAMEWORK, "failed to get physical path, error:%{public}d", ret);
            return false;
        }
    }
    const std::filesystem::path tempPath(path);
    return path.find('\0') == std::string::npos && tempPath.extension() == TEMP_FILE_SUFFIX &&
        std::find(tempPath.begin(), tempPath.end(), "..") == tempPath.end();
}

bool TempUDataLoader::Decode(const UnifiedData &packed, UnifiedData &decoded, int32_t userId,
    const std::string &rootPath)
{
    if (!IsTempUData(packed)) {
        LOG_ERROR(UDMF_FRAMEWORK, "Invalid temp file record!");
        return false;
    }
    const auto uri = GetFileUriFromRecord(packed.GetRecordAt(0));
    std::string path;
    if (!ResolveTempPath(uri, userId, rootPath, path)) {
        return false;
    }
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        LOG_ERROR(UDMF_FRAMEWORK, "Open temp file failed, errno=%{public}d", errno);
        return false;
    }
    std::FILE *file = fdopen(fd, "r");
    if (file == nullptr) {
        const int error = errno;
        LOG_ERROR(UDMF_FRAMEWORK, "fdopen failed, error:%{public}s", std::strerror(error));
        close(fd);
        return false;
    }
    struct stat fileInfo;
    if (fstat(fileno(file), &fileInfo) != 0 || !S_ISREG(fileInfo.st_mode) ||
        fileInfo.st_size > UnifiedData::MAX_DATA_SIZE + FILE_SIZE_OVERHEAD) {
        LOG_ERROR(UDMF_FRAMEWORK, "failed to get file size or file size exceeds limit");
        return FileClose(file, false);
    }
    std::vector<uint8_t> dataBytes;
    auto recordTlv = TLVObject(dataBytes);
    recordTlv.SetFile(file);
    if (!TLVUtil::ReadTlv(decoded, recordTlv, TAG::TAG_UNIFIED_DATA)) {
        LOG_ERROR(UDMF_FRAMEWORK, "TLV Reading failed!");
        return FileClose(file, false);
    }
    return FileClose(file, true);
}
} // namespace UDMF
} // namespace OHOS
