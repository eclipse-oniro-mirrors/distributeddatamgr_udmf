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
#define LOG_TAG "UdmfCopyFile"

#include "udmf_copy_file.h"

#include <algorithm>
#include <filesystem>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>
#include "copy/file_copy_manager.h"
#include "copy/file_size_utils.h"
#include "file_uri.h"
#include "logger.h"
#include "unified_html_record_process.h"

namespace OHOS {
namespace UDMF {
static constexpr const char* NETWORK_PARA = "?networkid=";
static constexpr int32_t PROGRESS_COPY_START = 20;
static constexpr int32_t PROGRESS_INCRE = 80;
static constexpr int32_t MAX_PROGRESS = 99;
static constexpr int32_t DFS_CANCEL_STATUS = 204;

UdmfCopyFile::UdmfCopyFile()
{
    Storage::DistributedFile::FileCopyManager::GetInstance();
}

UdmfCopyFile &UdmfCopyFile::GetInstance()
{
    static UdmfCopyFile udmfCopyFile;
    return udmfCopyFile;
}

Status UdmfCopyFile::Copy(const RequestPtr &request)
{
    CopyContext context(request);

    if (context.request->canceled) {
        LOG_INFO(UDMF_CLIENT, "Copy file cancel");
        return E_COPY_CANCELED;
    }

    if (!IsDirectory(context.request->destUri, false)) {
        LOG_ERROR(UDMF_CLIENT, "DestUri is not directory.");
        return E_FS_ERROR;
    }

    for (const auto &record : context.request->data->GetRecords()) {
        if (!HandleRecord(record, context)) {
            break;
        }
    }

    if (context.status != E_COPY_CANCELED) {
        HandleUris(context);
    }
    context.request->data = context.processedData;
    LOG_INFO(UDMF_CLIENT, "Copy end.");
    return context.status;
}

void UdmfCopyFile::HandleUris(CopyContext &context)
{
    for (const auto &record : context.request->data->GetRecords()) {
        if (record == nullptr) {
            continue;
        }
        for (auto &uri : record->GetUris()) {
            std::string srcUri = uri.dfsUri.empty() ? uri.authUri : uri.dfsUri;
            const auto path = std::filesystem::path(srcUri.substr(0, srcUri.find('?')));
            if (path.filename().empty() || path.filename() == "." || srcUri.find('\0') != std::string::npos ||
                std::find(path.begin(), path.end(), "..") != path.end() || IsDirectory(srcUri, true)) {
                LOG_ERROR(UDMF_CLIENT, "Invalid copy source or directory.");
                context.status = E_COPY_FILE_FAILED;
                continue;
            }
            std::string destUri = ConstructDestUri(context.request->destUri, srcUri);
            if (context.request->fileConflictOptions == FileConflictOptions::SKIP && IsFile(destUri, false)) {
                LOG_INFO(UDMF_CLIENT, "File has existed, skip.");
                continue;
            }
            if (CopyFile(srcUri, destUri, context)) {
                UpdateUriInfo(destUri, record, uri);
            } else if (context.status == E_COPY_CANCELED) {
                LOG_ERROR(UDMF_CLIENT, "copy cancel");
                return;
            }
        }
    }
    UnifiedHtmlRecordProcess::RebuildHtmlRecord(*(context.request->data));
}

void UdmfCopyFile::UpdateUriInfo(const std::string &destUri, const std::shared_ptr<UnifiedRecord> &record,
    UriInfo uri)
{
    record->ComputeUris([&destUri, &uri] (UriInfo &uriInfo) {
        if (uri.dfsUri.empty()) {
            if (uri.authUri == uriInfo.authUri) {
                uriInfo.dfsUri = destUri;
            }
        } else {
            if (uri.dfsUri == uriInfo.dfsUri) {
                uriInfo.dfsUri = destUri;
            }
        }
        return true;
    });
}

bool UdmfCopyFile::HandleRecord(const std::shared_ptr<UnifiedRecord> &record, CopyContext &context)
{
    if (record == nullptr) {
        LOG_ERROR(UDMF_CLIENT, "record is nullptr.");
        return false;
    }
    std::string srcUri;
    if (!record->HasFileType(srcUri)) {
        context.processedData->AddRecord(record);
        return true;
    }
    if (IsDirectory(srcUri, true)) {
        LOG_ERROR(UDMF_CLIENT, "Source cannot be directory.");
        context.status = E_COPY_FILE_FAILED;
        return true;
    }

    std::string destFileUri = ConstructDestUri(context.request->destUri, srcUri);
    if (context.request->fileConflictOptions == FileConflictOptions::SKIP && IsFile(destFileUri, false)) {
        LOG_INFO(UDMF_CLIENT, "File has existed, skip.");
        return true;
    }
    if (!CopyFile(srcUri, destFileUri, context)) {
        return context.status != E_COPY_CANCELED;
    }
    record->SetFileUri(destFileUri);
    context.processedData->AddRecord(record);
    return true;
}

bool UdmfCopyFile::CopyFile(const std::string &srcUri, const std::string &destFileUri, CopyContext &context)
{
    auto progress = std::make_shared<FileProgress>(context);
    std::weak_ptr<FileProgress> weak = progress;
    using ProcessCallback = Storage::DistributedFile::FileCopyManager::ProcessCallback;
    ProcessCallback listener = [srcUri, destFileUri, weak](uint64_t processSize, uint64_t totalFileSize) {
        if (auto state = weak.lock()) {
            HandleProgress(srcUri, destFileUri, *state, processSize, totalFileSize);
        }
    };
    // Check cancellation and publish the current file together, just before entering DFS.
    auto cancel = [weak, srcUri, destFileUri] {
        if (auto state = weak.lock()) {
            std::lock_guard<std::mutex> lock(state->mutex);
            state->CancelLocked(srcUri, destFileUri);
        }
    };
    if (!UdmfAsyncClient::GetInstance().BindCopyCancel(context.request, std::move(cancel))) {
        context.status = E_COPY_CANCELED;
        return false;
    }
    auto ret = Storage::DistributedFile::FileCopyManager::GetInstance().Copy(srcUri, destFileUri, listener);
    auto status = progress->Finish(ret);
    if (status != E_OK) {
        context.status = status;
        return false;
    }
    context.finishSize += progress->fileSize;
    return true;
}

void UdmfCopyFile::FileProgress::CancelLocked(const std::string &srcUri, const std::string &destFileUri)
{
    if (!active || cancel.valid()) {
        return;
    }
    cancel = std::async(std::launch::async, [srcUri, destFileUri] {
        return Storage::DistributedFile::FileCopyManager::GetInstance().Cancel(srcUri, destFileUri);
    });
}

Status UdmfCopyFile::FileProgress::Finish(int32_t result)
{
    {
        std::unique_lock<std::mutex> lock(mutex);
        active = false;
        ready.wait(lock, [this] { return !notifying; });
    }
    // DFS also accepts Cancel after a transfer has ended. Only Copy reports its outcome.
    if (cancel.valid()) {
        auto ret = cancel.get();
        if (ret != E_OK) {
            LOG_ERROR(UDMF_CLIENT, "Cancel failed. errno=%{public}d", ret);
        }
    }
    if (result == DFS_CANCEL_STATUS) {
        return E_COPY_CANCELED;
    }
    if (result != E_OK) {
        LOG_ERROR(UDMF_CLIENT, "Copy failed. errno=%{public}d", result);
        return E_COPY_FILE_FAILED;
    }
    return E_OK;
}

void UdmfCopyFile::HandleProgress(const std::string &srcUri, const std::string &destFileUri,
    FileProgress &progress, uint64_t processSize, uint64_t totalFileSize)
{
    std::unique_lock<std::mutex> lock(progress.mutex);
    progress.ready.wait(lock, [&progress] { return !progress.active || !progress.notifying; });
    if (!progress.active || progress.cancel.valid()) {
        return;
    }
    progress.fileSize = totalFileSize;
    if (progress.helper->canceled) {
        LOG_INFO(UDMF_CLIENT, "Cancel copy.");
        progress.CancelLocked(srcUri, destFileUri);
        return;
    }

    auto totalSize = progress.totalSize;
    if (totalSize == 0) {
        totalSize = 1;
    }
    auto processNum = std::min(PROGRESS_COPY_START +
        int32_t((progress.finishSize + processSize) * PROGRESS_INCRE / totalSize), MAX_PROGRESS);
    // Serialize DFS notifications without holding the file lock across the listener.
    struct NotificationGuard {
        FileProgress &state;
        ~NotificationGuard()
        {
            std::lock_guard<std::mutex> guard(state.mutex);
            state.notifying = false;
            state.ready.notify_all();
        }
    };
    progress.notifying = true;
    lock.unlock();
    NotificationGuard guard { progress };
    UdmfAsyncClient::GetInstance().ReportProgress(progress.helper, processNum);
}

std::string UdmfCopyFile::ConstructDestUri(const std::string &destUri, const std::string &srcUri)
{
    std::string destFileUri = destUri;
    if (destFileUri.back() != '/') {
        destFileUri += '/';
    }
    destFileUri += GetFileName(srcUri);
    return destFileUri;
}

uint64_t UdmfCopyFile::GetTotalSize(const std::vector<std::string> &uris)
{
    uint64_t totalSize = 0;
    std::string srcUri;
    for (const auto &srcUri : uris) {
        if (IsFile(srcUri, true)) {
            totalSize += GetFileSize(srcUri, true);
        }
    }
    return totalSize;
}

bool UdmfCopyFile::IsDirectory(const std::string &uri, bool isSource)
{
    bool isDir = false;
    auto ret = Storage::DistributedFile::FileSizeUtils::IsDirectory(uri, isSource, isDir);
    if (ret != E_OK) {
        LOG_ERROR(UDMF_CLIENT, "Is dir failed. errno=%{public}d", ret);
        return false;
    }
    return isDir;
}

bool UdmfCopyFile::IsRemote(const std::string &uri)
{
    return uri.find(NETWORK_PARA) != uri.npos;
}

std::string UdmfCopyFile::GetFileName(const std::string &path)
{
    std::string realSrc = path;
    if (IsRemote(path)) {
        size_t index = path.rfind("?");
        realSrc = path.substr(0, index);
    }
    std::filesystem::path filePath(realSrc);
    return filePath.filename();
}

bool UdmfCopyFile::IsFile(const std::string &uri, bool isSource)
{
    bool isDir = false;
    auto ret = Storage::DistributedFile::FileSizeUtils::IsDirectory(uri, isSource, isDir);
    if (ret != E_OK) {
        LOG_ERROR(UDMF_CLIENT, "Is dir failed. errno=%{public}d", ret);
        return false;
    }
    return !isDir;
}

uint64_t UdmfCopyFile::GetFileSize(const std::string &uri, bool isSource)
{
    uint64_t size = 0;
    auto ret = Storage::DistributedFile::FileSizeUtils::GetSize(uri, isSource, size);
    if (ret != E_OK) {
        LOG_ERROR(UDMF_CLIENT, "Get size failed. errno=%{public}d", ret);
        return 0;
    }
    return size;
}
} // namespace UDMF
} // namespace OHOS