/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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
#define LOG_TAG "UdmfAsyncClient"

#include "udmf_async_client.h"

#include <unordered_map>
#include <utility>
#include "dataobs_mgr_client.h"
#include "logger.h"
#include "plain_text.h"
#include "progress_callback.h"
#include "udmf_client.h"
#include "udmf_copy_file.h"
#include "unified_data_helper.h"
#ifndef IOS_PLATFORM
#include "udmf_executor.h"
#endif
#include "udmf_notifier_stub.h"
#include "udmf_service_client.h"

namespace OHOS::UDMF {
static constexpr size_t MAX_THREADS = 10;
static constexpr size_t MIN_THREADS = 0;

static constexpr int32_t START_ABILITY_INTERVAL = 500;
static constexpr int32_t UPDATE_TIMESTAMP_INTERVAL = 1000;
static constexpr int32_t SYNC_INTERVAL = 200;
static constexpr int32_t MAX_SYNC_TIMES = 14;

static const std::unordered_map<Status, int32_t> STATUS_MAP = {
    { E_INVALID_PARAMETERS, ListenerStatus::INVALID_PARAMETERS },
    { E_NOT_FOUND, ListenerStatus::DATA_NOT_FOUND },
    { E_SYNC_FAILED, ListenerStatus::SYNC_FAILED },
    { E_COPY_FILE_FAILED, ListenerStatus::COPY_FILE_FAILED },
    { E_COPY_CANCELED, ListenerStatus::CANCEL }
};

static constexpr int32_t PROGRESS_ERROR = -1;
static constexpr int32_t PROGRESS_INIT = 0;
static constexpr int32_t PROGRESS_SYNC_FINISHED = 10;
static constexpr int32_t PROGRESS_GET_DATA_FINISHED = 20;
static constexpr int32_t PROGRESS_ALL_FINISHED = 100;

UdmfAsyncClient::UdmfAsyncClient()
{
#ifndef IOS_PLATFORM
    executor_ = std::make_unique<UdmfExecutor>(MAX_THREADS, MIN_THREADS);
#endif
}

void UdmfAsyncClient::Shutdown()
{
#ifndef IOS_PLATFORM
    // Keep requests alive until workers stop. Never wait for workers with mutex_ held.
    decltype(requests_) helpers;
    std::unique_ptr<UdmfExecutor> executor;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        for (const auto &[key, helper] : requests_) {
            helper->canceled = true;
        }
        helpers.swap(requests_);
        executor = std::move(executor_);
    }
    for (const auto &[key, request] : helpers) {
        if (request->cancelCopy) {
            request->cancelCopy();
        }
    }
#endif
}

UdmfAsyncClient &UdmfAsyncClient::GetInstance()
{
    // IPC callbacks can outlive the pool. Keep the empty client available to reject late submissions.
    static auto *instance = [] {
        // Construct worker dependencies before the guard so they outlive the pool.
        UdmfClient::GetInstance();
#ifndef IOS_PLATFORM
        UdmfCopyFile::GetInstance();
        AAFwk::DataObsMgrClient::GetInstance();
#endif
        struct ShutdownGuard {
            UdmfAsyncClient &client;
            ~ShutdownGuard()
            {
                client.Shutdown();
            }
        };
        auto *client = new UdmfAsyncClient();
        static ShutdownGuard guard { *client };
        return client;
    }();
    return *instance;
}

Status UdmfAsyncClient::StartAsyncDataRetrieval(const GetDataParams &params)
{
#ifndef IOS_PLATFORM
    if (params.query.key.empty() || params.query.intention != UD_INTENTION_DRAG || !params.progressListener) {
        LOG_ERROR(UDMF_CLIENT, "Invalid async retrieval parameters");
        return E_INVALID_PARAMETERS;
    }
    auto request = std::make_shared<Request>(params);
    std::lock_guard<std::mutex> lock(mutex_);
    if (executor_ == nullptr) {
        return E_ERROR;
    }
    auto [it, inserted] = requests_.try_emplace(request->query.key, request);
    if (inserted) {
        StartLocked(request);
    } else if (it->second->state == State::CLEARING) {
        // The service clears by key alone. Start the replacement only after that IPC returns.
        it->second = request;
    } else {
        return E_IDEMPOTENT_ERROR;
    }
#endif
    return E_OK;
}

bool UdmfAsyncClient::IsCurrentLocked(const RequestPtr &request) const
{
    auto it = requests_.find(request->query.key);
    return it != requests_.end() && it->second == request;
}

void UdmfAsyncClient::StartLocked(const RequestPtr &request)
{
#ifndef IOS_PLATFORM
    // ExecutorPool only enqueues. Publish IDs under the same lock used by cancellation.
    if (request->canceled) {
        request->state = State::FINISHING;
        ScheduleProgressLocked(request);
        return;
    }
    request->state = State::RUNNING;
    WeakRequest weak = request;
    if (request->progressIndicator == ProgressIndicator::DEFAULT) {
        // The default dialog timer also reserves the key for fast reads until its deadline.
        ++request->activeTasks;
        executor_->Schedule(std::chrono::milliseconds(START_ABILITY_INTERVAL), [this, weak] {
            if (auto pending = weak.lock()) {
                InvokeHapTask(pending);
                FinishTask(pending);
            }
        });
    }
    request->getDataTask = executor_->Execute(std::bind(&UdmfAsyncClient::GetDataTask, this, weak));
    if (request->progressIndicator == ProgressIndicator::DEFAULT) {
        ScheduleProgressLocked(request, true);
    }
#endif
}

Status UdmfAsyncClient::Cancel(std::string businessUdKey)
{
    std::unique_lock<std::mutex> lock(mutex_);
    auto it = requests_.find(businessUdKey);
    if (it == requests_.end() || it->second->state == State::CLEARING) {
        return E_ERROR;
    }
    return CancelLocked(it->second, lock);
}

Status UdmfAsyncClient::CancelOnSingleTask()
{
    return CancelSingle(nullptr);
}

Status UdmfAsyncClient::CancelSingle(const RequestPtr &expected)
{
    std::unique_lock<std::mutex> lock(mutex_);
    RequestPtr single;
    for (const auto &[key, request] : requests_) {
        if (request->state == State::CLEARING) {
            continue;
        }
        if (single != nullptr) {
            return E_ERROR;
        }
        single = request;
    }
    if (single == nullptr || (expected != nullptr && expected != single)) {
        return E_ERROR;
    }
    return CancelLocked(single, lock);
}

Status UdmfAsyncClient::CancelLocked(const RequestPtr &request, std::unique_lock<std::mutex> &lock)
{
    request->canceled = true;
    if (request->state == State::RUNNING) {
        request->state = State::FINISHING;
        ScheduleProgressLocked(request);
    } else if (request->state == State::COPYING && request->cancelCopy) {
        auto cancel = std::move(request->cancelCopy);
        lock.unlock();
        cancel();
    }
    return E_OK;
}

bool UdmfAsyncClient::BindCopyCancel(const RequestPtr &request, UdmfTask cancel)
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (request->canceled) {
        return false;
    }
    request->cancelCopy = std::move(cancel);
    return true;
}

void UdmfAsyncClient::ScheduleProgressLocked(const RequestPtr &request, bool setup)
{
#ifndef IOS_PLATFORM
    // A single short task drains queued dialog updates without waiting for new ones.
    if (!request->progressScheduled) {
        request->progressScheduled = true;
        ++request->activeTasks;
        executor_->Execute([this, weak = WeakRequest(request), setup] {
            if (auto pending = weak.lock()) {
                ProgressTask(pending, setup);
                FinishTask(pending);
            }
        });
    }
#endif
}

void UdmfAsyncClient::ProgressTask(const RequestPtr &request, bool setup)
{
#ifndef IOS_PLATFORM
    std::string processKey;
    if (setup && !request->canceled && WriteProgress(processKey, PROGRESS_INIT) != E_OK) {
        processKey.clear();
    }
    // Check for an empty queue and release the worker under the same lock as producers.
    std::unique_lock<std::mutex> lock(mutex_);
    if (!IsCurrentLocked(request)) {
        return;
    }
    if (setup) {
        request->processKey = std::move(processKey);
    }
    while (!request->updates.empty() && !request->processKey.empty() && !request->canceled) {
        auto progress = request->updates.front();
        request->updates.pop();
        lock.unlock();
        WriteProgress(request->processKey, progress);
        lock.lock();
    }
    request->progressScheduled = false;
#endif
}

void UdmfAsyncClient::InvokeHapTask(const RequestPtr &request)
{
    sptr<IRemoteObject> callback = new (std::nothrow) ProgressSignalCallback([weak = WeakRequest(request)] {
        if (auto pending = weak.lock()) {
            UdmfAsyncClient::GetInstance().CancelSingle(pending);
        }
    });
    auto obsMgrClient = AAFwk::DataObsMgrClient::GetInstance();
    if (callback == nullptr || obsMgrClient == nullptr) {
        LOG_ERROR(UDMF_CLIENT, "Cannot create progress observer");
        return;
    }
    std::string processKey;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!IsCurrentLocked(request) || request->processKey.empty() || request->canceled ||
            (request->state != State::RUNNING && request->state != State::COPYING)) {
            return;
        }
        processKey = request->processKey;
    }
    auto status = obsMgrClient->NotifyProcessObserver(processKey, callback);
    if (status != AAFwk::SUCCESS) {
        LOG_ERROR(UDMF_CLIENT, "Notify process dialog failed, status=%{public}d", status);
    }
}

void UdmfAsyncClient::GetDataTask(const WeakRequest &weak)
{
    auto request = weak.lock();
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (request == nullptr || !IsCurrentLocked(request) || request->state != State::RUNNING) {
            return;
        }
        // Pending retries can be removed. A running read owns the key through its IPC and listener.
        ++request->activeTasks;
    }
    if (UdmfClient::GetInstance().GetDataFromCache(request->query, *request->data) == E_OK) {
        ProcessUnifiedData(request);
    } else if (!request->canceled) {
        CheckSync(request);
    }
    FinishTask(request);
}

void UdmfAsyncClient::CheckSync(const RequestPtr &request)
{
#ifndef IOS_PLATFORM
    AsyncProcessInfo processInfo = { .businessUdKey = request->query.key };
    auto serviceClient = UdmfServiceClient::GetInstance();
    if (serviceClient == nullptr) {
        LOG_ERROR(UDMF_CLIENT, "UdmfServiceClient GetInstance failed");
        Complete(request);
        return;
    }
    auto status = serviceClient->ObtainAsynProcess(processInfo);
    if (request->canceled) {
        return;
    }
    if (status != E_OK) {
        LOG_ERROR(UDMF_CLIENT, "Sync error status = %{public}d!", status);
        Complete(request, static_cast<Status>(status));
    } else if (processInfo.syncStatus == AsyncTaskStatus::ASYNC_FAILURE) {
        LOG_ERROR(UDMF_CLIENT, "Sync failed!");
        Complete(request, E_SYNC_FAILED);
    } else if (processInfo.syncStatus == AsyncTaskStatus::ASYNC_SUCCESS) {
        ReportProgress(request, PROGRESS_SYNC_FINISHED);
        if (!request->canceled) {
            GetDataFromDB(request);
        }
    } else {
        std::unique_lock<std::mutex> lock(mutex_);
        if (!IsCurrentLocked(request) || request->state != State::RUNNING) {
            return;
        }
        if (request->retries <= MAX_SYNC_TIMES) {
            ++request->retries;
            request->getDataTask = executor_->Schedule(std::chrono::milliseconds(SYNC_INTERVAL),
                std::bind(&UdmfAsyncClient::GetDataTask, this, WeakRequest(request)));
            return;
        }
        lock.unlock();
        LOG_ERROR(UDMF_CLIENT, "Sync retry timeout!");
        Complete(request, E_SYNC_FAILED);
    }
#endif
}

UdmfAsyncClient::RequestPtr UdmfAsyncClient::ClaimResult(const std::string &key, const WeakRequest &expected)
{
    auto request = expected.lock();
    if (request == nullptr || key != request->query.key) {
        return nullptr;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    if (!IsCurrentLocked(request) || request->state != State::RUNNING || request->resultClaimed) {
        return nullptr;
    }
    request->resultClaimed = true;
    return request;
}

void UdmfAsyncClient::GetDataFromDB(const RequestPtr &request)
{
    // The notifier may run before GetDataIfAvailable returns. Only the winner can write data.
    WeakRequest weak = request;
    auto delayDataCallback = [weak](const std::string &key, const UnifiedData &unifiedData) {
        auto &client = UdmfAsyncClient::GetInstance();
        if (auto pending = client.ClaimResult(key, weak)) {
            *pending->data = unifiedData;
            client.ProcessUnifiedData(pending);
        }
    };
    auto delayDataError = [key = request->query.key, weak](int32_t status) {
        auto &client = UdmfAsyncClient::GetInstance();
        if (auto pending = client.ClaimResult(key, weak)) {
            client.Complete(pending, static_cast<Status>(status));
        }
    };
    sptr<IRemoteObject> notifier = new (std::nothrow)
        DelayDataCallbackClient(std::move(delayDataCallback), std::move(delayDataError));
    if (notifier == nullptr) {
        LOG_ERROR(UDMF_CLIENT, "IUdmfNotifier unavailable");
        Complete(request);
        return;
    }
    auto data = std::make_shared<UnifiedData>();
    auto status = static_cast<Status>(UdmfClient::GetInstance().GetDataIfAvailable(request->query.key,
        request->acceptableInfo, notifier, data));
    if ((status == E_OK && data->IsEmpty()) || !ClaimResult(request->query.key, weak)) {
        return;
    }
    if (status != E_OK) {
        LOG_ERROR(UDMF_CLIENT, "GetData error, status = %{public}d", status);
        Complete(request, status);
        return;
    }
    request->data = std::move(data);
    ProcessUnifiedData(request);
}

Status UdmfAsyncClient::WriteProgress(std::string &key, int32_t progress)
{
    auto service = UdmfServiceClient::GetInstance();
    if (service == nullptr) {
        LOG_ERROR(UDMF_CLIENT, "UdmfServiceClient GetInstance failed");
        return E_IPC;
    }
    auto record = std::make_shared<PlainText>(UDType::PLAIN_TEXT, std::make_shared<Object>());
    record->SetContent(std::to_string(progress < PROGRESS_INIT ? PROGRESS_ALL_FINISHED : progress));
    auto now = std::chrono::system_clock::now().time_since_epoch();
    record->SetAbstract(std::to_string(std::chrono::duration_cast<std::chrono::milliseconds>(now).count()));
    UnifiedData data;
    data.AddRecord(record);
    int32_t status;
    if (progress == PROGRESS_INIT) {
        CustomOption option = { .intention = Intention::UD_INTENTION_DATA_HUB };
        Summary summary;
        UnifiedDataHelper::GetSummary(data, summary);
        status = service->SetData(option, data, summary, key);
    } else {
        QueryOption query = { .key = key, .intention = Intention::UD_INTENTION_DATA_HUB };
        status = service->UpdateData(query, data);
    }
    if (status != E_OK) {
        LOG_ERROR(UDMF_CLIENT, "Write progress data failed, status = %{public}d", status);
    }
    return static_cast<Status>(status);
}

void UdmfAsyncClient::ReportProgress(const RequestPtr &request, int32_t progress)
{
    if (request->canceled) {
        return;
    }
    CallProgress(request, { .progress = progress, .errorCode = E_OK }, nullptr);
    if (request->progressIndicator != ProgressIndicator::DEFAULT) {
        return;
    }

    std::lock_guard<std::mutex> lock(mutex_);
    if (!IsCurrentLocked(request) || request->canceled ||
        (request->processKey.empty() && !request->progressScheduled)) {
        return;
    }
    auto now = std::chrono::steady_clock::now();
    if (progress < request->lastProgress || (progress == request->lastProgress &&
        now - request->lastUpdate <= std::chrono::milliseconds(UPDATE_TIMESTAMP_INTERVAL))) {
        return;
    }
    request->lastProgress = progress;
    request->lastUpdate = now;
    request->updates.push(progress);
    ScheduleProgressLocked(request);
}

void UdmfAsyncClient::CallProgress(const RequestPtr &request, ProgressInfo progressInfo,
    const std::shared_ptr<UnifiedData> &data)
{
    if (progressInfo.errorCode == E_OK) {
        progressInfo.progressStatus = progressInfo.progress == PROGRESS_ALL_FINISHED ?
            ListenerStatus::FINISHED : ListenerStatus::PROCESSING;
    } else {
        auto it = STATUS_MAP.find(progressInfo.errorCode);
        progressInfo.progressStatus = it == STATUS_MAP.end() ? ListenerStatus::INNER_ERROR : it->second;
    }
    request->progressListener(progressInfo, data);
}

void UdmfAsyncClient::ProcessUnifiedData(const RequestPtr &request)
{
    if (!request->data->HasFileType() && !request->data->HasUriInfo()) {
        Complete(request, E_OK, request->data);
        return;
    }
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!IsCurrentLocked(request) || request->state != State::RUNNING) {
            return;
        }
        request->state = State::COPYING;
    }
    ReportProgress(request, PROGRESS_GET_DATA_FINISHED);
    Status status = E_OK;
    if (!request->destUri.empty()) {
        status = UdmfCopyFile::GetInstance().Copy(request);
    }
    Complete(request, status, request->data);
}

void UdmfAsyncClient::Complete(const RequestPtr &request, std::optional<Status> status,
    std::shared_ptr<UnifiedData> data)
{
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!IsCurrentLocked(request) || (request->state != State::RUNNING && request->state != State::COPYING)) {
            return;
        }
        request->state = State::NOTIFYING;
    }
    // File-copy failures carry the processed payload and 100% progress, as before.
    int32_t progress = data == nullptr ? PROGRESS_ERROR : PROGRESS_ALL_FINISHED;
    ProgressInfo info = { .progress = progress, .errorCode = status.value_or(E_ERROR) };
    if (status) {
        CallProgress(request, info, data);
    }
    std::lock_guard<std::mutex> lock(mutex_);
    if (!IsCurrentLocked(request)) {
        return;
    }
    request->state = State::FINISHING;
    if (request->progressIndicator == ProgressIndicator::DEFAULT) {
        request->updates.push(progress);
    }
    ScheduleProgressLocked(request);
}

void UdmfAsyncClient::FinishTask(const RequestPtr &request)
{
#ifndef IOS_PLATFORM
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (!IsCurrentLocked(request)) {
            return;
        }
        --request->activeTasks;
        if (request->activeTasks != 0 || request->state != State::FINISHING) {
            return;
        }
        request->state = State::CLEARING;
        if (request->getDataTask != ExecutorPool::INVALID_TASK_ID) {
            executor_->Remove(request->getDataTask);
        }
    }
    auto serviceClient = UdmfServiceClient::GetInstance();
    if (serviceClient != nullptr) {
        serviceClient->ClearAsynProcessByKey(request->query.key);
    }
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = requests_.find(request->query.key);
    if (it == requests_.end()) {
        return;
    }
    if (it->second == request) {
        requests_.erase(it);
    } else if (it->second->state == State::QUEUED) {
        StartLocked(it->second);
    }
#endif
}

void UdmfAsyncClient::PushTaskToExecutor(UdmfTask task)
{
#ifndef IOS_PLATFORM
    std::lock_guard<std::mutex> lock(mutex_);
    if (executor_ != nullptr) {
        executor_->Execute(std::move(task));
    }
#endif
}

} // namespace OHOS::UDMF
