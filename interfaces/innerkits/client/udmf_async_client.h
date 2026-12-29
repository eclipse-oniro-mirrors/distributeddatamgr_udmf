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

#ifndef UDMF_ASYNC_CLIENT_H
#define UDMF_ASYNC_CLIENT_H

#include <atomic>
#include <chrono>
#include <map>
#include <mutex>
#include <optional>
#include <queue>
#include "async_task_params.h"

namespace OHOS::UDMF {
class UdmfExecutor;
class UdmfAsyncClient {
public:
    using UdmfTask = std::function<void()>;
    friend class UdmfCopyFile;
    static UdmfAsyncClient API_EXPORT &GetInstance();
    Status API_EXPORT StartAsyncDataRetrieval(const GetDataParams &params);
    Status API_EXPORT Cancel(std::string businessUdKey);
    Status CancelOnSingleTask();
    void PushTaskToExecutor(UdmfTask task);
private:
    UdmfAsyncClient();
    ~UdmfAsyncClient() = default;
    void Shutdown();
    UdmfAsyncClient(const UdmfAsyncClient &obj) = delete;
    UdmfAsyncClient &operator = (const UdmfAsyncClient &obj) = delete;

    // mutex_ protects scheduling and dialog updates. Workers and DFS also check cancellation outside it.
    enum class State { QUEUED, RUNNING, COPYING, NOTIFYING, FINISHING, CLEARING };
    struct Request final : GetDataParams {
        explicit Request(const GetDataParams &params) : GetDataParams(params) {}

        State state = State::QUEUED;
        size_t activeTasks = 0;
        std::atomic_bool canceled { false };
        UdmfTask cancelCopy;
        uint64_t getDataTask = 0;
        uint32_t retries = 0;
        bool resultClaimed = false;
        std::shared_ptr<UnifiedData> data = std::make_shared<UnifiedData>();

        std::string processKey;
        bool progressScheduled = false;
        std::queue<int32_t> updates;
        int32_t lastProgress = 0;
        std::chrono::steady_clock::time_point lastUpdate {};
    };
    using RequestPtr = std::shared_ptr<Request>;
    using WeakRequest = std::weak_ptr<Request>;

    bool IsCurrentLocked(const RequestPtr &request) const;
    void StartLocked(const RequestPtr &request);
    Status CancelLocked(const RequestPtr &request, std::unique_lock<std::mutex> &lock);
    bool BindCopyCancel(const RequestPtr &request, UdmfTask cancel);
    Status CancelSingle(const RequestPtr &expected);
    void ScheduleProgressLocked(const RequestPtr &request, bool setup = false);
    void ProgressTask(const RequestPtr &request, bool setup);
    void InvokeHapTask(const RequestPtr &request);
    void FinishTask(const RequestPtr &request);

    void GetDataTask(const WeakRequest &weak);
    void CheckSync(const RequestPtr &request);
    RequestPtr ClaimResult(const std::string &key, const WeakRequest &expected);
    void GetDataFromDB(const RequestPtr &request);
    void ProcessUnifiedData(const RequestPtr &request);
    void Complete(const RequestPtr &request, std::optional<Status> status = std::nullopt,
        std::shared_ptr<UnifiedData> data = nullptr);

    static Status WriteProgress(std::string &key, int32_t progress);
    void ReportProgress(const RequestPtr &request, int32_t progress);
    static void CallProgress(const RequestPtr &request, ProgressInfo progressInfo,
        const std::shared_ptr<UnifiedData> &data);

    std::map<std::string, RequestPtr> requests_ {};
    std::mutex mutex_;
#ifndef IOS_PLATFORM
    std::unique_ptr<UdmfExecutor> executor_;
#endif
};
} // namespace
#endif // UDMF_ASYNC_CLIENT_H
