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

#include "ohos.userIAM.pinAuth.pinAuth.impl.hpp"

#include <cinttypes>
#include <string>
#include <utility>

#include "taihe/runtime.hpp"

using namespace taihe;
namespace pinAuth = ohos::userIAM::pinAuth::pinAuth;

void SetPinValidityPeriod(int64_t validityPeriod, ::taihe::optional_view<int32_t> userId)
{
    return;
}

optional<int64_t> GetPinValidityPeriod(::taihe::optional_view<int32_t> userId)
{
    return {};
}

void ClearPinValidityPeriod(::taihe::optional_view<int32_t> userId)
{
    return;
}

void SetPinDeletionDisabledState(bool isDisabled, ::taihe::optional_view<int32_t> userId)
{
    return;
}

optional<bool> GetPinDeletionDisabledState(::taihe::optional_view<int32_t> userId)
{
    return {};
}

void ClearPinDeletionDisabledState(::taihe::optional_view<int32_t> userId)
{
    return;
}

void SetPinComplexityPolicy(const pinAuth::PinComplexityPolicy &policy, ::taihe::optional_view<int32_t> userId)
{
    return;
}

optional<pinAuth::PinComplexityPolicy> GetPinComplexityPolicy(::taihe::optional_view<int32_t> userId)
{
    return {};
}

void ClearPinComplexityPolicy(::taihe::optional_view<int32_t> userId)
{
    return;
}

void SetPinHistoryCheckRange(int32_t historyRange, ::taihe::optional_view<int32_t> userId)
{
    return;
}

optional<int32_t> GetPinHistoryCheckRange(::taihe::optional_view<int32_t> userId)
{
    return {};
}

void ClearPinHistoryCheckRange(::taihe::optional_view<int32_t> userId)
{
    return;
}

TH_EXPORT_CPP_API_setPinValidityPeriod(SetPinValidityPeriod);
TH_EXPORT_CPP_API_getPinValidityPeriod(GetPinValidityPeriod);
TH_EXPORT_CPP_API_clearPinValidityPeriod(ClearPinValidityPeriod);
TH_EXPORT_CPP_API_setPinDeletionDisabledState(SetPinDeletionDisabledState);
TH_EXPORT_CPP_API_getPinDeletionDisabledState(GetPinDeletionDisabledState);
TH_EXPORT_CPP_API_clearPinDeletionDisabledState(ClearPinDeletionDisabledState);
TH_EXPORT_CPP_API_setPinComplexityPolicy(SetPinComplexityPolicy);
TH_EXPORT_CPP_API_getPinComplexityPolicy(GetPinComplexityPolicy);
TH_EXPORT_CPP_API_clearPinComplexityPolicy(ClearPinComplexityPolicy);
TH_EXPORT_CPP_API_setPinHistoryCheckRange(SetPinHistoryCheckRange);
TH_EXPORT_CPP_API_getPinHistoryCheckRange(GetPinHistoryCheckRange);
TH_EXPORT_CPP_API_clearPinHistoryCheckRange(ClearPinHistoryCheckRange);
