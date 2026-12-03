/*
 * Copyright (c) 2022-2024 Huawei Device Co., Ltd.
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

#include "inputer_get_data_proxy.h"

#include "iam_check.h"
#include "iam_logger.h"

#define LOG_TAG "PIN_AUTH_SA"

namespace OHOS {
namespace UserIam {
namespace PinAuth {
bool InputerGetDataProxy::WriteInputerGetDataParam(MessageParcel &data, const InputerGetDataParam &getDataParam)
{
    IF_FALSE_LOGE_AND_RETURN_VAL(data.WriteInt32(getDataParam.mode), false);
    IF_FALSE_LOGE_AND_RETURN_VAL(data.WriteInt32(getDataParam.authSubType), false);
    IF_FALSE_LOGE_AND_RETURN_VAL(data.WriteUint32(static_cast<uint32_t>(getDataParam.algoParameters.size())), false);
    for (const auto &algoParam : getDataParam.algoParameters) {
        IF_FALSE_LOGE_AND_RETURN_VAL(data.WriteUint32(algoParam.algoVersion), false);
        IF_FALSE_LOGE_AND_RETURN_VAL(data.WriteUInt8Vector(algoParam.algoParameter), false);
    }
    IF_FALSE_LOGE_AND_RETURN_VAL(data.WriteUInt8Vector(getDataParam.challenge), false);
    IF_FALSE_LOGE_AND_RETURN_VAL(data.WriteInt32(getDataParam.userId), false);
    IF_FALSE_LOGE_AND_RETURN_VAL(data.WriteString(getDataParam.complexityReg), false);
    IF_FALSE_LOGE_AND_RETURN_VAL(data.WriteInt32(getDataParam.authIntent), false);
    IF_FALSE_LOGE_AND_RETURN_VAL(data.WriteRemoteObject(getDataParam.inputerSetData->AsObject()), false);
    return true;
}

void InputerGetDataProxy::OnGetData(const InputerGetDataParam &getDataParam)
{
    IAM_LOGI("start");
    if (getDataParam.inputerSetData == nullptr) {
        IAM_LOGE("inputerSetData is nullptr");
        return;
    }
    MessageParcel data;
    MessageParcel reply;
    if (!data.WriteInterfaceToken(InputerGetDataProxy::GetDescriptor())) {
        IAM_LOGE("write descriptor fail");
        return;
    }
    if (!WriteInputerGetDataParam(data, getDataParam)) {
        IAM_LOGE("WriteInputerGetDataParam fail");
        return;
    }
    if (SendRequest(InputerGetDataInterfaceCode::ON_GET_DATA, data, reply)) {
        int32_t result = reply.ReadInt32();
        IAM_LOGI("result = %{public}d", result);
    }
}

bool InputerGetDataProxy::SendRequest(uint32_t code, MessageParcel &data, MessageParcel &reply)
{
    IAM_LOGI("code = %{public}u", code);
    sptr<IRemoteObject> remote = Remote();
    if (remote == nullptr) {
        IAM_LOGE("failed to get remote");
        return false;
    }
    MessageOption option(MessageOption::TF_SYNC);
    int32_t result = remote->SendRequest(code, data, reply, option);
    if (result != OHOS::NO_ERROR) {
        IAM_LOGE("failed to send request, result = %{public}d", result);
        return false;
    }
    return true;
}
} // namespace PinAuth
} // namespace UserIam
} // namespace OHOS
