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

#include "inputer_get_data_stub.h"

#include "iam_check.h"
#include "iam_logger.h"
#include "iam_common_defines.h"

#define LOG_TAG "PIN_AUTH_SDK"

namespace OHOS {
namespace UserIam {
namespace PinAuth {
int32_t InputerGetDataStub::OnRemoteRequest(uint32_t code, MessageParcel &data, MessageParcel &reply,
    MessageOption &option)
{
    IAM_LOGI("cmd = %{public}u, flags = %{public}d", code, option.GetFlags());
    if (InputerGetDataStub::GetDescriptor() != data.ReadInterfaceToken()) {
        IAM_LOGE("descriptor is not matched");
        return UserAuth::GENERAL_ERROR;
    }
    switch (code) {
        case InputerGetDataInterfaceCode::ON_GET_DATA:
            OnGetDataStub(data, reply);
            return UserAuth::SUCCESS;
        default:
            return IPCObjectStub::OnRemoteRequest(code, data, reply, option);
    }
}

bool InputerGetDataStub::ReadInputerGetDataParam(MessageParcel &data, InputerGetDataParam &getDataParam)
{
    int32_t mode;
    IF_FALSE_LOGE_AND_RETURN_VAL(data.ReadInt32(mode), false);
    getDataParam.mode = static_cast<GetDataMode>(mode);
    IF_FALSE_LOGE_AND_RETURN_VAL(data.ReadInt32(getDataParam.authSubType), false);
    uint32_t algoParametersSize = 0;
    IF_FALSE_LOGE_AND_RETURN_VAL(data.ReadUint32(algoParametersSize), false);
    getDataParam.algoParameters.clear();
    for (uint32_t i = 0; i < algoParametersSize; i++) {
        AlgoParameter algoParam;
        IF_FALSE_LOGE_AND_RETURN_VAL(data.ReadUint32(algoParam.algoVersion), false);
        IF_FALSE_LOGE_AND_RETURN_VAL(data.ReadUInt8Vector(&(algoParam.algoParameter)), false);
        getDataParam.algoParameters.push_back(algoParam);
    }
    IF_FALSE_LOGE_AND_RETURN_VAL(data.ReadUInt8Vector(&(getDataParam.challenge)), false);
    IF_FALSE_LOGE_AND_RETURN_VAL(data.ReadInt32(getDataParam.userId), false);
    IF_FALSE_LOGE_AND_RETURN_VAL(data.ReadString(getDataParam.complexityReg), false);
    IF_FALSE_LOGE_AND_RETURN_VAL(data.ReadInt32(getDataParam.authIntent), false);
    sptr<IRemoteObject> obj = data.ReadRemoteObject();
    IF_FALSE_LOGE_AND_RETURN_VAL(obj != nullptr, false);
    getDataParam.inputerSetData = iface_cast<InputerSetData>(obj);
    IF_FALSE_LOGE_AND_RETURN_VAL(getDataParam.inputerSetData != nullptr, false);
    return true;
}

void InputerGetDataStub::OnGetDataStub(MessageParcel &data, MessageParcel &reply)
{
    InputerGetDataParam getDataParam;
    if (!ReadInputerGetDataParam(data, getDataParam)) {
        IAM_LOGE("ReadInputerGetDataParam failed");
        return;
    }
    OnGetData(getDataParam);
}
} // namespace PinAuth
} // namespace UserIam
} // namespace OHOS
