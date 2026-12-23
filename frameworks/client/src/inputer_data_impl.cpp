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

#include "inputer_data_impl.h"

#include <cstddef>
#include <limits>
#include <regex>
#include <vector>

#include "crypt_algid.h"
#include "crypt_eal_md.h"
#include "crypt_errno.h"

#include "securec.h"

#include "iam_logger.h"
#include "iam_ptr.h"
#include "scrypt.h"
#include "settings_data_manager.h"
#ifdef CUSTOMIZATION_ENTERPRISE_DEVICE_MANAGEMENT_ENABLE
#include "security_manager_proxy.h"
#endif

#define LOG_TAG "PIN_AUTH_SDK"

namespace OHOS {
namespace UserIam {
namespace PinAuth {
namespace {
constexpr uint32_t PIN_LEN_FOUR = 4;
constexpr uint32_t PIN_LEN_SIX = 6;
constexpr uint32_t PIN_LEN_NINE = 9;
constexpr uint32_t SPECIFY_PIN_COMPLEXITY = 10002;
constexpr uint32_t PIN_QUESTION_MIN_LEN = 2;
}

InputerDataImpl::InputerDataImpl(const InputerGetDataParam &param)
    : mode_(param.mode), algoParameters_(param.algoParameters),
      inputerSetData_(param.inputerSetData), complexityReg_(param.complexityReg), userId_(param.userId),
      authIntent_(param.authIntent)
{
}

void InputerDataImpl::GetRecoveryKeyData(
    const std::vector<uint8_t> &dataIn, std::vector<std::vector<uint8_t>> &dataOuts, int32_t &errorCode)
{
    IAM_LOGI("start algoParameters size: %{public}zu", algoParameters_.size());
    for (const auto &algoParam : algoParameters_) {
        if (algoParam.algoVersion != RECOVERY_KEY_ALGO_VERSION_V0) {
            IAM_LOGE("unsupport, algoVersion: %{public}u", algoParam.algoVersion);
            errorCode = UserAuth::GENERAL_ERROR;
            dataOuts.clear();
            return;
        }
        std::vector<uint8_t> dataOut;
        if (!GetSha256(dataIn, dataOut)) {
            IAM_LOGE("recovery key data sha256 failed");
            errorCode = UserAuth::GENERAL_ERROR;
            dataOuts.clear();
            return;
        }
        IAM_LOGI("recovery key data sha256 succeeded");
        dataOuts.push_back(std::move(dataOut));
    }
    errorCode = UserAuth::SUCCESS;
}

bool InputerDataImpl::ComputeScryptData(const AlgoParameter &algoParam, const std::vector<uint8_t> &dataIn,
    int32_t authSubType, std::vector<uint8_t> &dataOut)
{
    auto scryptPointer = Common::MakeUnique<Scrypt>(algoParam.algoParameter);
    if (scryptPointer == nullptr) {
        IAM_LOGE("scryptPointer is nullptr");
        return false;
    }
    if (authSubType == UserAuth::PIN_PATTERN) {
        std::vector<uint8_t> patternDataIn(dataIn);
        for (uint8_t &data : patternDataIn) {
            data += 1;
        }
        scryptPointer->GetScrypt(patternDataIn, algoParam.algoVersion).swap(dataOut);
        (void)memset_s(patternDataIn.data(), patternDataIn.size(), 0, patternDataIn.size());
    } else {
        scryptPointer->GetScrypt(dataIn, algoParam.algoVersion).swap(dataOut);
    }
    if (dataOut.empty()) {
        IAM_LOGE("get scrypt fail");
        return false;
    }
    if ((algoParam.algoVersion > PIN_ALGO_VERSION_V1) && (mode_ == GET_DATA_MODE_ALL_IN_ONE_PIN_ENROLL) &&
        (!GetSha256(dataIn, dataOut))) {
        IAM_LOGE("get sha256 fail");
        if (!dataOut.empty()) {
            (void)memset_s(dataOut.data(), dataOut.size(), 0, dataOut.size());
        }
        dataOut.clear();
        return false;
    }
    return true;
}

void InputerDataImpl::GetPinData(
    int32_t authSubType, const std::vector<uint8_t> &dataIn,
    std::vector<std::vector<uint8_t>> &dataOuts, int32_t &errorCode)
{
    IAM_LOGI("start authSubType: %{public}d", authSubType);
    errorCode = CheckPinComplexity(authSubType, dataIn);
    if (errorCode != UserAuth::SUCCESS && mode_ == GET_DATA_MODE_ALL_IN_ONE_PIN_ENROLL) {
        IAM_LOGE("CheckPinComplexity enroll failed");
        return;
    }
    for (const auto &algoParam : algoParameters_) {
        std::vector<uint8_t> dataOut;
        if (!ComputeScryptData(algoParam, dataIn, authSubType, dataOut)) {
            errorCode = UserAuth::GENERAL_ERROR;
            dataOuts.clear();
            return;
        }
        dataOuts.push_back(std::move(dataOut));
    }
}

void InputerDataImpl::GetPrivatePinData(int32_t authSubType, const std::vector<uint8_t> &dataIn,
    std::vector<std::vector<uint8_t>> &dataOuts, int32_t &errorCode)
{
    IAM_LOGI("start authSubType: %{public}d", authSubType);
    if (mode_ == GET_DATA_MODE_ALL_IN_ONE_PRIVATE_PIN_ENROLL) {
        if (authSubType == UserAuth::PIN_PATTERN || authSubType == UserAuth::PIN_FOUR) {
            IAM_LOGE("unsupport type");
            return;
        }
        if (authSubType == UserAuth::PIN_QUESTION) {
            if (dataIn.size() < PIN_QUESTION_MIN_LEN) {
                IAM_LOGE("check question size fail:%{public}zu", dataIn.size());
                return;
            }
        } else {
            if (dataIn.size() < PIN_LEN_SIX) {
                IAM_LOGE("check size fail:%{public}zu", dataIn.size());
                return;
            }
        }
    }
    for (const auto &algoParam : algoParameters_) {
        auto scryptPointer = Common::MakeUnique<Scrypt>(algoParam.algoParameter);
        if (scryptPointer == nullptr) {
            IAM_LOGE("scryptPointer is nullptr");
            errorCode = UserAuth::GENERAL_ERROR;
            dataOuts.clear();
            continue;
        }
        std::vector<uint8_t> dataOut;
        scryptPointer->GetScrypt(dataIn, algoParam.algoVersion).swap(dataOut);
        if (dataOut.empty()) {
            IAM_LOGE("get scrypt fail");
            errorCode = UserAuth::GENERAL_ERROR;
            dataOuts.clear();
            continue;
        }
        dataOuts.push_back(std::move(dataOut));
    }
    errorCode = UserAuth::SUCCESS;
}

void InputerDataImpl::OnSetData(int32_t authSubType, std::vector<uint8_t> data)
{
    IAM_LOGI("start userId:%{public}d, data size:%{public}zu, complexityReg size:%{public}zu",
        userId_, data.size(), complexityReg_.size());
    if (algoParameters_.empty()) {
        IAM_LOGE("algoParameters is empty");
        if (!data.empty()) {
            (void)memset_s(data.data(), data.size(), 0, data.size());
        }
        return;
    }
    std::vector<std::vector<uint8_t>> dataOuts;
    int32_t errorCode = UserAuth::GENERAL_ERROR;
    switch (mode_) {
        case GET_DATA_MODE_ALL_IN_ONE_RECOVERY_KEY_ENROLL:
        case GET_DATA_MODE_ALL_IN_ONE_RECOVERY_KEY_AUTH:
            GetRecoveryKeyData(data, dataOuts, errorCode);
            break;
        case GET_DATA_MODE_ALL_IN_ONE_PRIVATE_PIN_ENROLL:
        case GET_DATA_MODE_ALL_IN_ONE_PRIVATE_PIN_AUTH:
            GetPrivatePinData(authSubType, data, dataOuts, errorCode);
            break;
        default:
            GetPinData(authSubType, data, dataOuts, errorCode);
            break;
    }
    uint32_t pinLength = data.size();
    OnSetDataInner(authSubType, dataOuts, pinLength, errorCode);
    for (auto &dataOut : dataOuts) {
        if (!dataOut.empty()) {
            (void)memset_s(dataOut.data(), dataOut.size(), 0, dataOut.size());
        }
    }
    if (!data.empty()) {
        (void)memset_s(data.data(), data.size(), 0, data.size());
    }
}

bool InputerDataImpl::GetSha256(const std::vector<uint8_t> &data, std::vector<uint8_t> &out)
{
    uint32_t sha256Len = CRYPT_EAL_MdGetDigestSize(CRYPT_MD_SHA256);
    size_t oldSize = out.size();
    if (sha256Len > std::numeric_limits<size_t>::max() - oldSize) {
        IAM_LOGE("out size overflow, oldSize:%{public}zu, sha256Len:%{public}u", oldSize, sha256Len);
        return false;
    }
    out.resize(oldSize + sha256Len, 0);
    if (CRYPT_EAL_Md(CRYPT_MD_SHA256, data.data(), data.size(), out.data() + oldSize, &sha256Len) != CRYPT_SUCCESS) {
        IAM_LOGE("get sha256 fail");
        out.resize(oldSize);
        return false;
    }
    return true;
}

void InputerDataImpl::OnSetDataInner(int32_t authSubType, std::vector<std::vector<uint8_t>> &setDatas,
    uint32_t pinLength, int32_t errorCode)
{
    if (inputerSetData_ == nullptr) {
        IAM_LOGE("inputerSetData is nullptr");
        return;
    }
    inputerSetData_->OnSetData(authSubType, setDatas, pinLength, errorCode);
}

bool InputerDataImpl::CheckPinSizeBySubType(int32_t authSubType, size_t size)
{
    if (mode_ != GET_DATA_MODE_ALL_IN_ONE_PIN_ENROLL) {
        return true;
    }
    if (size < PIN_LEN_FOUR) {
        return false;
    }
    switch (authSubType) {
        case UserAuth::PIN_FOUR:
            return (size == PIN_LEN_FOUR);
        case UserAuth::PIN_PATTERN:
            return (size >= PIN_LEN_FOUR && size <= PIN_LEN_NINE);
        default:
            return (size >= PIN_LEN_SIX);
    }
}

int32_t InputerDataImpl::CheckPinComplexity(int32_t authSubType, const std::vector<uint8_t> &data)
{
    if (data.empty()) {
        IAM_LOGE("get empty data");
        return UserAuth::COMPLEXITY_CHECK_FAILED;
    }
    if (!CheckPinSizeBySubType(authSubType, data.size())) {
        IAM_LOGE("check data size failed");
        return UserAuth::COMPLEXITY_CHECK_FAILED;
    }
    std::vector<uint8_t> input = data;
    input.emplace_back('\0');
    if (!CheckEdmPinComplexity(authSubType, input)) {
        IAM_LOGE("CheckEdmPinComplexity failed");
        (void)memset_s(input.data(), input.size(), 0, input.size());
        return UserAuth::COMPLEXITY_CHECK_FAILED;
    }
    if (!CheckSpecialPinComplexity(input, authSubType)) {
        IAM_LOGE("CheckSpecialPinComplexity failed");
        (void)memset_s(input.data(), input.size(), 0, input.size());
        return UserAuth::COMPLEXITY_CHECK_FAILED;
    }
    (void)memset_s(input.data(), input.size(), 0, input.size());
    return UserAuth::SUCCESS;
}

bool InputerDataImpl::CheckSpecialPinComplexity(std::vector<uint8_t> &input, int32_t authSubType)
{
    IAM_LOGI("start");
    if (mode_ != GET_DATA_MODE_ALL_IN_ONE_PIN_ENROLL &&
        !(mode_ == GET_DATA_MODE_ALL_IN_ONE_PIN_AUTH && authIntent_ == SPECIFY_PIN_COMPLEXITY)) {
        return true;
    }
    if (complexityReg_.empty()) {
        IAM_LOGI("complexityReg is empty");
        return true;
    }
    const std::string key = "payment_security_level";
    int32_t isCheckPinComplexity = 0;
    if (!SettingsDataManager::GetIntValue(userId_, key, isCheckPinComplexity)) {
        IAM_LOGI("no exist isCheckPinComplexity");
        return true;
    }
    if (isCheckPinComplexity == 0) {
        IAM_LOGI("no need check special pin complexity");
        return true;
    }
    if (authSubType == UserAuth::PIN_FOUR || authSubType == UserAuth::PIN_PATTERN) {
        IAM_LOGE("authSubType is PIN_FOUR or PIN_PATTERN");
        return false;
    }
    return CheckPinComplexityByReg(input, complexityReg_);
}

bool InputerDataImpl::CheckEdmPinComplexity(int32_t authSubType, std::vector<uint8_t> &input)
{
    IAM_LOGI("start");
    if (mode_ != GET_DATA_MODE_ALL_IN_ONE_PIN_ENROLL) {
        return true;
    }
#ifdef CUSTOMIZATION_ENTERPRISE_DEVICE_MANAGEMENT_ENABLE
    EDM::PasswordPolicy policy;
    int32_t ret = EDM::SecurityManagerProxy::GetSecurityManagerProxy()->GetPasswordPolicy(policy);
    if (ret != ERR_OK || policy.complexityReg.empty()) {
        IAM_LOGE("GetPasswordPolicy failed, check other policy");
        return true;
    }
    if (authSubType != UserAuth::PIN_MIXED) {
        IAM_LOGE("GetPasswordPolicy success, authSubType can only be PIN_MIXED");
        return false;
    }
    return CheckPinComplexityByReg(input, policy.complexityReg);
#else
    IAM_LOGI("This device not support edm");
#endif
    return true;
}

bool InputerDataImpl::CheckPinComplexityByReg(std::vector<uint8_t> &input, const std::string &complexityReg)
{
    try {
        std::regex regex(complexityReg);
        bool checkRet = std::regex_match(reinterpret_cast<char*>(input.data()), regex);
        if (!checkRet) {
            IAM_LOGE("PIN_MIXED does not pass complexity check");
            return false;
        }
    } catch (const std::regex_error &e) {
        IAM_LOGE("create regex failed");
        return false;
    }
    return true;
}
} // namespace PinAuth
} // namespace UserIam
} // namespace OHOS
