/*
 * Copyright (c) 2022 Huawei Device Co., Ltd.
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

/**
 * @file pinauth_register.h
 *
 * @brief APIs for managing input dialog boxes.
 * @since 3.1
 * @version 3.2
 */

#ifndef PINAUTH_REGISTER_H
#define PINAUTH_REGISTER_H

#include <optional>

#include "i_inputer.h"
#include "pinauth_callback.h"
#include "pinauth_defines.h"

namespace OHOS {
namespace UserIam {
namespace PinAuth {
class PinAuthRegister {
public:
    /**
     * @brief Get PinAuthRegister instance.
     *
     * @return PinAuthRegister's instance.
     */
    static PinAuthRegister &GetInstance();

    /**
     * @brief Deconstructor.
     */
    virtual ~PinAuthRegister() = default;

    /*
     * @brief Register inputer that used to obtain pin data.
     *
     * @param inputer Used to obtain pin data.
     * @return Is it successful.
     */
    virtual bool RegisterInputer(std::shared_ptr<IInputer> inputer) = 0;

    /*
     * @brief UnRegister inputer that used to obtain pin data.
     */
    virtual void UnRegisterInputer() = 0;

    /**
     * @brief Register a listener for pin authentication cumulative fail count.
     *        After registration, the callback is invoked immediately with the current fail count.
     *        Note that you need to listen useriam process status, and if the process is restarted
     *        abnormally, need to re-register the listener.
     *
     * @param listener Callback used to receive the fail count changes.
     * @return Return register result(0:success; other:failed).
     */
    virtual int32_t RegisterAuthFailureCountListener(
        const std::shared_ptr<AuthFailureCountListener> &listener) = 0;

    /**
     * @brief Unregister a specific pin authentication fail count listener.
     *
     * @param listener The callback to unregister.
     * @return Return unregister result(0:success; other:failed).
     */
    virtual int32_t UnregisterAuthFailureCountListener(
        const std::shared_ptr<AuthFailureCountListener> &listener) = 0;

    /**
     * @brief Set the range of historical pins to check when pin is changed.
     *
     * @param userId User id. If the value is std::nullopt, the policy is a global configuration;
     *        otherwise, it is a user-specific configuration for the specified user, and the value must be
     *        greater than 0 (0 is not allowed). The user-specific configuration takes precedence over the
     *        global one.
     * @param historyRange The number of recent historical pins to check.
     *        The value ranges from 1 to 5.
     * @return pinAuthResult.
     */
    virtual int32_t SetPinHistoryCheckRange(std::optional<int32_t> userId, int32_t historyRange) = 0;

    /*
     * @brief Get the range of historical pins to check when pin is changed.
     *
     * @param userId User id. If the value is std::nullopt, the global configuration is returned;
     *        otherwise, the user-specific configuration of the specified user is returned, and the value
     *        must be greater than 0 (0 is not allowed).
     * @param historyRange Output for the number of historical pins to check.
     * @return pinAuthResult.
     */
    virtual int32_t GetPinHistoryCheckRange(std::optional<int32_t> userId, int32_t &historyRange) = 0;

    /*
     * @brief Clears the history pin check range policy. After the policy is cleared,
     *        the user can reuse any historical pin when changing the PIN.
     *
     * @param userId User id. If the value is std::nullopt, the global configuration is cleared;
     *        otherwise, the user-specific configuration of the specified user is cleared, and the value
     *        must be greater than 0 (0 is not allowed). After the user-specific configuration is cleared,
     *        the global configuration (if any) applies.
     */
    virtual void ClearPinHistoryCheckRange(std::optional<int32_t> userId) = 0;
};
} // namespace PinAuth
} // namespace UserIam
} // namespace OHOS

#endif // PINAUTH_REGISTER_H
