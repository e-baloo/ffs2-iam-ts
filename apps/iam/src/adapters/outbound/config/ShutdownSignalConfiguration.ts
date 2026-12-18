/*
 * Copyright (c) 2026 FFS2 IP SAS. All rights reserved.
 * Proprietary and confidential.
 * Licensed under the FFS2 Commercial License.
 *
 * Use, reproduction, modification, distribution, or disclosure of this
 * source code, in whole or in part, is prohibited except under a valid
 * written commercial agreement with FFS2 IP SAS.
 *
 * See LICENSE.md for the full license terms.
 */

import { ShutdownSignal } from '@nestjs/common';

const RUNTIME_CONFIGURATION_FILE = 'IAM_CUSTOMER_ACCESS_TOKEN_RUNTIME_CONFIGURATION_FILE';

/**
 * The signals that start a graceful shutdown. With the access-token runtime configuration active, `SIGHUP` is the
 * reload signal handled by `CustomerAccessTokenRuntimeConfigurationSignalHandler`; if the framework also treated it
 * as a shutdown signal, every reload would stop the process after reloading.
 */
export const selectShutdownSignals = (environment: NodeJS.ProcessEnv): ShutdownSignal[] => {
    const signals = Object.values(ShutdownSignal);

    return environment[RUNTIME_CONFIGURATION_FILE] === undefined
        ? signals
        : signals.filter(signal => signal !== ShutdownSignal.SIGHUP);
};
