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

import type {
    CompleteLogtoAuthorizationCallbackCommand,
} from './CompleteLogtoAuthorizationCallbackService';
import type { StartedLogtoAuthorization } from './StartLogtoAuthorizationService';

export class LogtoBootstrapFlowUnavailableError extends Error {
    constructor() {
        super('The local Logto bootstrap flow is not configured.');
        this.name = 'LogtoBootstrapFlowUnavailableError';
    }
}

/** Narrow inbound application port for the local bootstrap-only browser flow. */
export interface LogtoBootstrapFlowPort {
    startAuthorization(): StartedLogtoAuthorization;
    completeCallback(command: CompleteLogtoAuthorizationCallbackCommand): Promise<void>;
}
