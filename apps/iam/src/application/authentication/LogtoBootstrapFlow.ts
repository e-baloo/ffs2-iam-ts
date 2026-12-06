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

import type { CompleteLogtoAuthorizationCallbackCommand, CompleteLogtoAuthorizationCallbackService } from './CompleteLogtoAuthorizationCallbackService';
import { LogtoBootstrapFlowUnavailableError, type LogtoBootstrapFlowPort } from './LogtoBootstrapFlowPort';
import type { StartLogtoAuthorizationService } from './StartLogtoAuthorizationService';

/** Couples the two bootstrap use cases while allowing the flow to remain disabled until configured. */
export class LogtoBootstrapFlow implements LogtoBootstrapFlowPort {
    constructor(
        private readonly startService?: StartLogtoAuthorizationService,
        private readonly callbackService?: CompleteLogtoAuthorizationCallbackService
    ) {}

    startAuthorization() {
        if (this.startService === undefined) {
            throw new LogtoBootstrapFlowUnavailableError();
        }

        return this.startService.execute();
    }

    completeCallback(command: CompleteLogtoAuthorizationCallbackCommand): Promise<void> {
        if (this.callbackService === undefined) {
            throw new LogtoBootstrapFlowUnavailableError();
        }

        return this.callbackService.execute(command);
    }
}
