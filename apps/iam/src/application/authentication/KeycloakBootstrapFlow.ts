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

import type { CompleteKeycloakAuthorizationCallbackCommand, CompleteKeycloakAuthorizationCallbackService } from './CompleteKeycloakAuthorizationCallbackService';
import { KeycloakBootstrapFlowUnavailableError, type KeycloakBootstrapFlowPort } from './KeycloakBootstrapFlowPort';
import type { StartKeycloakAuthorizationService } from './StartKeycloakAuthorizationService';

/** Couples the two bootstrap use cases while allowing the flow to remain disabled until configured. */
export class KeycloakBootstrapFlow implements KeycloakBootstrapFlowPort {
    constructor(
        private readonly startService?: StartKeycloakAuthorizationService,
        private readonly callbackService?: CompleteKeycloakAuthorizationCallbackService
    ) {}

    startAuthorization() {
        if (this.startService === undefined) {
            throw new KeycloakBootstrapFlowUnavailableError();
        }

        return this.startService.execute();
    }

    completeCallback(command: CompleteKeycloakAuthorizationCallbackCommand): Promise<void> {
        if (this.callbackService === undefined) {
            throw new KeycloakBootstrapFlowUnavailableError();
        }

        return this.callbackService.execute(command);
    }
}
