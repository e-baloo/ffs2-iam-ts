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
    CompleteKeycloakHumanLoginFlowCommand,
    CompleteKeycloakHumanLoginFlowResult,
} from './CompleteKeycloakHumanLoginFlowService';
import type { StartedKeycloakAuthorization } from './StartKeycloakAuthorizationService';

/** Internal composition port; returned opaque credentials still require trusted cookie transport. */
export interface KeycloakHumanLoginFlowPort {
    startAuthorization(): StartedKeycloakAuthorization;
    completeLogin(command: CompleteKeycloakHumanLoginFlowCommand): Promise<CompleteKeycloakHumanLoginFlowResult>;
}
