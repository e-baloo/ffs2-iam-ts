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

import type { MachinePrincipalAuditContext } from '../ports/MachinePrincipalAuditEventFactoryPort';
import { isAuditOrigin } from '../ports/AuditEventCatalog';

export const validateMachinePrincipalAuditContext = (context: MachinePrincipalAuditContext): void => {
    if (
        !isAuditOrigin(context.origin) ||
        (context.actor !== undefined && (context.actor.kind.length === 0 || context.actor.id.length === 0)) ||
        (context.correlationId !== undefined && context.correlationId.length === 0)
    ) {
        throw new TypeError('Machine principal audit context is invalid.');
    }
};

export const isValidMachineClientIdentity = (issuer: string, clientIdentifier: string): boolean =>
    isExactNonEmptyValue(issuer) && isExactNonEmptyValue(clientIdentifier);

const isExactNonEmptyValue = (value: string): boolean =>
    value.length > 0 && value.trim().length > 0 && !value.includes('\0');
