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

import type { CreateCustomerSelectionContextResult } from '../customer-selection/CreateCustomerSelectionContextService';
import type { CreateCustomerSelectionContextService } from '../customer-selection/CreateCustomerSelectionContextService';
import type { CustomerSelectionAuditContext } from '../ports/CustomerSelectionAuditEventFactoryPort';
import type { CompleteKeycloakHumanLoginCallbackCommand } from './CompleteKeycloakHumanLoginCallbackService';
import type { CompleteKeycloakHumanLoginCallbackService } from './CompleteKeycloakHumanLoginCallbackService';

export interface CompleteKeycloakHumanLoginFlowCommand {
    readonly callback: CompleteKeycloakHumanLoginCallbackCommand;
    /** Supplied by trusted ingress/application composition, never from request data. */
    readonly auditContext: CustomerSelectionAuditContext;
}

/**
 * Composes the one-use OIDC callback with initial customer-selection context
 * creation. It deliberately stops before customer confirmation, session
 * creation, IAM access-token issuance, or HTTP cookie handling.
 */
export class CompleteKeycloakHumanLoginFlowService {
    constructor(
        private readonly callback: Pick<CompleteKeycloakHumanLoginCallbackService, 'execute'>,
        private readonly selectionContexts: Pick<CreateCustomerSelectionContextService, 'execute'>
    ) {}

    async execute(command: CompleteKeycloakHumanLoginFlowCommand): Promise<CreateCustomerSelectionContextResult> {
        const completedLogin = await this.callback.execute(command.callback);

        return this.selectionContexts.execute({
            login: completedLogin,
            auditContext: command.auditContext,
        });
    }
}
