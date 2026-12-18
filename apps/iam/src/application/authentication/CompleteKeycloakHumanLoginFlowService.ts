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

import type { CreateCustomerSelectionContextService } from '../customer-selection/CreateCustomerSelectionContextService';
import type { ConfirmCustomerSelectionResult } from '../customer-selection/ConfirmCustomerSelectionService';
import type { ConfirmCustomerSelectionService } from '../customer-selection/ConfirmCustomerSelectionService';
import type { CustomerSelectionOption } from '../ports/CustomerSelectionRepositoryPort';
import type { CustomerSelectionAuditContext } from '../ports/CustomerSelectionAuditEventFactoryPort';
import type { NumberedPage } from '../ports/OrganizationDirectoryPort';
import type { CompleteKeycloakHumanLoginCallbackCommand } from './CompleteKeycloakHumanLoginCallbackService';
import type { CompleteKeycloakHumanLoginCallbackService } from './CompleteKeycloakHumanLoginCallbackService';

export type CompleteKeycloakHumanLoginFlowCommand = {
    readonly callback: CompleteKeycloakHumanLoginCallbackCommand;
    /** Supplied by trusted ingress/application composition, never from request data. */
    readonly auditContext: CustomerSelectionAuditContext;
};

export type CompleteKeycloakHumanLoginFlowResult =
    | Extract<ConfirmCustomerSelectionResult, { readonly status: 'confirmed' }>
    | Extract<ConfirmCustomerSelectionResult, { readonly status: 'denied' }>
    | Readonly<{
          status: 'selection-required';
          options: NumberedPage<CustomerSelectionOption>;
          /** Opaque values for trusted HTTP cookie handling; never put in response bodies or logs. */
          ticket: string;
          browserBindingToken: string;
          expiresAtMs: number;
      }>
    | Readonly<{
          status: 'denied';
          reasonCode:
              | 'no-eligible-customer'
              | 'invalid-command'
              | 'user-unavailable'
              | 'security-epoch-changed'
              | 'authentication-proof-stale';
          auditPersisted: boolean;
      }>;

/**
 * Composes the one-use OIDC callback, initial selection context, and automatic
 * confirmation. A single eligible customer reaches a committed session/JWT;
 * multiple customers retain the pending context and return refreshed choices.
 * This remains an internal service with no HTTP cookie handling.
 */
export class CompleteKeycloakHumanLoginFlowService {
    constructor(
        private readonly callback: Pick<CompleteKeycloakHumanLoginCallbackService, 'execute'>,
        private readonly selectionContexts: Pick<CreateCustomerSelectionContextService, 'execute'>,
        private readonly customerConfirmation: Pick<ConfirmCustomerSelectionService, 'execute'>
    ) {}

    async execute(command: CompleteKeycloakHumanLoginFlowCommand): Promise<CompleteKeycloakHumanLoginFlowResult> {
        const completedLogin = await this.callback.execute({ ...command.callback, auditContext: command.auditContext });
        const context = this.selectionContexts.execute({
            login: completedLogin,
            auditContext: command.auditContext,
        });

        if (context.status === 'denied') {
            return context;
        }

        const confirmation = await this.customerConfirmation.execute({
            ticket: context.ticket,
            browserBindingToken: context.browserBindingToken,
            auditContext: command.auditContext,
        });

        if (confirmation.status !== 'selection-required') {
            return confirmation;
        }

        return Object.freeze({
            ...confirmation,
            ticket: context.ticket,
            browserBindingToken: context.browserBindingToken,
            expiresAtMs: context.expiresAtMs,
        });
    }
}
