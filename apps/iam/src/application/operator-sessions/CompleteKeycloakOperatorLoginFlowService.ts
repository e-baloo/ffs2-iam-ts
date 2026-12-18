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
    CompleteKeycloakHumanLoginCallbackCommand,
    CompleteKeycloakHumanLoginCallbackService,
} from '../authentication/CompleteKeycloakHumanLoginCallbackService';
import type { StartedKeycloakAuthorization } from '../authentication/StartKeycloakAuthorizationService';
import type { CreateOperatorSessionResult, CreateOperatorSessionService } from './CreateOperatorSessionService';
import type { OperatorSessionAuditContext } from '../ports/OperatorSessionAuditEventFactoryPort';

export type CompleteKeycloakOperatorLoginFlowCommand = {
    readonly callback: CompleteKeycloakHumanLoginCallbackCommand;
    /** Supplied by trusted ingress/application composition, never from request data. */
    readonly auditContext: OperatorSessionAuditContext;
};

export type CompleteKeycloakOperatorLoginFlowResult = CreateOperatorSessionResult;

/** Internal composition port; returned opaque credentials still require trusted cookie transport. */
export type KeycloakOperatorLoginFlowPort = {
    startAuthorization(): StartedKeycloakAuthorization;
    completeLogin(command: CompleteKeycloakOperatorLoginFlowCommand): Promise<CompleteKeycloakOperatorLoginFlowResult>;
};

/**
 * Composes the one-use OIDC callback of the dedicated operator connection with global operator session creation.
 * The callback proves who authenticated (single-use transaction, browser binding, code exchange, verified ID
 * token, strictly fresh proof, an existing active User that owns the issuer/subject mapping); the creator then
 * decides operator authority from the active platform-operator binding and audits the outcome. A caller that
 * is not an operator therefore gets an audited denial, never a customer selection or a customer session.
 * Callback failures propagate as `KeycloakHumanLoginCallbackError` so the transport answers one generic failure.
 */
export class CompleteKeycloakOperatorLoginFlowService {
    constructor(
        private readonly callback: Pick<CompleteKeycloakHumanLoginCallbackService, 'execute'>,
        private readonly sessions: Pick<CreateOperatorSessionService, 'execute'>
    ) {}

    async execute(command: CompleteKeycloakOperatorLoginFlowCommand): Promise<CompleteKeycloakOperatorLoginFlowResult> {
        const completedLogin = await this.callback.execute({ ...command.callback, auditContext: command.auditContext });

        return this.sessions.execute({
            userId: completedLogin.userId,
            verifiedAuthenticationEvidence: completedLogin.verifiedAuthenticationEvidence,
            authenticationConnectionId: completedLogin.connectionId,
            auditContext: command.auditContext,
        });
    }
}
