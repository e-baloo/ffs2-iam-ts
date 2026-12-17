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

import type { OperatorSessionAuditEventFactoryPort } from '../../../application/ports/OperatorSessionAuditEventFactoryPort';
import type { UuidV7Port } from '../../../application/ports/UuidV7Port';
import { createCatalogAuditEvent } from './CatalogAuditEventFactorySupport';

const PLATFORM_SCOPE = Object.freeze({ kind: 'platform' as const });

type Context = Parameters<OperatorSessionAuditEventFactoryPort['operatorSessionCreated']>[0]['context'];

/** Maps global operator-session lifecycle outcomes to platform-scoped events without session IDs or credentials. */
export class CatalogOperatorSessionAuditEventFactoryAdapter implements OperatorSessionAuditEventFactoryPort {
    constructor(private readonly uuidV7: UuidV7Port) {}

    operatorSessionCreated(input: Parameters<OperatorSessionAuditEventFactoryPort['operatorSessionCreated']>[0]) {
        return this.event('session.operator.created', 'completed', input.occurredAtMs, input.context, input.userId, {
            kind: 'platform-operator',
            id: input.userId,
        });
    }

    operatorSessionCreationDenied(
        input: Parameters<OperatorSessionAuditEventFactoryPort['operatorSessionCreationDenied']>[0]
    ) {
        return this.event(
            'session.operator.creation_denied',
            input.reasonCode,
            input.occurredAtMs,
            input.context,
            input.userId,
            input.userId === undefined ? undefined : { kind: 'user', id: input.userId }
        );
    }

    operatorSessionRevoked(input: Parameters<OperatorSessionAuditEventFactoryPort['operatorSessionRevoked']>[0]) {
        return this.event(
            'session.operator.revoked',
            'completed',
            input.occurredAtMs,
            input.context,
            input.userId,
            input.context.actor
        );
    }

    operatorSessionLoggedOut(input: Parameters<OperatorSessionAuditEventFactoryPort['operatorSessionLoggedOut']>[0]) {
        return this.event('session.operator.logout', 'completed', input.occurredAtMs, input.context, input.userId, {
            kind: 'platform-operator',
            id: input.userId,
        });
    }

    operatorSessionLogoutDenied(
        input: Parameters<OperatorSessionAuditEventFactoryPort['operatorSessionLogoutDenied']>[0]
    ) {
        return this.event(
            'session.operator.logout_denied',
            input.reasonCode,
            input.occurredAtMs,
            input.context,
            input.userId,
            input.userId === undefined ? undefined : { kind: 'user', id: input.userId }
        );
    }

    operatorRefreshCredentialReplayDetected(
        input: Parameters<OperatorSessionAuditEventFactoryPort['operatorRefreshCredentialReplayDetected']>[0]
    ) {
        return this.event(
            'session.operator.refresh_replay_detected',
            'refresh-credential-reuse',
            input.occurredAtMs,
            input.context,
            input.userId,
            input.context.actor
        );
    }

    private event(
        action: string,
        reasonCode: string,
        occurredAtMs: number,
        context: Context,
        userId: string | undefined,
        actor: Context['actor']
    ) {
        return createCatalogAuditEvent(this.uuidV7, {
            occurredAtMs,
            action,
            reasonCode,
            origin: context.origin,
            ...(actor === undefined ? {} : { actor }),
            ...(userId === undefined ? {} : { subject: { type: 'operator-session', id: userId } }),
            scope: PLATFORM_SCOPE,
            ...(context.correlationId === undefined ? {} : { correlationId: context.correlationId }),
            ...(context.coordinationId === undefined ? {} : { coordinationId: context.coordinationId }),
        });
    }
}
