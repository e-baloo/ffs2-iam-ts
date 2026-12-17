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

import { describe, expect, it, vi } from 'vitest';
import { KeycloakHumanLoginCallbackError } from '../authentication/CompleteKeycloakHumanLoginCallbackService';
import { CompleteKeycloakOperatorLoginFlowService } from './CompleteKeycloakOperatorLoginFlowService';

const evidence = Object.freeze({ issuer: 'https://keycloak.example.test/realms/operators' }) as never;
const callback = Object.freeze({
    state: 's',
    browserBindingToken: 'b',
    authorizationResponseIssuer: 'https://keycloak.example.test/realms/operators',
    code: 'c',
});

describe('CompleteKeycloakOperatorLoginFlowService', () => {
    it('creates the operator session from the completed callback with the operator connection id', async () => {
        const created = Object.freeze({ status: 'created', value: {} }) as never;
        const sessions = { execute: vi.fn().mockResolvedValue(created) };
        const service = new CompleteKeycloakOperatorLoginFlowService(
            {
                execute: vi.fn().mockResolvedValue({
                    connectionId: 'keycloak-operator-login',
                    userId: 'user-1',
                    userSecurityEpoch: 3,
                    verifiedAuthenticationEvidence: evidence,
                }),
            },
            sessions
        );

        await expect(service.execute({ callback, auditContext: { origin: 'http' } })).resolves.toBe(created);
        expect(sessions.execute).toHaveBeenCalledWith({
            userId: 'user-1',
            verifiedAuthenticationEvidence: evidence,
            authenticationConnectionId: 'keycloak-operator-login',
            auditContext: { origin: 'http' },
        });
    });

    it('returns an audited denial untouched and never reaches session creation after a callback failure', async () => {
        const denied = Object.freeze({ status: 'denied', reasonCode: 'operator-session-creation-unavailable', auditPersisted: true }) as never;
        const completed = {
            connectionId: 'keycloak-operator-login',
            userId: 'user-1',
            userSecurityEpoch: 1,
            verifiedAuthenticationEvidence: evidence,
        };

        await expect(
            new CompleteKeycloakOperatorLoginFlowService(
                { execute: vi.fn().mockResolvedValue(completed) },
                { execute: vi.fn().mockResolvedValue(denied) }
            ).execute({ callback, auditContext: { origin: 'http' } })
        ).resolves.toBe(denied);

        const sessions = { execute: vi.fn() };

        await expect(
            new CompleteKeycloakOperatorLoginFlowService(
                { execute: vi.fn().mockRejectedValue(new KeycloakHumanLoginCallbackError()) },
                sessions
            ).execute({ callback, auditContext: { origin: 'http' } })
        ).rejects.toBeInstanceOf(KeycloakHumanLoginCallbackError);
        expect(sessions.execute).not.toHaveBeenCalled();
    });
});
