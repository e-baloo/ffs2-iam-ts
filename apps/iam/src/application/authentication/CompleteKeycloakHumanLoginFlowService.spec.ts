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
import type { CreateCustomerSelectionContextService } from '../customer-selection/CreateCustomerSelectionContextService';
import type { CompletedKeycloakHumanLogin } from './CompleteKeycloakHumanLoginCallbackService';
import { CompleteKeycloakHumanLoginFlowService } from './CompleteKeycloakHumanLoginFlowService';

const completedLogin: CompletedKeycloakHumanLogin = Object.freeze({
    connectionId: 'keycloak-alpha',
    userId: 'user-synthetic-1',
    userSecurityEpoch: 0,
    verifiedAuthenticationEvidence: Object.freeze({
        issuer: 'https://idp.example.test/realms/synthetic',
        subject: 'opaque-subject-synthetic-1',
        proof: Object.freeze({
            version: 1,
            method: 'webauthn',
            uv: true,
            authenticated_at_ms: 10_000,
        }),
        timestampPrecisionMs: 1_000,
    }),
});

const callbackCommand = Object.freeze({
    state: 'synthetic-oidc-state',
    browserBindingToken: 'synthetic-oidc-browser-binding',
    authorizationResponseIssuer: 'https://idp.example.test/realms/synthetic',
    code: 'synthetic-one-time-code',
});

const auditContext = Object.freeze({ origin: 'internal' as const, correlationId: 'synthetic-correlation' });

describe('CompleteKeycloakHumanLoginFlowService', () => {
    it('runs the verified callback before creating the selection context and returns only the context result', async () => {
        const order: string[] = [];
        const callback = {
            execute: vi.fn(async () => {
                order.push('callback');
                return completedLogin;
            }),
        };
        const result = Object.freeze({
            status: 'created' as const,
            ticket: 'synthetic-selection-ticket',
            browserBindingToken: 'synthetic-selection-browser-binding',
            expiresAtMs: 310_000,
        });
        const selectionContexts = {
            execute: vi.fn((command: { readonly login: CompletedKeycloakHumanLogin }) => {
                order.push('selection-context');
                expect(command.login).toBe(completedLogin);
                return result;
            }),
        };
        const service = new CompleteKeycloakHumanLoginFlowService(
            callback,
            selectionContexts as unknown as Pick<CreateCustomerSelectionContextService, 'execute'>
        );

        await expect(
            service.execute({ callback: callbackCommand, auditContext })
        ).resolves.toEqual(result);
        expect(order).toEqual(['callback', 'selection-context']);
        expect(callback.execute).toHaveBeenCalledExactlyOnceWith(callbackCommand);
        expect(selectionContexts.execute).toHaveBeenCalledExactlyOnceWith({
            login: completedLogin,
            auditContext,
        });
    });

    it('does not create a selection context when callback validation fails', async () => {
        const callbackFailure = new Error('callback-unavailable');
        const callback = { execute: vi.fn(async () => Promise.reject(callbackFailure)) };
        const selectionContexts = { execute: vi.fn() };
        const service = new CompleteKeycloakHumanLoginFlowService(
            callback,
            selectionContexts as unknown as Pick<CreateCustomerSelectionContextService, 'execute'>
        );

        await expect(service.execute({ callback: callbackCommand, auditContext })).rejects.toBe(callbackFailure);
        expect(selectionContexts.execute).not.toHaveBeenCalled();
    });

    it('propagates the initial no-eligible-customer denial without manufacturing credentials', async () => {
        const callback = { execute: vi.fn(async () => completedLogin) };
        const denial = Object.freeze({
            status: 'denied' as const,
            reasonCode: 'no-eligible-customer' as const,
            auditPersisted: true,
        });
        const selectionContexts = { execute: vi.fn(() => denial) };
        const service = new CompleteKeycloakHumanLoginFlowService(
            callback,
            selectionContexts as unknown as Pick<CreateCustomerSelectionContextService, 'execute'>
        );

        await expect(service.execute({ callback: callbackCommand, auditContext })).resolves.toEqual(denial);
    });
});
