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
import type { ConfirmCustomerSelectionService } from '../customer-selection/ConfirmCustomerSelectionService';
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
    it('automatically confirms a sole customer and returns the credentials only after confirmation', async () => {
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
        const confirmed = Object.freeze({
            status: 'confirmed' as const,
            value: Object.freeze({
                accessToken: 'synthetic-access-token',
                accessTokenExpiresAtMs: 200_000,
                sessionId: '018f47a2-7b3c-7def-8abc-1234567890ad',
                refreshCredential: 'synthetic-refresh-credential',
                refreshCredentialExpiresAtMs: 200_000,
            }),
        });
        const customerConfirmation = {
            execute: vi.fn(async (command: { readonly ticket: string; readonly browserBindingToken: string }) => {
                order.push('confirmation');
                expect(command).toEqual({
                    ticket: result.ticket,
                    browserBindingToken: result.browserBindingToken,
                    auditContext,
                });
                return confirmed;
            }),
        };
        const service = new CompleteKeycloakHumanLoginFlowService(
            callback,
            selectionContexts as unknown as Pick<CreateCustomerSelectionContextService, 'execute'>,
            customerConfirmation as unknown as Pick<ConfirmCustomerSelectionService, 'execute'>
        );

        await expect(service.execute({ callback: callbackCommand, auditContext })).resolves.toEqual(confirmed);
        expect(order).toEqual(['callback', 'selection-context', 'confirmation']);
        expect(callback.execute).toHaveBeenCalledExactlyOnceWith({ ...callbackCommand, auditContext });
        expect(selectionContexts.execute).toHaveBeenCalledExactlyOnceWith({
            login: completedLogin,
            auditContext,
        });
        expect(customerConfirmation.execute).toHaveBeenCalledExactlyOnceWith({
            ticket: result.ticket,
            browserBindingToken: result.browserBindingToken,
            auditContext,
        });
    });

    it('returns refreshed choices with the pending context credentials when multiple customers remain eligible', async () => {
        const callback = { execute: vi.fn(async () => completedLogin) };
        const context = {
            status: 'created' as const,
            ticket: 'synthetic-selection-ticket',
            browserBindingToken: 'synthetic-selection-browser-binding',
            expiresAtMs: 310_000,
        };
        const selectionContexts = { execute: vi.fn(() => context) };
        const options = Object.freeze({
            items: Object.freeze([{ id: '1000000001', label: 'Customer Alpha' }]),
            pagination: Object.freeze({ page: 1, pageSize: 25, totalItems: 2, totalPages: 1 }),
        });
        const customerConfirmation = {
            execute: vi.fn(async () => Object.freeze({ status: 'selection-required' as const, options })),
        };
        const service = new CompleteKeycloakHumanLoginFlowService(
            callback,
            selectionContexts as unknown as Pick<CreateCustomerSelectionContextService, 'execute'>,
            customerConfirmation as unknown as Pick<ConfirmCustomerSelectionService, 'execute'>
        );

        await expect(service.execute({ callback: callbackCommand, auditContext })).resolves.toEqual({
            status: 'selection-required',
            options,
            ticket: context.ticket,
            browserBindingToken: context.browserBindingToken,
            expiresAtMs: context.expiresAtMs,
        });
        expect(customerConfirmation.execute).toHaveBeenCalledExactlyOnceWith({
            ticket: context.ticket,
            browserBindingToken: context.browserBindingToken,
            auditContext,
        });
    });

    it('does not create a context when callback validation fails', async () => {
        const callbackFailure = new Error('callback-unavailable');
        const callback = { execute: vi.fn(async () => Promise.reject(callbackFailure)) };
        const selectionContexts = { execute: vi.fn() };
        const customerConfirmation = { execute: vi.fn() };
        const service = new CompleteKeycloakHumanLoginFlowService(
            callback,
            selectionContexts as unknown as Pick<CreateCustomerSelectionContextService, 'execute'>,
            customerConfirmation as unknown as Pick<ConfirmCustomerSelectionService, 'execute'>
        );

        await expect(service.execute({ callback: callbackCommand, auditContext })).rejects.toBe(callbackFailure);
        expect(selectionContexts.execute).not.toHaveBeenCalled();
        expect(customerConfirmation.execute).not.toHaveBeenCalled();
    });

    it('propagates the initial no-eligible-customer denial without confirming a context', async () => {
        const callback = { execute: vi.fn(async () => completedLogin) };
        const denial = Object.freeze({
            status: 'denied' as const,
            reasonCode: 'no-eligible-customer' as const,
            auditPersisted: true,
        });
        const selectionContexts = { execute: vi.fn(() => denial) };
        const customerConfirmation = { execute: vi.fn() };
        const service = new CompleteKeycloakHumanLoginFlowService(
            callback,
            selectionContexts as unknown as Pick<CreateCustomerSelectionContextService, 'execute'>,
            customerConfirmation as unknown as Pick<ConfirmCustomerSelectionService, 'execute'>
        );

        await expect(service.execute({ callback: callbackCommand, auditContext })).resolves.toEqual(denial);
        expect(customerConfirmation.execute).not.toHaveBeenCalled();
    });

    it('propagates a confirmation denial without returning the temporary credentials', async () => {
        const callback = { execute: vi.fn(async () => completedLogin) };
        const context = {
            status: 'created' as const,
            ticket: 'synthetic-selection-ticket',
            browserBindingToken: 'synthetic-selection-browser-binding',
            expiresAtMs: 310_000,
        };
        const selectionContexts = { execute: vi.fn(() => context) };
        const denial = Object.freeze({
            status: 'denied' as const,
            reasonCode: 'selection-context-unavailable',
            auditPersisted: true,
        });
        const customerConfirmation = { execute: vi.fn(async () => denial) };
        const service = new CompleteKeycloakHumanLoginFlowService(
            callback,
            selectionContexts as unknown as Pick<CreateCustomerSelectionContextService, 'execute'>,
            customerConfirmation as unknown as Pick<ConfirmCustomerSelectionService, 'execute'>
        );

        await expect(service.execute({ callback: callbackCommand, auditContext })).resolves.toEqual(denial);
        expect(JSON.stringify(denial)).not.toContain(context.ticket);
        expect(JSON.stringify(denial)).not.toContain(context.browserBindingToken);
    });
});
