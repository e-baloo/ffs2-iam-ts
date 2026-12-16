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
import { parseCustomerId, parseMachineClientBindingId, parseServicePrincipalId } from '../../domain/identifiers';
import type { MachineClientCredentialsAuthenticatorPort } from '../ports/MachineClientCredentialsAuthenticatorPort';
import { AuthenticateMachineClientCredentialsService } from './AuthenticateMachineClientCredentialsService';
import type { MachinePrincipalResolution, ResolveMachinePrincipalService } from './ResolveMachinePrincipalService';

const credentials = Object.freeze({ clientIdentifier: 'invoice-worker-v1', clientSecret: 'runtime-only-secret' });
const verifiedClientIdentity = Object.freeze({
    issuer: 'https://keycloak.example.test/realms/machine-clients',
    clientIdentifier: 'invoice-worker-v1',
});

const resolvedPrincipal: MachinePrincipalResolution = Object.freeze({
    status: 'resolved',
    servicePrincipalId: parseServicePrincipalId('018f47a2-7b3c-7def-8abc-1234567890ac'),
    bindingId: parseMachineClientBindingId('018f47a2-7b3c-7def-8abc-1234567890af'),
    customerId: parseCustomerId('1000000001'),
});

describe('AuthenticateMachineClientCredentialsService', () => {
    it('authenticates first and passes only the verified client identity to IAM resolution', async () => {
        const authenticate = vi
            .fn<MachineClientCredentialsAuthenticatorPort['authenticate']>()
            .mockResolvedValue(verifiedClientIdentity);
        const authenticator: MachineClientCredentialsAuthenticatorPort = {
            authenticate,
        };
        const resolve = vi.fn<ResolveMachinePrincipalService['execute']>().mockReturnValue(resolvedPrincipal);
        const resolver: Pick<ResolveMachinePrincipalService, 'execute'> = {
            execute: resolve,
        };
        const service = new AuthenticateMachineClientCredentialsService(authenticator, resolver);

        await expect(service.execute({ credentials })).resolves.toEqual(resolvedPrincipal);

        expect(authenticate).toHaveBeenCalledOnce();
        expect(authenticate).toHaveBeenCalledWith(credentials);
        expect(resolve).toHaveBeenCalledOnce();
        expect(resolve).toHaveBeenCalledWith({ verifiedClientIdentity });
        expect(JSON.stringify(resolve.mock.calls)).not.toContain(credentials.clientSecret);
        expect(authenticate.mock.invocationCallOrder[0]).toBeLessThan(
            resolve.mock.invocationCallOrder[0] ?? Number.POSITIVE_INFINITY
        );
    });

    it('does not resolve a binding when upstream authentication fails', async () => {
        const providerError = new Error('generic provider authentication failure');
        const authenticate = vi
            .fn<MachineClientCredentialsAuthenticatorPort['authenticate']>()
            .mockRejectedValue(providerError);
        const authenticator: MachineClientCredentialsAuthenticatorPort = {
            authenticate,
        };
        const resolve = vi.fn<ResolveMachinePrincipalService['execute']>();
        const resolver: Pick<ResolveMachinePrincipalService, 'execute'> = {
            execute: resolve,
        };
        const service = new AuthenticateMachineClientCredentialsService(authenticator, resolver);

        await expect(service.execute({ credentials })).rejects.toBe(providerError);
        expect(resolve).not.toHaveBeenCalled();
    });

    it('returns the resolver’s unavailable outcome without translating it into authorization', async () => {
        const authenticate = vi
            .fn<MachineClientCredentialsAuthenticatorPort['authenticate']>()
            .mockResolvedValue(verifiedClientIdentity);
        const authenticator: MachineClientCredentialsAuthenticatorPort = {
            authenticate,
        };
        const resolve = vi.fn<ResolveMachinePrincipalService['execute']>().mockReturnValue({ status: 'unavailable' });
        const resolver: Pick<ResolveMachinePrincipalService, 'execute'> = {
            execute: resolve,
        };
        const service = new AuthenticateMachineClientCredentialsService(authenticator, resolver);

        await expect(service.execute({ credentials })).resolves.toEqual({ status: 'unavailable' });
    });

    it('rejects malformed or oversized credentials before contacting the provider', async () => {
        const authenticate = vi.fn<MachineClientCredentialsAuthenticatorPort['authenticate']>();
        const authenticator: MachineClientCredentialsAuthenticatorPort = {
            authenticate,
        };
        const resolve = vi.fn<ResolveMachinePrincipalService['execute']>();
        const resolver: Pick<ResolveMachinePrincipalService, 'execute'> = {
            execute: resolve,
        };
        const service = new AuthenticateMachineClientCredentialsService(authenticator, resolver);

        for (const invalidCredentials of [
            undefined,
            { clientIdentifier: '', clientSecret: credentials.clientSecret },
            { clientIdentifier: ' padded ', clientSecret: credentials.clientSecret },
            { clientIdentifier: 'invoice-worker-v1', clientSecret: '' },
            { clientIdentifier: 'invoice-worker-v1', clientSecret: 'x'.repeat(4_097) },
            { clientIdentifier: 'x'.repeat(257), clientSecret: credentials.clientSecret },
        ]) {
            await expect(service.execute({ credentials: invalidCredentials as typeof credentials })).rejects.toThrow(
                'Machine client credentials command is invalid.'
            );
        }

        expect(authenticate).not.toHaveBeenCalled();
        expect(resolve).not.toHaveBeenCalled();
    });
});
