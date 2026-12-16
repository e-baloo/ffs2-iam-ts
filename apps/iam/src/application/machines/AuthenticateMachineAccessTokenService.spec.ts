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
import { parseUnixTimestampSeconds } from '../../domain/durations';
import { parseCustomerId, parseMachineClientBindingId, parseServicePrincipalId } from '../../domain/identifiers';
import type { MachineAccessTokenClaims, MachineAccessTokenVerifierPort } from '../ports/MachineAccessTokenPort';
import type { ClockPort } from '../ports/ClockPort';
import type { IamTransactionPort, IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import { parseUuidV7 } from '../../types/UuidV7';
import { AuthenticateMachineAccessTokenService } from './AuthenticateMachineAccessTokenService';

const RESOURCE = 'https://api.example.test/orders';
const SERVICE_PRINCIPAL_ID = parseServicePrincipalId('018f47a2-7b3c-7def-8abc-1234567890ac');
const BINDING_ID = parseMachineClientBindingId('018f47a2-7b3c-7def-8abc-1234567890af');
const CUSTOMER_ID = parseCustomerId('1000000001');
const claims: MachineAccessTokenClaims = Object.freeze({
    servicePrincipalId: SERVICE_PRINCIPAL_ID,
    bindingId: BINDING_ID,
    resource: RESOURCE,
    permissionIds: Object.freeze(['orders:order.read']),
    tokenId: parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890b0'),
    issuedAtSeconds: parseUnixTimestampSeconds(10_000),
    notBeforeSeconds: parseUnixTimestampSeconds(10_000),
    expiresAtSeconds: parseUnixTimestampSeconds(10_300),
});

describe('AuthenticateMachineAccessTokenService', () => {
    it('authenticates only while the exact IAM principal binding and customer remain active', async () => {
        const verifier = vi.fn<MachineAccessTokenVerifierPort['verifyMachineAccessToken']>().mockResolvedValue(claims);
        const binding = {
            bindingId: BINDING_ID,
            servicePrincipalId: SERVICE_PRINCIPAL_ID,
            customerId: CUSTOMER_ID,
            issuer: 'https://keycloak.example.test/realm',
            clientIdentifier: 'provider-client-id-not-in-the-token',
            createdAtMs: 1,
        };
        const principal = {
            servicePrincipalId: SERVICE_PRINCIPAL_ID,
            customerId: CUSTOMER_ID,
            isActive: true,
            customerStatus: 'active' as const,
        };
        const findBinding = vi.fn(() => binding);
        const findPrincipal = vi.fn(() => principal);
        const { service, runInTransaction } = createService(verifier, findBinding, findPrincipal);

        await expect(service.execute({ accessToken: 'signed-token', expectedResource: RESOURCE })).resolves.toEqual({
            status: 'authenticated',
            principal: {
                servicePrincipalId: SERVICE_PRINCIPAL_ID,
                bindingId: BINDING_ID,
                customerId: CUSTOMER_ID,
                resource: RESOURCE,
                permissionIds: ['orders:order.read'],
                tokenId: claims.tokenId,
            },
        });

        expect(verifier).toHaveBeenCalledWith('signed-token', RESOURCE, parseUnixTimestampSeconds(10_100));
        expect(findBinding).toHaveBeenCalledWith(BINDING_ID);
        expect(findPrincipal).toHaveBeenCalledWith(SERVICE_PRINCIPAL_ID);
        expect(runInTransaction).toHaveBeenCalledOnce();
    });

    it.each([
        ['retired binding', { retiredAtMs: 2 }],
        ['different principal binding', { servicePrincipalId: parseServicePrincipalId('018f47a2-7b3c-7def-8abc-1234567890b1') }],
    ])('rejects a token when its %s is no longer current', async (_description, bindingChanges) => {
        const verifier = vi.fn<MachineAccessTokenVerifierPort['verifyMachineAccessToken']>().mockResolvedValue(claims);
        const binding = {
            bindingId: BINDING_ID,
            servicePrincipalId: SERVICE_PRINCIPAL_ID,
            customerId: CUSTOMER_ID,
            issuer: 'https://keycloak.example.test/realm',
            clientIdentifier: 'provider-client-id',
            createdAtMs: 1,
            ...bindingChanges,
        };
        const { service } = createService(verifier, vi.fn(() => binding), vi.fn(() => ({
            servicePrincipalId: SERVICE_PRINCIPAL_ID,
            customerId: CUSTOMER_ID,
            isActive: true,
            customerStatus: 'active' as const,
        })));

        await expect(service.execute({ accessToken: 'signed-token', expectedResource: RESOURCE })).resolves.toEqual({
            status: 'unauthenticated',
        });
    });

    it('rejects inactive principals, blocked customers, and a binding/customer mismatch', async () => {
        const verifier = vi.fn<MachineAccessTokenVerifierPort['verifyMachineAccessToken']>().mockResolvedValue(claims);
        const binding = {
            bindingId: BINDING_ID,
            servicePrincipalId: SERVICE_PRINCIPAL_ID,
            customerId: CUSTOMER_ID,
            issuer: 'https://keycloak.example.test/realm',
            clientIdentifier: 'provider-client-id',
            createdAtMs: 1,
        };

        for (const principal of [
            { servicePrincipalId: SERVICE_PRINCIPAL_ID, customerId: CUSTOMER_ID, isActive: false, customerStatus: 'active' as const },
            { servicePrincipalId: SERVICE_PRINCIPAL_ID, customerId: CUSTOMER_ID, isActive: true, customerStatus: 'suspended' as const },
            { servicePrincipalId: SERVICE_PRINCIPAL_ID, customerId: parseCustomerId('1000000002'), isActive: true, customerStatus: 'active' as const },
        ]) {
            const { service } = createService(verifier, vi.fn(() => binding), vi.fn(() => principal));
            await expect(service.execute({ accessToken: 'signed-token', expectedResource: RESOURCE })).resolves.toEqual({
                status: 'unauthenticated',
            });
        }
    });

    it('fails closed for invalid request, invalid token, and verifier errors before reading IAM state', async () => {
        const verifier = vi.fn<MachineAccessTokenVerifierPort['verifyMachineAccessToken']>().mockResolvedValue(undefined);
        const findBinding = vi.fn();
        const findPrincipal = vi.fn();
        const { service } = createService(verifier, findBinding, findPrincipal);

        await expect(service.execute({ accessToken: 'signed-token', expectedResource: '*' })).resolves.toEqual({
            status: 'unauthenticated',
        });
        await expect(service.execute({ accessToken: 'signed-token', expectedResource: RESOURCE })).resolves.toEqual({
            status: 'unauthenticated',
        });
        expect(findBinding).not.toHaveBeenCalled();

        verifier.mockRejectedValue(new Error('private verifier detail'));
        await expect(service.execute({ accessToken: 'signed-token', expectedResource: RESOURCE })).resolves.toEqual({
            status: 'temporarily-unavailable',
        });
    });
});

const createService = (
    verifier: ReturnType<typeof vi.fn<MachineAccessTokenVerifierPort['verifyMachineAccessToken']>>,
    findBinding: ReturnType<typeof vi.fn>,
    findPrincipal: ReturnType<typeof vi.fn>
) => {
    const transaction = {
        machinePrincipals: { findBinding, findPrincipal },
    } as unknown as IamTransactionPort;
    const runInTransaction = vi.fn((operation: (value: IamTransactionPort) => unknown) => operation(transaction));
    const unitOfWork = { runInTransaction } as unknown as IamUnitOfWorkPort;
    const clock: ClockPort = { now: () => parseUnixTimestampSeconds(10_100) };
    const service = new AuthenticateMachineAccessTokenService({ verifyMachineAccessToken: verifier }, unitOfWork, clock);

    return { service, runInTransaction };
};
