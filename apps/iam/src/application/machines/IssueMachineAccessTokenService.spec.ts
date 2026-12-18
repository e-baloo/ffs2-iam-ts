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
import { parseUuidV7 } from '../../types/UuidV7';
import type { MachineAccessTokenSignerPort } from '../ports/MachineAccessTokenPort';
import { MachineClientCredentialsAuthenticationError } from '../ports/MachineClientCredentialsAuthenticatorPort';
import type { ClockPort } from '../ports/ClockPort';
import type { MachineTokenScopePolicyPort } from '../ports/MachineTokenScopePolicyPort';
import type { UuidV7Port } from '../ports/UuidV7Port';
import type { AuthenticateMachineClientCredentialsService } from './AuthenticateMachineClientCredentialsService';
import { IssueMachineAccessTokenService } from './IssueMachineAccessTokenService';
import type { MachineTokenIssuanceDenialRecorderPort } from './RecordMachineTokenIssuanceDenialService';
import type { MachineTokenIssuanceRecorderPort } from './RecordMachineTokenIssuanceService';
import type { MachinePrincipalResolution } from './ResolveMachinePrincipalService';

const RESOURCE = 'https://api.example.test/orders';
const CLIENT_SECRET = 'synthetic-only-secret';
const command = Object.freeze({
    credentials: Object.freeze({ clientIdentifier: 'orders-worker-v1', clientSecret: CLIENT_SECRET }),
    resource: RESOURCE,
    scope: 'orders:order.read orders:order.write',
});
const principal: MachinePrincipalResolution = Object.freeze({
    status: 'resolved',
    servicePrincipalId: parseServicePrincipalId('018f47a2-7b3c-7def-8abc-1234567890ac'),
    bindingId: parseMachineClientBindingId('018f47a2-7b3c-7def-8abc-1234567890af'),
    customerId: parseCustomerId('1000000001'),
});

describe('IssueMachineAccessTokenService', () => {
    it('authenticates, resolves trusted customer scope policy, and signs a five-minute exact-resource token', async () => {
        const authenticate = vi.fn<AuthenticateMachineClientCredentialsService['execute']>().mockResolvedValue(principal);
        const resolvePolicy = vi.fn<MachineTokenScopePolicyPort['resolveApprovedPermissionIds']>().mockResolvedValue({
            resource: RESOURCE,
            approvedPermissionIds: ['orders:order.read', 'orders:order.write', 'orders:order.refund'],
        });
        const issue = vi.fn<MachineAccessTokenSignerPort['issueMachineAccessToken']>().mockResolvedValue('signed-iam-machine-token');
        const uuidV7: UuidV7Port = { generate: () => parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890b0') };
        const service = createService(authenticate, resolvePolicy, issue, uuidV7);

        await expect(service.execute(command)).resolves.toEqual({
            status: 'issued',
            accessToken: 'signed-iam-machine-token',
            tokenType: 'Bearer',
            expiresIn: 300,
        });

        expect(authenticate).toHaveBeenCalledWith({ credentials: command.credentials });
        expect(resolvePolicy).toHaveBeenCalledWith(principal.customerId, RESOURCE);
        expect(issue).toHaveBeenCalledWith({
            servicePrincipalId: principal.servicePrincipalId,
            bindingId: principal.bindingId,
            resource: RESOURCE,
            permissionIds: ['orders:order.read', 'orders:order.write'],
            tokenId: uuidV7.generate(),
            issuedAtSeconds: parseUnixTimestampSeconds(10_000),
            notBeforeSeconds: parseUnixTimestampSeconds(10_000),
            expiresAtSeconds: parseUnixTimestampSeconds(10_300),
        });
        expect(JSON.stringify(issue.mock.calls)).not.toContain(CLIENT_SECRET);
    });

    it('rejects malformed request, client, resource, and scope before contacting the provider', async () => {
        const authenticate = vi.fn<AuthenticateMachineClientCredentialsService['execute']>().mockResolvedValue(principal);
        const { service, resolvePolicy, issue } = createServiceWithSpies(authenticate);

        await expect(service.execute(undefined as never)).resolves.toEqual({ status: 'rejected', error: 'invalid_request' });
        await expect(service.execute({ ...command, credentials: { clientIdentifier: '', clientSecret: 'x' } })).resolves.toEqual({
            status: 'rejected',
            error: 'invalid_client',
        });
        await expect(service.execute({ ...command, resource: ' * ' })).resolves.toEqual({
            status: 'rejected',
            error: 'invalid_target',
        });
        await expect(service.execute({ ...command, scope: 'orders:order.read  orders:order.write' })).resolves.toEqual({
            status: 'rejected',
            error: 'invalid_scope',
        });

        expect(authenticate).not.toHaveBeenCalled();
        expect(resolvePolicy).not.toHaveBeenCalled();
        expect(issue).not.toHaveBeenCalled();
    });

    it('maps rejected credentials to invalid_client and provider outages to a generic temporary failure', async () => {
        const invalidCredentials = vi
            .fn<AuthenticateMachineClientCredentialsService['execute']>()
            .mockRejectedValue(new MachineClientCredentialsAuthenticationError('invalid-credentials'));
        const invalidService = createServiceWithSpies(invalidCredentials).service;
        await expect(invalidService.execute(command)).resolves.toEqual({ status: 'rejected', error: 'invalid_client' });

        const providerUnavailable = vi
            .fn<AuthenticateMachineClientCredentialsService['execute']>()
            .mockRejectedValue(new MachineClientCredentialsAuthenticationError('provider-unavailable'));
        const unavailableService = createServiceWithSpies(providerUnavailable).service;
        await expect(unavailableService.execute(command)).resolves.toEqual({ status: 'temporarily-unavailable' });
    });

    it('does not issue tokens for unresolved principals, unknown resources, or unapproved scopes', async () => {
        const { service, resolvePolicy, issue, authenticate } = createServiceWithSpies();
        authenticate.mockResolvedValue({ status: 'unavailable' });
        await expect(service.execute(command)).resolves.toEqual({ status: 'rejected', error: 'invalid_client' });

        authenticate.mockResolvedValue(principal);
        resolvePolicy.mockResolvedValue(undefined);
        await expect(service.execute(command)).resolves.toEqual({ status: 'rejected', error: 'invalid_target' });

        resolvePolicy.mockResolvedValue({ resource: RESOURCE, approvedPermissionIds: ['orders:order.read'] });
        await expect(service.execute(command)).resolves.toEqual({ status: 'rejected', error: 'invalid_scope' });
        expect(issue).not.toHaveBeenCalled();
    });

    it('records each refusal once, anonymously until the client is authenticated, and never a temporary failure', async () => {
        const denials = { record: vi.fn<MachineTokenIssuanceDenialRecorderPort['record']>() };
        const authenticate = vi.fn<AuthenticateMachineClientCredentialsService['execute']>().mockResolvedValue(principal);
        const { resolvePolicy, issue } = createServiceWithSpies(authenticate);
        const service = createService(authenticate, resolvePolicy, issue, undefined, undefined, denials);
        const identity = { servicePrincipalId: principal.servicePrincipalId, customerId: principal.customerId };

        await service.execute(undefined as never);
        await service.execute({ ...command, credentials: { clientIdentifier: '', clientSecret: 'x' } });
        await service.execute({ ...command, resource: ' * ' });
        await service.execute({ ...command, scope: 'orders:order.read  orders:order.write' });
        expect(denials.record.mock.calls).toEqual([
            ['invalid-request', undefined],
            ['invalid-client', undefined],
            ['invalid-target', undefined],
            ['invalid-scope', undefined],
        ]);

        denials.record.mockClear();
        authenticate.mockResolvedValue({ status: 'unavailable' });
        await service.execute(command);
        authenticate.mockResolvedValue(principal);
        resolvePolicy.mockResolvedValue(undefined);
        await service.execute(command);
        resolvePolicy.mockResolvedValue({ resource: RESOURCE, approvedPermissionIds: ['orders:order.read'] });
        await service.execute(command);
        expect(denials.record.mock.calls).toEqual([
            ['invalid-client', undefined],
            ['invalid-target', identity],
            ['invalid-scope', identity],
        ]);

        denials.record.mockClear();
        authenticate.mockRejectedValue(new MachineClientCredentialsAuthenticationError('provider-unavailable'));
        await service.execute(command);
        authenticate.mockResolvedValue(principal);
        resolvePolicy.mockResolvedValue({ resource: RESOURCE, approvedPermissionIds: ['orders:order.read', 'orders:order.write'] });
        issue.mockRejectedValue(new Error('signer down'));
        await service.execute(command);
        issue.mockResolvedValue('token');
        await service.execute(command);
        expect(denials.record).not.toHaveBeenCalled();
        expect(JSON.stringify(denials.record.mock.calls)).not.toContain(CLIENT_SECRET);
    });

    it('records an issued token once with the principal and customer only, and nothing for a refusal or a failure', async () => {
        const issuances = { record: vi.fn<MachineTokenIssuanceRecorderPort['record']>() };
        const authenticate = vi.fn<AuthenticateMachineClientCredentialsService['execute']>().mockResolvedValue(principal);
        const { resolvePolicy, issue } = createServiceWithSpies(authenticate);
        const service = createService(authenticate, resolvePolicy, issue, undefined, undefined, undefined, issuances);

        resolvePolicy.mockResolvedValue({ resource: RESOURCE, approvedPermissionIds: ['orders:order.read'] });
        await service.execute(command); // invalid_scope
        resolvePolicy.mockResolvedValue({ resource: RESOURCE, approvedPermissionIds: ['orders:order.read', 'orders:order.write'] });
        issue.mockRejectedValueOnce(new Error('signer down'));
        await service.execute(command); // temporarily unavailable
        expect(issuances.record).not.toHaveBeenCalled();

        await expect(service.execute(command)).resolves.toMatchObject({ status: 'issued' });
        expect(issuances.record.mock.calls).toEqual([
            [{ servicePrincipalId: principal.servicePrincipalId, customerId: principal.customerId }],
        ]);
        expect(JSON.stringify(issuances.record.mock.calls)).not.toContain(CLIENT_SECRET);
        expect(JSON.stringify(issuances.record.mock.calls)).not.toContain(RESOURCE);
    });

    it('fails closed on broken policy snapshots, policy outages, invalid clocks, or signer errors', async () => {
        const { service, resolvePolicy, issue } = createServiceWithSpies();
        resolvePolicy.mockResolvedValue({ resource: 'https://api.example.test/other', approvedPermissionIds: [] });
        await expect(service.execute(command)).resolves.toEqual({ status: 'temporarily-unavailable' });

        resolvePolicy.mockRejectedValue(new Error('private database detail'));
        await expect(service.execute(command)).resolves.toEqual({ status: 'temporarily-unavailable' });

        resolvePolicy.mockResolvedValue({ resource: RESOURCE, approvedPermissionIds: ['not a PermissionId'] });
        await expect(service.execute(command)).resolves.toEqual({ status: 'temporarily-unavailable' });

        resolvePolicy.mockResolvedValue({ resource: RESOURCE, approvedPermissionIds: ['orders:order.read', 'orders:order.write'] });
        issue.mockRejectedValue(new Error(`signing failed ${CLIENT_SECRET}`));
        await expect(service.execute(command)).resolves.toEqual({ status: 'temporarily-unavailable' });

        const invalidClockService = createService(
            vi.fn<AuthenticateMachineClientCredentialsService['execute']>().mockResolvedValue(principal),
            vi.fn<MachineTokenScopePolicyPort['resolveApprovedPermissionIds']>().mockResolvedValue({
                resource: RESOURCE,
                approvedPermissionIds: ['orders:order.read', 'orders:order.write'],
            }),
            vi.fn<MachineAccessTokenSignerPort['issueMachineAccessToken']>().mockResolvedValue('token'),
            { generate: () => parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890b0') },
            { now: () => { throw new Error('private clock detail'); } }
        );
        await expect(invalidClockService.execute(command)).resolves.toEqual({ status: 'temporarily-unavailable' });
    });
});

const createServiceWithSpies = (
    authenticate = vi.fn<AuthenticateMachineClientCredentialsService['execute']>().mockResolvedValue(principal)
) => {
    const resolvePolicy = vi.fn<MachineTokenScopePolicyPort['resolveApprovedPermissionIds']>().mockResolvedValue({
        resource: RESOURCE,
        approvedPermissionIds: ['orders:order.read', 'orders:order.write'],
    });
    const issue = vi.fn<MachineAccessTokenSignerPort['issueMachineAccessToken']>().mockResolvedValue('token');

    return {
        service: createService(authenticate, resolvePolicy, issue),
        authenticate,
        resolvePolicy,
        issue,
    };
};

const createService = (
    authenticate: ReturnType<typeof vi.fn<AuthenticateMachineClientCredentialsService['execute']>>,
    resolvePolicy: ReturnType<typeof vi.fn<MachineTokenScopePolicyPort['resolveApprovedPermissionIds']>>,
    issue: ReturnType<typeof vi.fn<MachineAccessTokenSignerPort['issueMachineAccessToken']>>,
    uuidV7: UuidV7Port = { generate: () => parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890b0') },
    clock: ClockPort = { now: () => parseUnixTimestampSeconds(10_000) },
    denials?: MachineTokenIssuanceDenialRecorderPort,
    issuances?: MachineTokenIssuanceRecorderPort
) =>
    new IssueMachineAccessTokenService(
        { execute: authenticate } as Pick<AuthenticateMachineClientCredentialsService, 'execute'>,
        { resolveApprovedPermissionIds: resolvePolicy },
        { issueMachineAccessToken: issue },
        clock,
        uuidV7,
        denials,
        issuances
    );
