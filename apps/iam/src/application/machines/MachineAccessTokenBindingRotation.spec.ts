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

import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { SqliteApplicationRuntime } from '../../adapters/outbound/sqlite/SqliteApplicationRuntime';
import { SqliteUnitOfWorkAdapter } from '../../adapters/outbound/sqlite/SqliteUnitOfWorkAdapter';
import { parseUnixTimestampSeconds } from '../../domain/durations';
import { parseCustomerId, parseMachineClientBindingId, parseServicePrincipalId } from '../../domain/identifiers';
import { parseUuidV7 } from '../../types/UuidV7';
import type { MachineAccessTokenClaims, MachineAccessTokenVerifierPort } from '../ports/MachineAccessTokenPort';
import { AuthenticateMachineAccessTokenService } from './AuthenticateMachineAccessTokenService';

const CUSTOMER_ID = parseCustomerId('1000000001');
const SERVICE_PRINCIPAL_ID = parseServicePrincipalId('018f47a2-7b3c-7def-8abc-1234567890ac');
const OLD_BINDING_ID = parseMachineClientBindingId('018f47a2-7b3c-7def-8abc-1234567890af');
const NEW_BINDING_ID = parseMachineClientBindingId('018f47a2-7b3c-7def-8abc-1234567890b1');
const RESOURCE = 'https://api.example.test/orders';
const temporaryDirectories: string[] = [];

afterEach(() => {
    for (const directory of temporaryDirectories.splice(0)) {
        rmSync(directory, { recursive: true, force: true });
    }
});

describe('machine token binding retirement', () => {
    it('rejects a token bound to the retired client while the replacement binding remains active', async () => {
        const directory = mkdtempSync(join(tmpdir(), 'ffs2-machine-token-rotation-'));
        temporaryDirectories.push(directory);
        const filename = join(directory, 'iam.sqlite');
        const runtime = new SqliteApplicationRuntime(filename);

        try {
            seedCustomer(filename);
            runtime.runInTransaction(transaction => {
                transaction.machinePrincipals.createPrincipal(SERVICE_PRINCIPAL_ID, CUSTOMER_ID, 1);
                transaction.machinePrincipals.createBinding({
                    bindingId: OLD_BINDING_ID,
                    servicePrincipalId: SERVICE_PRINCIPAL_ID,
                    issuer: 'https://keycloak.example.test/realm',
                    clientIdentifier: 'worker-v1',
                    createdAtMs: 1,
                });
                transaction.machinePrincipals.createBinding({
                    bindingId: NEW_BINDING_ID,
                    servicePrincipalId: SERVICE_PRINCIPAL_ID,
                    issuer: 'https://keycloak.example.test/realm',
                    clientIdentifier: 'worker-v2',
                    createdAtMs: 2,
                });
            });

            const verifier = vi.fn<MachineAccessTokenVerifierPort['verifyMachineAccessToken']>();
            const service = new AuthenticateMachineAccessTokenService(
                { verifyMachineAccessToken: verifier },
                runtime,
                { now: () => parseUnixTimestampSeconds(10_100) }
            );
            const oldTokenClaims = createClaims(OLD_BINDING_ID);
            verifier.mockResolvedValue(oldTokenClaims);

            await expect(service.execute({ accessToken: 'old-binding-token', expectedResource: RESOURCE })).resolves.toMatchObject({
                status: 'authenticated',
                principal: { bindingId: OLD_BINDING_ID },
            });

            expect(
                runtime.runInTransaction(transaction =>
                    transaction.machinePrincipals.retireBinding(OLD_BINDING_ID, SERVICE_PRINCIPAL_ID, 10_000)
                )
            ).toBe(true);

            await expect(service.execute({ accessToken: 'old-binding-token', expectedResource: RESOURCE })).resolves.toEqual({
                status: 'unauthenticated',
            });

            verifier.mockResolvedValue(createClaims(NEW_BINDING_ID));
            await expect(service.execute({ accessToken: 'new-binding-token', expectedResource: RESOURCE })).resolves.toMatchObject({
                status: 'authenticated',
                principal: { bindingId: NEW_BINDING_ID },
            });
        } finally {
            runtime.onApplicationShutdown();
        }
    });
});

const createClaims = (bindingId: MachineAccessTokenClaims['bindingId']): MachineAccessTokenClaims =>
    Object.freeze({
        servicePrincipalId: SERVICE_PRINCIPAL_ID,
        bindingId,
        resource: RESOURCE,
        permissionIds: Object.freeze(['orders:order.read']),
        tokenId: parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890b0'),
        issuedAtSeconds: parseUnixTimestampSeconds(10_000),
        notBeforeSeconds: parseUnixTimestampSeconds(10_000),
        expiresAtSeconds: parseUnixTimestampSeconds(10_300),
    });

const seedCustomer = (filename: string): void => {
    const writer = new SqliteUnitOfWorkAdapter(filename, () => undefined);

    try {
        writer.connectionForInfrastructure.prepare(`
            INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms)
            VALUES (?, 'Synthetic machine customer', 'active', 1, 1)
        `).run(CUSTOMER_ID);
    } finally {
        writer.close();
    }
};
