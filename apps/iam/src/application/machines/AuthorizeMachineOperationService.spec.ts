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
import { describe, expect, it, vi } from 'vitest';
import { SqliteApplicationRuntime } from '../../adapters/outbound/sqlite/SqliteApplicationRuntime';
import { SqliteUnitOfWorkAdapter } from '../../adapters/outbound/sqlite/SqliteUnitOfWorkAdapter';
import { parseUnixTimestampSeconds } from '../../domain/durations';
import {
    parseCustomerId,
    parseMachineClientBindingId,
    parseServicePrincipalId,
    parseTenantId,
} from '../../domain/identifiers';
import { createTenantKey } from '../../domain/organization';
import { parseUuidV7 } from '../../types/UuidV7';
import type { IamTransactionPort } from '../ports/IamTransactionPort';
import type { MachineAccessTokenClaims, MachineAccessTokenVerifierPort } from '../ports/MachineAccessTokenPort';
import { AuthorizeMachineOperationService, type AuthorizeMachineOperationCommand } from './AuthorizeMachineOperationService';

const ALPHA = parseCustomerId('1000000001');
const BETA = parseCustomerId('1000000002');
const CRM = 'https://api.example.test/crm';
const ERP = 'https://api.example.test/erp';
const PRINCIPAL_ID = parseServicePrincipalId('018f47a2-7b3c-7def-8abc-1234567890ac');
const BINDING_ID = parseMachineClientBindingId('018f47a2-7b3c-7def-8abc-1234567890af');
const TOKEN_ID = parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890b0');
const PARIS = createTenantKey(ALPHA, parseTenantId('paris'));
const NOW = parseUnixTimestampSeconds(10_100);

describe('AuthorizeMachineOperationService', () => {
    it('allows only when audience, catalog approval, token ceiling and current roles all agree, writing nothing', async () => {
        await withFixture(async f => {
            const before = f.snapshot();

            await expect(f.decide({ permissionId: 'crm:contact.read' })).resolves.toEqual({
                status: 'allowed',
                principal: { servicePrincipalId: PRINCIPAL_ID, bindingId: BINDING_ID, customerId: ALPHA, tokenId: TOKEN_ID },
            });
            await expect(
                f.decide({ permissionId: 'crm:contact.read', target: { kind: 'tenant', tenantId: 'paris' } })
            ).resolves.toMatchObject({ status: 'allowed' });
            expect(f.verifier).toHaveBeenCalledWith('signed-token', CRM, NOW);
            expect(f.snapshot()).toEqual(before); // an allow records no activity and no audit
        });
    });

    it('treats the token as a ceiling only: a scope without a current role grant is not a grant', async () => {
        await withFixture(async f => {
            f.token({ permissionIds: ['crm:contact.read'] });
            await expect(f.decide({ permissionId: 'crm:contact.write' })).resolves.toEqual({
                status: 'denied',
                reason: 'token-scope-not-granted',
            });

            f.token({ permissionIds: ['crm:contact.read', 'crm:contact.write'] });
            await expect(f.decide({ permissionId: 'crm:contact.write' })).resolves.toEqual({
                status: 'denied',
                reason: 'explicit-deny', // the deny role wins over the allow role
            });

            // Removing every grant removes the access even though the token still carries the scope.
            f.run(tx => {
                tx.roles.removeServicePrincipalRoleAssignment(PRINCIPAL_ID, 'r-allow');
                tx.roles.removeServicePrincipalRoleAssignment(PRINCIPAL_ID, 'r-deny');
            });
            await expect(f.decide({ permissionId: 'crm:contact.read' })).resolves.toEqual({
                status: 'denied',
                reason: 'no-role-assignment',
            });
        });
    });

    it('applies the current catalog approval, not the approval that existed at token issuance', async () => {
        await withFixture(async f => {
            f.token({ permissionIds: ['crm:contact.read', 'crm:contact.admin'] });
            await expect(f.decide({ permissionId: 'crm:contact.admin' })).resolves.toEqual({
                status: 'denied',
                reason: 'permission-not-approved',
            });
            await expect(f.decide({ permissionId: 'crm:contact.delete' })).resolves.toMatchObject({ reason: 'permission-unknown' });
            await expect(f.decide({ permissionId: 'bc-iam:role.manage' })).resolves.toMatchObject({ reason: 'permission-unknown' });
            // Even a built-in human administrative permission is never machine-grantable.
            await expect(f.decide({ permissionId: 'bc-iam:role.read' })).resolves.toMatchObject({ reason: 'permission-unknown' });
            await expect(f.decide({ permissionId: 'hr:person.read' })).resolves.toMatchObject({ reason: 'permission-unknown' });

            f.run(tx =>
                tx.permissionCatalogs.replaceCustomerApproval({
                    customerId: ALPHA,
                    catalogNamespace: 'crm',
                    permissionIds: [],
                    approvedAtMs: 5,
                    approvedByOperatorUserId: 'operator-1',
                })
            );
            await expect(f.decide({ permissionId: 'crm:contact.read' })).resolves.toEqual({
                status: 'denied',
                reason: 'permission-not-approved',
            });
        });
    });

    it('only decides permissions of the catalog that owns the token audience', async () => {
        await withFixture(async f => {
            f.token({ permissionIds: ['crm:contact.read', 'erp:invoice.read'] });

            await expect(f.decide({ permissionId: 'erp:invoice.read' })).resolves.toEqual({
                status: 'denied',
                reason: 'permission-not-for-audience',
            });
            f.token({ resource: ERP, permissionIds: ['erp:invoice.read'] }); // the same principal presenting an ERP token
            await expect(f.decide({ permissionId: 'erp:invoice.read', expectedResource: ERP })).resolves.toMatchObject({
                status: 'denied',
                reason: 'permission-not-in-role', // right audience now; only the role grant is missing
            });
        });
    });

    it('resolves targets inside the principal customer and requires an available tenant and an exact-scope role', async () => {
        await withFixture(async f => {
            const tenant = (tenantId: string) => ({ kind: 'tenant', tenantId }) as const;

            await expect(f.decide({ permissionId: 'crm:contact.write', target: tenant('paris') })).resolves.toEqual({
                status: 'denied',
                reason: 'permission-not-in-role', // the customer-scoped roles do not inherit into the tenant
            });
            await expect(f.decide({ permissionId: 'crm:contact.read', target: tenant('lyon') })).resolves.toEqual({
                status: 'denied',
                reason: 'tenant-unavailable', // suspended
            });
            await expect(f.decide({ permissionId: 'crm:contact.read', target: tenant('nowhere') })).resolves.toMatchObject({
                reason: 'tenant-unavailable',
            });
            await expect(f.decide({ permissionId: 'crm:contact.read', target: tenant('Bad Id') })).resolves.toMatchObject({
                reason: 'invalid-request',
            });
            await expect(f.decide({ permissionId: 'crm:contact.read', target: { kind: 'platform' } as never })).resolves.toMatchObject({
                reason: 'invalid-request',
            });
            await expect(f.decide({ permissionId: 'CRM:Bad' })).resolves.toMatchObject({ reason: 'invalid-request' });
            await expect(f.decide({ permissionId: 'crm:*' })).resolves.toMatchObject({ reason: 'invalid-request' });
        });
    });

    it('hands only policy refusals to the audit recorder, with the resolved principal, customer and permission', async () => {
        await withFixture(async f => {
            const tenant = (tenantId: string) => ({ kind: 'tenant', tenantId }) as const;

            await f.decide({ permissionId: 'crm:contact.read' }); // allowed
            await f.decide({ permissionId: 'crm:contact.read', target: tenant('lyon') });
            await f.decide({ permissionId: 'crm:contact.write', target: tenant('paris') });
            await f.decide({ permissionId: 'crm:*' }); // invalid-request
            await f.decide({ permissionId: 'crm:contact.read', accessToken: '' }); // unauthenticated

            expect(f.recordDenial.mock.calls.map(([denial]) => denial)).toEqual([
                {
                    principal: { kind: 'machine-principal', id: PRINCIPAL_ID },
                    customerId: ALPHA,
                    permissionId: 'crm:contact.read',
                    reasonCode: 'tenant-unavailable',
                },
                {
                    principal: { kind: 'machine-principal', id: PRINCIPAL_ID },
                    customerId: ALPHA,
                    permissionId: 'crm:contact.write',
                    reasonCode: 'permission-not-in-role',
                },
            ]);
        });
    });

    it('is unauthenticated for invalid tokens and for any binding, principal or customer that is no longer current', async () => {
        await withFixture(async f => {
            f.verifier.mockResolvedValueOnce(undefined);
            await expect(f.decide({ permissionId: 'crm:contact.read' })).resolves.toEqual({ status: 'unauthenticated' });
            await expect(f.decide({ permissionId: 'crm:contact.read', accessToken: '' })).resolves.toEqual({
                status: 'unauthenticated',
            });
            await expect(f.decide({ permissionId: 'crm:contact.read', expectedResource: '*' })).resolves.toEqual({
                status: 'unauthenticated',
            });

            f.verifier.mockRejectedValueOnce(new Error('private verifier detail'));
            await expect(f.decide({ permissionId: 'crm:contact.read' })).resolves.toEqual({
                status: 'temporarily-unavailable',
            });

            f.writer.connectionForInfrastructure.prepare("UPDATE customer_refs SET status = 'suspended' WHERE customer_id = ?").run(ALPHA);
            await expect(f.decide({ permissionId: 'crm:contact.read' })).resolves.toEqual({ status: 'unauthenticated' });
            f.writer.connectionForInfrastructure.prepare("UPDATE customer_refs SET status = 'active' WHERE customer_id = ?").run(ALPHA);

            f.writer.connectionForInfrastructure.prepare('UPDATE service_principals SET is_active = 0').run();
            await expect(f.decide({ permissionId: 'crm:contact.read' })).resolves.toEqual({ status: 'unauthenticated' });
            f.writer.connectionForInfrastructure.prepare('UPDATE service_principals SET is_active = 1').run();

            await expect(f.decide({ permissionId: 'crm:contact.read' })).resolves.toMatchObject({ status: 'allowed' });
            f.run(tx => tx.machinePrincipals.retireBinding(BINDING_ID, PRINCIPAL_ID, 20_000));
            await expect(f.decide({ permissionId: 'crm:contact.read' })).resolves.toEqual({ status: 'unauthenticated' });
        });
    });
});

type Fixture = ReturnType<typeof createFixture>;

const createFixture = (runtime: SqliteApplicationRuntime, writer: SqliteUnitOfWorkAdapter<undefined>) => {
    let claims: MachineAccessTokenClaims = baseClaims();
    const verifier = vi.fn<MachineAccessTokenVerifierPort['verifyMachineAccessToken']>(async () => claims);
    const recordDenial = vi.fn();
    const service = new AuthorizeMachineOperationService({ verifyMachineAccessToken: verifier }, runtime, { now: () => NOW }, {
        record: recordDenial,
    });
    const db = writer.connectionForInfrastructure;

    return {
        runtime,
        writer,
        verifier,
        recordDenial,
        service,
        token: (changes: Partial<MachineAccessTokenClaims>) => {
            claims = Object.freeze({ ...baseClaims(), ...changes });
        },
        decide: (input: Partial<AuthorizeMachineOperationCommand> & Pick<AuthorizeMachineOperationCommand, 'permissionId'>) =>
            service.execute({
                accessToken: 'signed-token',
                expectedResource: CRM,
                target: { kind: 'customer' },
                ...input,
            }),
        run: (work: (tx: IamTransactionPort) => void): void => {
            runtime.runInTransaction(work);
        },
        snapshot: () =>
            JSON.stringify(
                ['outbox_events', 'audit_events', 'sessions', 'service_principal_role_assignments', 'role_permissions'].map(
                    table => db.prepare(`SELECT count(*) AS count FROM ${table}`).get()
                )
            ),
    };
};

const baseClaims = (): MachineAccessTokenClaims =>
    Object.freeze({
        servicePrincipalId: PRINCIPAL_ID,
        bindingId: BINDING_ID,
        resource: CRM,
        permissionIds: Object.freeze(['crm:contact.read', 'crm:contact.write']),
        tokenId: TOKEN_ID,
        issuedAtSeconds: parseUnixTimestampSeconds(10_000),
        notBeforeSeconds: parseUnixTimestampSeconds(10_000),
        expiresAtSeconds: parseUnixTimestampSeconds(10_300),
    });

const withFixture = async (run: (fixture: Fixture) => Promise<void>): Promise<void> => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-machine-decision-'));
    const filename = join(directory, 'iam.sqlite');
    const runtime = new SqliteApplicationRuntime(filename);
    const writer = new SqliteUnitOfWorkAdapter<undefined>(filename, () => undefined);

    try {
        seed(writer, runtime);
        await run(createFixture(runtime, writer));
    } finally {
        writer.close();
        runtime.onApplicationShutdown();
        rmSync(directory, { recursive: true, force: true });
    }
};

const seed = (writer: SqliteUnitOfWorkAdapter<undefined>, runtime: SqliteApplicationRuntime): void => {
    const db = writer.connectionForInfrastructure;
    const customer = db.prepare(
        "INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms) VALUES (?, ?, 'active', 1, 1)"
    );
    customer.run(ALPHA, 'Alpha');
    customer.run(BETA, 'Beta');
    const tenant = db.prepare(
        'INSERT INTO tenant_refs (customer_id, tenant_id, label, status, source_revision, updated_at_ms) VALUES (?, ?, ?, ?, 1, 1)'
    );
    tenant.run(ALPHA, 'paris', 'Paris', 'active');
    tenant.run(ALPHA, 'lyon', 'Lyon', 'suspended');
    db.prepare("INSERT INTO users (user_id, status, security_epoch, created_at_ms, updated_at_ms) VALUES ('operator-1', 'active', 0, 1, 1)").run();
    db.prepare("INSERT INTO platform_operator_bindings (user_id, status, created_at_ms, revoked_at_ms) VALUES ('operator-1', 'active', 1, NULL)").run();

    const catalog = db.prepare(
        'INSERT INTO permission_catalogs (catalog_namespace, resource_identifier, catalog_version, manifest_sha256, imported_at_ms, imported_by_operator_user_id) VALUES (?, ?, 1, ?, 1, ?)'
    );
    catalog.run('crm', CRM, 'a'.repeat(64), 'operator-1');
    catalog.run('erp', ERP, 'b'.repeat(64), 'operator-1');
    const entry = db.prepare('INSERT INTO permission_catalog_entries (catalog_namespace, permission_id) VALUES (?, ?)');

    for (const [namespace, permissionId] of [
        ['crm', 'crm:contact.read'],
        ['crm', 'crm:contact.write'],
        ['crm', 'crm:contact.admin'],
        ['erp', 'erp:invoice.read'],
    ] as const) {
        entry.run(namespace, permissionId);
    }

    runtime.runInTransaction(tx => {
        for (const [catalogNamespace, permissionIds] of [
            ['crm', ['crm:contact.read', 'crm:contact.write']],
            ['erp', ['erp:invoice.read']],
        ] as const) {
            tx.permissionCatalogs.replaceCustomerApproval({
                customerId: ALPHA,
                catalogNamespace,
                permissionIds,
                approvedAtMs: 1,
                approvedByOperatorUserId: 'operator-1',
            });
        }

        tx.machinePrincipals.createPrincipal(PRINCIPAL_ID, ALPHA, 1);
        tx.machinePrincipals.createBinding({
            bindingId: BINDING_ID,
            servicePrincipalId: PRINCIPAL_ID,
            issuer: 'https://keycloak.example.test/realm',
            clientIdentifier: 'provider-client',
            createdAtMs: 1,
        });

        const alphaScope = { kind: 'customer', customerId: ALPHA } as const;
        tx.roles.createRole({ roleId: 'r-allow', name: 'allow', scope: alphaScope, permissionIds: ['crm:contact.read', 'crm:contact.write'], deniedPermissionIds: [], createdAtMs: 1 });
        tx.roles.createRole({ roleId: 'r-deny', name: 'deny', scope: alphaScope, permissionIds: [], deniedPermissionIds: ['crm:contact.write'], createdAtMs: 1 });
        tx.roles.createRole({
            roleId: 'r-paris',
            name: 'paris',
            scope: { kind: 'tenant', tenantKey: PARIS },
            permissionIds: ['crm:contact.read'],
            deniedPermissionIds: [],
            createdAtMs: 1,
        });

        for (const [roleId, scope] of [
            ['r-allow', alphaScope],
            ['r-deny', alphaScope],
            ['r-paris', { kind: 'tenant', tenantKey: PARIS }],
        ] as const) {
            tx.roles.assignRoleToServicePrincipal({ servicePrincipalId: PRINCIPAL_ID, customerId: ALPHA, roleId, scope, createdAtMs: 1 });
        }
    });
};
