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
import { afterEach, describe, expect, it } from 'vitest';
import { NodeUuidV7Adapter } from '../../adapters/outbound/crypto/NodeUuidV7Adapter';
import { CatalogMachinePrincipalAuditEventFactoryAdapter } from '../../adapters/outbound/audit/CatalogMachinePrincipalAuditEventFactoryAdapter';
import { SqliteApplicationRuntime } from '../../adapters/outbound/sqlite/SqliteApplicationRuntime';
import { SqliteUnitOfWorkAdapter } from '../../adapters/outbound/sqlite/SqliteUnitOfWorkAdapter';
import { parseUnixTimestampSeconds } from '../../domain/durations';
import { parseCustomerId, parseServicePrincipalId } from '../../domain/identifiers';
import { parseUuidV7 } from '../../types/UuidV7';
import { AddMachineClientBindingService } from './AddMachineClientBindingService';
import { CreateMachinePrincipalService } from './CreateMachinePrincipalService';
import { RetireMachineClientBindingService } from './RetireMachineClientBindingService';
import { RetireMachinePrincipalService } from './RetireMachinePrincipalService';
import { ResolveMachinePrincipalService } from './ResolveMachinePrincipalService';

const ACTIVE_CUSTOMER_ID = '1000000001';
const CUSTOMER_ISSUER = 'https://issuer.example.test/realm';
const OPERATOR_ID = 'operator-1';
const OPERATOR_SESSION_ID = '018f47a2-7b3c-7def-8abc-00000000b001';
const NOW_MS = 5_000_000;
// Authenticated at 4 900 000 ms: 100 000 ms old at the fixed clock, so strictly fresher than PT5M.
const operator = Object.freeze({
    userId: OPERATOR_ID,
    sessionId: parseUuidV7(OPERATOR_SESSION_ID),
    customerId: parseCustomerId(ACTIVE_CUSTOMER_ID),
    userSecurityEpoch: 0,
    accessTokenExpiresAtMs: 5_500_000,
    sessionVersion: 0,
    authenticationConnectionId: 'test-connection',
    authenticationEvidence: Object.freeze({
        proof: Object.freeze({ version: 1, method: 'webauthn', uv: true, authenticated_at_ms: 4_900_000 }),
        timestampPrecisionMs: 1_000,
    }),
});

const temporaryDirectories: string[] = [];

afterEach(() => {
    for (const directory of temporaryDirectories.splice(0)) {
        rmSync(directory, { recursive: true, force: true });
    }
});

describe('machine principal application services', () => {
    it('creates the customer-bound principal and first exact client binding atomically with both audit events', () => {
        withRuntime((runtime, filename) => {
            const { createPrincipal } = createServices(runtime);
            seedCustomer(filename);

            const result = createPrincipal.execute({
                customerId: ACTIVE_CUSTOMER_ID,
                issuer: CUSTOMER_ISSUER,
                clientIdentifier: 'invoice-worker-v1',
                authenticatedOperator: operator,
            });

            expect(result.status).toBe('completed');

            if (result.status !== 'completed') {
                throw new Error('Expected machine principal creation to complete.');
            }

            const { servicePrincipalId, bindingId } = result.value;
            expect(runtime.runInTransaction(transaction => transaction.machinePrincipals.findPrincipal(servicePrincipalId)))
                .toMatchObject({
                    servicePrincipalId,
                    customerId: ACTIVE_CUSTOMER_ID,
                    isActive: true,
                    customerStatus: 'active',
                });
            expect(runtime.runInTransaction(transaction => transaction.machinePrincipals.findBinding(bindingId)))
                .toMatchObject({
                    bindingId,
                    servicePrincipalId,
                    issuer: CUSTOMER_ISSUER,
                    clientIdentifier: 'invoice-worker-v1',
                });

            const reader = new SqliteUnitOfWorkAdapter(filename, () => undefined);

            try {
                expect(
                    reader.connectionForInfrastructure.prepare(`
                        SELECT action, subject_type, subject_id, customer_id, machine_principal_id
                        FROM audit_events ORDER BY rowid
                    `).all()
                ).toEqual([
                    {
                        action: 'machine.principal.created',
                        subject_type: 'machine-principal',
                        subject_id: servicePrincipalId,
                        customer_id: ACTIVE_CUSTOMER_ID,
                        machine_principal_id: null,
                    },
                    {
                        action: 'machine.binding.created',
                        subject_type: 'machine-binding',
                        subject_id: bindingId,
                        customer_id: ACTIVE_CUSTOMER_ID,
                        machine_principal_id: servicePrincipalId,
                    },
                ]);
                const payloads = reader.connectionForInfrastructure
                    .prepare('SELECT payload_json FROM outbox_events ORDER BY rowid')
                    .all() as readonly { readonly payload_json: string }[];
                expect(payloads).toHaveLength(2);
                expect(payloads.map(row => JSON.parse(row.payload_json).action)).toEqual([
                    'machine.principal.created',
                    'machine.binding.created',
                ]);
                expect(JSON.stringify(payloads)).not.toMatch(/issuer\.example|invoice-worker|client-secret|bearer-token/i);
            } finally {
                reader.close();
            }
        });
    });

    it('rolls principal, binding and the first audit event back if the second required audit write fails', () => {
        withRuntime((runtime, filename) => {
            seedCustomer(filename);
            const connection = new SqliteUnitOfWorkAdapter(filename, () => undefined);

            try {
                connection.connectionForInfrastructure.exec(`
                    CREATE TRIGGER reject_machine_binding_audit
                    BEFORE INSERT ON audit_events
                    WHEN NEW.action = 'machine.binding.created'
                    BEGIN
                        SELECT RAISE(FAIL, 'audit store unavailable');
                    END;
                `);
            } finally {
                connection.close();
            }

            expect(() => createServices(runtime).createPrincipal.execute({
                customerId: ACTIVE_CUSTOMER_ID,
                issuer: CUSTOMER_ISSUER,
                clientIdentifier: 'invoice-worker-v1',
                authenticatedOperator: operator,
            })).toThrow('audit store unavailable');

            const reader = new SqliteUnitOfWorkAdapter(filename, () => undefined);

            try {
                expect(reader.connectionForInfrastructure.prepare('SELECT count(*) AS count FROM service_principals').get())
                    .toEqual({ count: 0 });
                expect(reader.connectionForInfrastructure.prepare('SELECT count(*) AS count FROM machine_client_bindings').get())
                    .toEqual({ count: 0 });
                expect(reader.connectionForInfrastructure.prepare('SELECT count(*) AS count FROM audit_events').get())
                    .toEqual({ count: 0 });
                expect(reader.connectionForInfrastructure.prepare('SELECT count(*) AS count FROM outbox_events').get())
                    .toEqual({ count: 0 });
            } finally {
                reader.close();
            }
        });
    });

    it('audits missing-customer and duplicate exact client identity denials without creating partial principals', () => {
        withRuntime((runtime, filename) => {
            seedCustomer(filename);
            const { createPrincipal } = createServices(runtime);

            expect(createPrincipal.execute({
                customerId: '1000000002',
                issuer: CUSTOMER_ISSUER,
                clientIdentifier: 'missing-customer-worker',
                authenticatedOperator: operator,
            })).toEqual({ status: 'denied', reasonCode: 'customer-unavailable', auditPersisted: true });

            expect(createPrincipal.execute({
                customerId: ACTIVE_CUSTOMER_ID,
                issuer: CUSTOMER_ISSUER,
                clientIdentifier: 'invoice-worker-v1',
                authenticatedOperator: operator,
            }).status).toBe('completed');
            expect(createPrincipal.execute({
                customerId: ACTIVE_CUSTOMER_ID,
                issuer: CUSTOMER_ISSUER,
                clientIdentifier: 'invoice-worker-v1',
                authenticatedOperator: operator,
            })).toEqual({ status: 'denied', reasonCode: 'client-identity-already-bound', auditPersisted: true });

            const reader = new SqliteUnitOfWorkAdapter(filename, () => undefined);

            try {
                expect(reader.connectionForInfrastructure.prepare('SELECT count(*) AS count FROM service_principals').get())
                    .toEqual({ count: 1 });
                expect(reader.connectionForInfrastructure.prepare('SELECT count(*) AS count FROM machine_client_bindings').get())
                    .toEqual({ count: 1 });
                expect(reader.connectionForInfrastructure.prepare(`
                    SELECT action, reason_code, subject_type, customer_id
                    FROM audit_events
                    WHERE action = 'machine.principal.creation_denied'
                    ORDER BY rowid
                `).all()).toEqual([
                    {
                        action: 'machine.principal.creation_denied',
                        reason_code: 'customer-unavailable',
                        subject_type: null,
                        customer_id: null,
                    },
                    {
                        action: 'machine.principal.creation_denied',
                        reason_code: 'client-identity-already-bound',
                        subject_type: null,
                        customer_id: null,
                    },
                ]);
            } finally {
                reader.close();
            }
        });
    });

    it('resolves an exact provider-verified identity only while its binding, principal and customer are active', () => {
        withRuntime((runtime, filename) => {
            seedCustomer(filename);
            const { createPrincipal, resolvePrincipal } = createServices(runtime);
            const created = createPrincipal.execute({
                customerId: ACTIVE_CUSTOMER_ID,
                issuer: CUSTOMER_ISSUER,
                clientIdentifier: 'invoice-worker-v1',
                authenticatedOperator: operator,
            });

            if (created.status !== 'completed') {
                throw new Error('Expected machine principal creation to complete.');
            }

            const identity = Object.freeze({ issuer: CUSTOMER_ISSUER, clientIdentifier: 'invoice-worker-v1' });
            expect(resolvePrincipal.execute({ verifiedClientIdentity: identity })).toEqual({
                status: 'resolved',
                servicePrincipalId: created.value.servicePrincipalId,
                bindingId: created.value.bindingId,
                customerId: ACTIVE_CUSTOMER_ID,
            });
            expect(resolvePrincipal.execute({
                verifiedClientIdentity: { issuer: CUSTOMER_ISSUER, clientIdentifier: 'Invoice-worker-v1' },
            })).toEqual({ status: 'unavailable' });
            expect(resolvePrincipal.execute({
                verifiedClientIdentity: { issuer: 'https://other.example.test/realm', clientIdentifier: 'invoice-worker-v1' },
            })).toEqual({ status: 'unavailable' });

            const reader = new SqliteUnitOfWorkAdapter(filename, () => undefined);

            try {
                expect(reader.connectionForInfrastructure.prepare('SELECT count(*) AS count FROM audit_events').get())
                    .toEqual({ count: 2 });
            } finally {
                reader.close();
            }
        });
    });

    it('collapses retired bindings, inactive principals and unavailable customers to one outcome', () => {
        withRuntime((runtime, filename) => {
            seedCustomer(filename);
            const { createPrincipal, retireBinding, resolvePrincipal } = createServices(runtime);
            const retired = createPrincipal.execute({
                customerId: ACTIVE_CUSTOMER_ID,
                issuer: CUSTOMER_ISSUER,
                clientIdentifier: 'retired-worker-v1',
                authenticatedOperator: operator,
            });
            const inactive = createPrincipal.execute({
                customerId: ACTIVE_CUSTOMER_ID,
                issuer: CUSTOMER_ISSUER,
                clientIdentifier: 'inactive-worker-v1',
                authenticatedOperator: operator,
            });
            const customerSuspended = createPrincipal.execute({
                customerId: ACTIVE_CUSTOMER_ID,
                issuer: CUSTOMER_ISSUER,
                clientIdentifier: 'customer-suspended-worker-v1',
                authenticatedOperator: operator,
            });

            if (
                retired.status !== 'completed' ||
                inactive.status !== 'completed' ||
                customerSuspended.status !== 'completed'
            ) {
                throw new Error('Expected machine principal creation to complete.');
            }

            retireBinding.execute({
                servicePrincipalId: retired.value.servicePrincipalId,
                bindingId: retired.value.bindingId,
                authenticatedOperator: operator,
            });

            const writer = new SqliteUnitOfWorkAdapter(filename, () => undefined);
            try {
                writer.connectionForInfrastructure.prepare(`
                    UPDATE service_principals SET is_active = 0 WHERE service_principal_id = ?
                `).run(inactive.value.servicePrincipalId);
            } finally {
                writer.close();
            }

            expect(resolvePrincipal.execute({
                verifiedClientIdentity: { issuer: CUSTOMER_ISSUER, clientIdentifier: 'retired-worker-v1' },
            })).toEqual({ status: 'unavailable' });
            expect(resolvePrincipal.execute({
                verifiedClientIdentity: { issuer: CUSTOMER_ISSUER, clientIdentifier: 'inactive-worker-v1' },
            })).toEqual({ status: 'unavailable' });
            expect(resolvePrincipal.execute({
                verifiedClientIdentity: {
                    issuer: CUSTOMER_ISSUER,
                    clientIdentifier: 'customer-suspended-worker-v1',
                },
            })).toEqual({
                status: 'resolved',
                servicePrincipalId: customerSuspended.value.servicePrincipalId,
                bindingId: customerSuspended.value.bindingId,
                customerId: ACTIVE_CUSTOMER_ID,
            });

            const customerWriter = new SqliteUnitOfWorkAdapter(filename, () => undefined);
            try {
                customerWriter.connectionForInfrastructure.prepare(`
                    UPDATE customer_refs SET status = 'suspended' WHERE customer_id = ?
                `).run(ACTIVE_CUSTOMER_ID);
            } finally {
                customerWriter.close();
            }

            expect(resolvePrincipal.execute({
                verifiedClientIdentity: { issuer: CUSTOMER_ISSUER, clientIdentifier: 'retired-worker-v1' },
            })).toEqual({ status: 'unavailable' });
            expect(resolvePrincipal.execute({
                verifiedClientIdentity: { issuer: CUSTOMER_ISSUER, clientIdentifier: 'inactive-worker-v1' },
            })).toEqual({ status: 'unavailable' });
            expect(resolvePrincipal.execute({
                verifiedClientIdentity: {
                    issuer: CUSTOMER_ISSUER,
                    clientIdentifier: 'customer-suspended-worker-v1',
                },
            })).toEqual({ status: 'unavailable' });
        });
    });

    it('rejects malformed resolution commands without disclosing provider identity values', () => {
        withRuntime(runtime => {
            const { resolvePrincipal } = createServices(runtime);

            expect(() => resolvePrincipal.execute({
                verifiedClientIdentity: { issuer: ' ', clientIdentifier: 'worker' },
            })).toThrow('Machine principal resolution command is invalid.');
            expect(() => resolvePrincipal.execute({
                verifiedClientIdentity: { issuer: 'https://issuer.example.test/realm\0secret', clientIdentifier: 'worker' },
            })).toThrow('Machine principal resolution command is invalid.');
        });
    });

    it('caps active bindings at two, allows overlap rotation, retires terminally and treats repeated retirement as a no-op', () => {
        withRuntime((runtime, filename) => {
            seedCustomer(filename);
            const { createPrincipal, addBinding, retireBinding } = createServices(runtime);
            const initial = createPrincipal.execute({
                customerId: ACTIVE_CUSTOMER_ID,
                issuer: CUSTOMER_ISSUER,
                clientIdentifier: 'invoice-worker-v1',
                authenticatedOperator: operator,
            });
            if (initial.status !== 'completed') {
                throw new Error('Expected machine principal creation to complete.');
            }

            const { servicePrincipalId, bindingId: oldBindingId } = initial.value;
            const second = addBinding.execute({
                servicePrincipalId,
                issuer: CUSTOMER_ISSUER,
                clientIdentifier: 'invoice-worker-v2',
                authenticatedOperator: operator,
            });
            expect(second.status).toBe('completed');
            if (second.status !== 'completed') {
                throw new Error('Expected overlap binding creation to complete.');
            }
            const overlapBindingId = second.value.bindingId;

            expect(addBinding.execute({
                servicePrincipalId,
                issuer: CUSTOMER_ISSUER,
                clientIdentifier: 'invoice-worker-v3',
                authenticatedOperator: operator,
            })).toEqual({ status: 'denied', reasonCode: 'active-binding-limit-reached', auditPersisted: true });

            const retired = retireBinding.execute({ servicePrincipalId, bindingId: oldBindingId, authenticatedOperator: operator });
            expect(retired).toEqual({
                status: 'completed',
                value: { servicePrincipalId, bindingId: oldBindingId, retired: true },
            });
            expect(retireBinding.execute({ servicePrincipalId, bindingId: oldBindingId, authenticatedOperator: operator })).toEqual({
                status: 'completed',
                value: { servicePrincipalId, bindingId: oldBindingId, retired: false },
            });

            const third = addBinding.execute({
                servicePrincipalId,
                issuer: CUSTOMER_ISSUER,
                clientIdentifier: 'invoice-worker-v3',
                authenticatedOperator: operator,
            });
            expect(third.status).toBe('completed');
            expect(runtime.runInTransaction(transaction => transaction.machinePrincipals.countActiveBindings(servicePrincipalId)))
                .toBe(2);
            expect(runtime.runInTransaction(transaction => transaction.machinePrincipals.findBinding(oldBindingId)))
                .toMatchObject({ retiredAtMs: expect.any(Number), bindingId: oldBindingId });
            const overlapBinding = runtime.runInTransaction(transaction =>
                transaction.machinePrincipals.findBinding(overlapBindingId)
            );
            expect(overlapBinding).toMatchObject({ bindingId: overlapBindingId });
            expect(overlapBinding).not.toHaveProperty('retiredAtMs');

            const retiredBinding = runtime.runInTransaction(transaction =>
                transaction.machinePrincipals.findBinding(oldBindingId)
            );
            expect(retiredBinding?.retiredAtMs).toBeGreaterThanOrEqual(retiredBinding?.createdAtMs ?? 0);

            const reader = new SqliteUnitOfWorkAdapter(filename, () => undefined);
            try {
                expect(reader.connectionForInfrastructure.prepare(`
                    SELECT count(*) AS count FROM audit_events WHERE action = 'machine.binding.retired'
                `).get()).toEqual({ count: 1 });
            } finally {
                reader.close();
            }
        });
    });

    it('denies binding changes for unavailable principals and retires only a binding owned by the requested principal', () => {
        withRuntime((runtime, filename) => {
            seedCustomer(filename);
            const { createPrincipal, addBinding, retireBinding } = createServices(runtime);
            const created = createPrincipal.execute({
                customerId: ACTIVE_CUSTOMER_ID,
                issuer: CUSTOMER_ISSUER,
                clientIdentifier: 'batch-worker-v1',
                authenticatedOperator: operator,
            });
            if (created.status !== 'completed') {
                throw new Error('Expected machine principal creation to complete.');
            }

            const { servicePrincipalId, bindingId } = created.value;
            const writer = new SqliteUnitOfWorkAdapter(filename, () => undefined);
            try {
                writer.connectionForInfrastructure
                    .prepare('UPDATE service_principals SET is_active = 0 WHERE service_principal_id = ?')
                    .run(servicePrincipalId);
            } finally {
                writer.close();
            }

            expect(addBinding.execute({
                servicePrincipalId,
                issuer: CUSTOMER_ISSUER,
                clientIdentifier: 'batch-worker-v2',
                authenticatedOperator: operator,
            })).toEqual({ status: 'denied', reasonCode: 'machine-principal-unavailable', auditPersisted: true });

            expect(retireBinding.execute({
                servicePrincipalId: parseServicePrincipalId('018f47a2-7b3c-7def-8abc-1234567890ac'),
                bindingId,
                authenticatedOperator: operator,
            })).toEqual({ status: 'denied', reasonCode: 'binding-not-found', auditPersisted: true });

            expect(retireBinding.execute({ servicePrincipalId, bindingId, authenticatedOperator: operator }).status).toBe('completed');
        });
    });

    it('does not append a binding deletion event or physically delete a retired binding', () => {
        withRuntime((runtime, filename) => {
            seedCustomer(filename);
            const { createPrincipal, retireBinding } = createServices(runtime);
            const created = createPrincipal.execute({
                customerId: ACTIVE_CUSTOMER_ID,
                issuer: CUSTOMER_ISSUER,
                clientIdentifier: 'report-worker-v1',
                authenticatedOperator: operator,
            });
            if (created.status !== 'completed') {
                throw new Error('Expected machine principal creation to complete.');
            }

            retireBinding.execute({
                servicePrincipalId: created.value.servicePrincipalId,
                bindingId: created.value.bindingId,
                authenticatedOperator: operator,
            });

            const reader = new SqliteUnitOfWorkAdapter(filename, () => undefined);

            try {
                expect(reader.connectionForInfrastructure.prepare('SELECT count(*) AS count FROM machine_client_bindings').get())
                    .toEqual({ count: 1 });
                expect(reader.connectionForInfrastructure.prepare(`
                    SELECT action FROM audit_events WHERE action LIKE 'machine.binding.%' ORDER BY rowid
                `).all()).toEqual([
                    { action: 'machine.binding.created' },
                    { action: 'machine.binding.retired' },
                ]);
            } finally {
                reader.close();
            }
        });
    });

    it('attributes successes to the platform operator and the http origin, and denies callers without current authority', () => {
        withRuntime((runtime, filename) => {
            seedCustomer(filename);
            const { createPrincipal, addBinding, retireBinding } = createServices(runtime);
            const created = createPrincipal.execute({
                customerId: ACTIVE_CUSTOMER_ID,
                issuer: CUSTOMER_ISSUER,
                clientIdentifier: 'authority-worker-v1',
                authenticatedOperator: operator,
                origin: 'http',
            });
            if (created.status !== 'completed') {
                throw new Error('Expected machine principal creation to complete.');
            }

            const { servicePrincipalId, bindingId } = created.value;
            const staleProof = Object.freeze({
                ...operator,
                authenticationEvidence: Object.freeze({
                    proof: Object.freeze({ ...operator.authenticationEvidence.proof, authenticated_at_ms: 4_700_000 }),
                    timestampPrecisionMs: 1_000,
                }),
            });
            const callers = [undefined, { userId: 'forged' }, { ...operator, userId: 'ghost' }, staleProof];

            for (const authenticatedOperator of callers) {
                expect(
                    createPrincipal.execute({
                        customerId: ACTIVE_CUSTOMER_ID,
                        issuer: CUSTOMER_ISSUER,
                        clientIdentifier: 'denied-v1',
                        authenticatedOperator,
                    })
                ).toEqual({ status: 'denied', reasonCode: 'actor-not-authorized', auditPersisted: true });
                expect(
                    addBinding.execute({
                        servicePrincipalId,
                        issuer: CUSTOMER_ISSUER,
                        clientIdentifier: 'denied-v2',
                        authenticatedOperator,
                    })
                ).toMatchObject({ status: 'denied', reasonCode: 'actor-not-authorized' });
                expect(retireBinding.execute({ servicePrincipalId, bindingId, authenticatedOperator })).toMatchObject({
                    status: 'denied',
                    reasonCode: 'actor-not-authorized',
                });
            }

            // Nothing changed: still one principal, one binding, and the binding is not retired.
            expect(runtime.runInTransaction(transaction => transaction.machinePrincipals.countActiveBindings(servicePrincipalId))).toBe(1);
            expect(runtime.runInTransaction(transaction => transaction.machinePrincipals.findBinding(bindingId)?.retiredAtMs)).toBeUndefined();

            const reader = new SqliteUnitOfWorkAdapter(filename, () => undefined);

            try {
                const rows = reader.connectionForInfrastructure
                    .prepare('SELECT action, reason_code, actor_kind, actor_id, origin FROM audit_events ORDER BY rowid')
                    .all() as readonly Record<string, unknown>[];

                expect(rows.slice(0, 2)).toEqual([
                    { action: 'machine.principal.created', reason_code: 'completed', actor_kind: 'platform-operator', actor_id: OPERATOR_ID, origin: 'http' },
                    { action: 'machine.binding.created', reason_code: 'completed', actor_kind: 'platform-operator', actor_id: OPERATOR_ID, origin: 'http' },
                ]);
                const denials = rows.slice(2);
                expect(denials).toHaveLength(12);
                expect(new Set(denials.map(row => row.reason_code))).toEqual(new Set(['actor-not-authorized']));
                // `forged` and `undefined` have no actor, the ghost is a plain `user` and the stale proof is a real operator.
                expect(denials.slice(0, 3).map(row => row.actor_kind)).toEqual([null, null, null]);
                expect(denials.slice(6, 9).map(row => row.actor_kind)).toEqual(['user', 'user', 'user']);
                expect(denials.slice(9, 12).map(row => row.actor_kind)).toEqual(['platform-operator', 'platform-operator', 'platform-operator']);
                expect(JSON.stringify(rows)).not.toMatch(/issuer\.example|authority-worker|denied-v/);
            } finally {
                reader.close();
            }
        });
    });

    it('retires a principal with its active bindings atomically, auditing the principal and each binding it closed (ADR-096)', () => {
        withRuntime((runtime, filename) => {
            seedCustomer(filename);
            const { createPrincipal, addBinding, retirePrincipal, resolvePrincipal } = createServices(runtime);
            const created = createPrincipal.execute({
                customerId: ACTIVE_CUSTOMER_ID,
                issuer: CUSTOMER_ISSUER,
                clientIdentifier: 'retiring-v1',
                authenticatedOperator: operator,
            });
            if (created.status !== 'completed') {
                throw new Error('Expected machine principal creation to complete.');
            }

            const { servicePrincipalId, bindingId } = created.value;
            const overlap = addBinding.execute({
                servicePrincipalId,
                issuer: CUSTOMER_ISSUER,
                clientIdentifier: 'retiring-v2',
                authenticatedOperator: operator,
            });
            if (overlap.status !== 'completed') {
                throw new Error('Expected the overlap binding to be added.');
            }

            expect(retirePrincipal.execute({ servicePrincipalId, authenticatedOperator: operator, origin: 'http' })).toEqual({
                status: 'completed',
                value: { servicePrincipalId, retired: true, retiredBindingCount: 2 },
            });

            const state = runtime.runInTransaction(transaction => ({
                principal: transaction.machinePrincipals.findPrincipal(servicePrincipalId),
                active: transaction.machinePrincipals.countActiveBindings(servicePrincipalId),
                first: transaction.machinePrincipals.findBinding(bindingId)?.retiredAtMs,
                second: transaction.machinePrincipals.findBinding(overlap.value.bindingId)?.retiredAtMs,
            }));
            expect(state.principal).toMatchObject({ isActive: false });
            expect(state.active).toBe(0);
            expect(state.first).toBe(NOW_MS);
            expect(state.second).toBe(NOW_MS);
            for (const clientIdentifier of ['retiring-v1', 'retiring-v2']) {
                expect(resolvePrincipal.execute({ verifiedClientIdentity: { issuer: CUSTOMER_ISSUER, clientIdentifier } })).toEqual({
                    status: 'unavailable',
                });
            }
            expect(
                addBinding.execute({
                    servicePrincipalId,
                    issuer: CUSTOMER_ISSUER,
                    clientIdentifier: 'retiring-v3',
                    authenticatedOperator: operator,
                })
            ).toMatchObject({ status: 'denied', reasonCode: 'machine-principal-unavailable' });

            // A repeat is a no-op: no second principal event and no change.
            expect(retirePrincipal.execute({ servicePrincipalId, authenticatedOperator: operator })).toEqual({
                status: 'completed',
                value: { servicePrincipalId, retired: false, retiredBindingCount: 0 },
            });

            const reader = new SqliteUnitOfWorkAdapter(filename, () => undefined);

            try {
                const rows = reader.connectionForInfrastructure
                    .prepare(
                        `SELECT action, reason_code, actor_kind, actor_id, origin, subject_type, subject_id, customer_id, machine_principal_id
                         FROM audit_events WHERE action IN ('machine.principal.retired', 'machine.binding.retired', 'machine.principal.retirement_denied')
                         ORDER BY rowid`
                    )
                    .all();

                expect(rows).toEqual([
                    {
                        action: 'machine.principal.retired',
                        reason_code: 'completed',
                        actor_kind: 'platform-operator',
                        actor_id: OPERATOR_ID,
                        origin: 'http',
                        subject_type: 'machine-principal',
                        subject_id: servicePrincipalId,
                        customer_id: ACTIVE_CUSTOMER_ID,
                        machine_principal_id: null,
                    },
                    ...[bindingId, overlap.value.bindingId].map(id => ({
                        action: 'machine.binding.retired',
                        reason_code: 'completed',
                        actor_kind: 'platform-operator',
                        actor_id: OPERATOR_ID,
                        origin: 'http',
                        subject_type: 'machine-binding',
                        subject_id: id,
                        customer_id: ACTIVE_CUSTOMER_ID,
                        machine_principal_id: servicePrincipalId,
                    })),
                ]);
                expect(
                    reader.connectionForInfrastructure.prepare('SELECT count(*) AS count FROM service_principals').get()
                ).toEqual({ count: 1 });
                expect(JSON.stringify(rows)).not.toMatch(/issuer\.example|retiring-v/);
            } finally {
                reader.close();
            }
        });
    });

    it('retires a principal of a suspended customer, so containment never waits for the customer', () => {
        withRuntime((runtime, filename) => {
            seedCustomer(filename);
            const { createPrincipal, retirePrincipal } = createServices(runtime);
            // The operator's own session customer stays active; only the principal's customer is suspended.
            const writer = new SqliteUnitOfWorkAdapter(filename, () => undefined);
            try {
                writer.connectionForInfrastructure
                    .prepare(
                        "INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms) VALUES ('1000000002', 'Customer Beta', 'active', 1, 1)"
                    )
                    .run();
            } finally {
                writer.close();
            }

            const created = createPrincipal.execute({
                customerId: '1000000002',
                issuer: CUSTOMER_ISSUER,
                clientIdentifier: 'suspended-customer-v1',
                authenticatedOperator: operator,
            });
            if (created.status !== 'completed') {
                throw new Error('Expected machine principal creation to complete.');
            }

            const suspender = new SqliteUnitOfWorkAdapter(filename, () => undefined);
            try {
                suspender.connectionForInfrastructure
                    .prepare("UPDATE customer_refs SET status = 'suspended' WHERE customer_id = '1000000002'")
                    .run();
            } finally {
                suspender.close();
            }

            expect(
                retirePrincipal.execute({ servicePrincipalId: created.value.servicePrincipalId, authenticatedOperator: operator })
            ).toMatchObject({ status: 'completed', value: { retired: true, retiredBindingCount: 1 } });
        });
    });

    it('denies a caller without current authority and an unknown principal, auditing both without a target and changing nothing', () => {
        withRuntime((runtime, filename) => {
            seedCustomer(filename);
            const { createPrincipal, retirePrincipal } = createServices(runtime);
            const created = createPrincipal.execute({
                customerId: ACTIVE_CUSTOMER_ID,
                issuer: CUSTOMER_ISSUER,
                clientIdentifier: 'kept-v1',
                authenticatedOperator: operator,
            });
            if (created.status !== 'completed') {
                throw new Error('Expected machine principal creation to complete.');
            }

            const { servicePrincipalId } = created.value;
            const staleProof = Object.freeze({
                ...operator,
                authenticationEvidence: Object.freeze({
                    proof: Object.freeze({ ...operator.authenticationEvidence.proof, authenticated_at_ms: 4_700_000 }),
                    timestampPrecisionMs: 1_000,
                }),
            });

            for (const authenticatedOperator of [undefined, { userId: 'forged' }, { ...operator, userId: 'ghost' }, staleProof]) {
                expect(retirePrincipal.execute({ servicePrincipalId, authenticatedOperator })).toEqual({
                    status: 'denied',
                    reasonCode: 'actor-not-authorized',
                    auditPersisted: true,
                });
            }

            expect(
                retirePrincipal.execute({
                    servicePrincipalId: parseServicePrincipalId('018f47a2-7b3c-7def-8abc-1234567890ee'),
                    authenticatedOperator: operator,
                })
            ).toEqual({ status: 'denied', reasonCode: 'principal-not-found', auditPersisted: true });
            expect(() => retirePrincipal.execute({ servicePrincipalId: 'not-an-id', authenticatedOperator: operator })).toThrow();

            expect(runtime.runInTransaction(transaction => transaction.machinePrincipals.findPrincipal(servicePrincipalId))).toMatchObject({
                isActive: true,
            });
            expect(runtime.runInTransaction(transaction => transaction.machinePrincipals.countActiveBindings(servicePrincipalId))).toBe(1);

            const reader = new SqliteUnitOfWorkAdapter(filename, () => undefined);

            try {
                const rows = reader.connectionForInfrastructure
                    .prepare(
                        `SELECT reason_code, actor_kind, origin, subject_type, subject_id, customer_id, machine_principal_id
                         FROM audit_events WHERE action = 'machine.principal.retirement_denied' ORDER BY rowid`
                    )
                    .all() as readonly Record<string, unknown>[];

                expect(rows.map(row => row.reason_code)).toEqual([
                    'actor-not-authorized',
                    'actor-not-authorized',
                    'actor-not-authorized',
                    'actor-not-authorized',
                    'principal-not-found',
                ]);
                expect(rows.map(row => row.actor_kind)).toEqual([null, null, 'user', 'platform-operator', 'platform-operator']);

                for (const row of rows) {
                    expect(row).toMatchObject({ subject_type: null, subject_id: null, customer_id: null, machine_principal_id: null });
                }
            } finally {
                reader.close();
            }
        });
    });

    it('rejects a negative or fractional provider clock bound', () => {
        withRuntime(runtime => {
            const uuidV7 = new NodeUuidV7Adapter();
            const auditEvents = new CatalogMachinePrincipalAuditEventFactoryAdapter(uuidV7);
            const clock = { now: () => parseUnixTimestampSeconds(5_000) };

            for (const bound of [-1, 1.5, Number.NaN]) {
                expect(() => new CreateMachinePrincipalService(runtime, clock, uuidV7, auditEvents, bound)).toThrow(RangeError);
                expect(() => new AddMachineClientBindingService(runtime, clock, uuidV7, auditEvents, bound)).toThrow(RangeError);
                expect(() => new RetireMachineClientBindingService(runtime, clock, auditEvents, bound)).toThrow(RangeError);
                expect(() => new RetireMachinePrincipalService(runtime, clock, auditEvents, bound)).toThrow(RangeError);
            }
        });
    });
});

const createServices = (runtime: SqliteApplicationRuntime) => {
    const uuidV7 = new NodeUuidV7Adapter();
    const auditEvents = new CatalogMachinePrincipalAuditEventFactoryAdapter(uuidV7);
    const clock = { now: () => parseUnixTimestampSeconds(5_000) };

    return {
        createPrincipal: new CreateMachinePrincipalService(runtime, clock, uuidV7, auditEvents, 0),
        addBinding: new AddMachineClientBindingService(runtime, clock, uuidV7, auditEvents, 0),
        retireBinding: new RetireMachineClientBindingService(runtime, clock, auditEvents, 0),
        retirePrincipal: new RetireMachinePrincipalService(runtime, clock, auditEvents, 0),
        resolvePrincipal: new ResolveMachinePrincipalService(runtime),
    };
};

const seedCustomer = (filename: string): void => {
    const writer = new SqliteUnitOfWorkAdapter(filename, () => undefined);

    try {
        const db = writer.connectionForInfrastructure;
        db.prepare(`
            INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms)
            VALUES (?, 'Customer Alpha', 'active', 1, 1)
        `).run(ACTIVE_CUSTOMER_ID);
        db.prepare("INSERT INTO users (user_id, status, security_epoch, created_at_ms, updated_at_ms) VALUES (?, 'active', 0, 1, 1)").run(OPERATOR_ID);
        db.prepare("INSERT INTO platform_operator_bindings (user_id, status, created_at_ms, revoked_at_ms) VALUES (?, 'active', 1, NULL)").run(OPERATOR_ID);
        db.prepare("INSERT INTO customer_memberships (user_id, customer_id, status, created_at_ms, updated_at_ms) VALUES (?, ?, 'active', 1, 1)").run(OPERATOR_ID, ACTIVE_CUSTOMER_ID);
        db.prepare(`
            INSERT INTO sessions (
                session_id, user_id, customer_id, user_security_epoch, created_at_ms, last_activity_at_ms,
                idle_timeout_ms, idle_expires_at_ms, absolute_expires_at_ms, revoked_at_ms, version, authentication_connection_id
            ) VALUES (?, ?, ?, 0, 100000, 100000, 5900000, 6000000, 7000000, NULL, 0, 'test-connection')
        `).run(OPERATOR_SESSION_ID, OPERATOR_ID, ACTIVE_CUSTOMER_ID);
        db.prepare(`
            INSERT INTO session_authentication_evidence (
                session_id, proof_version, proof_method, proof_user_verified, authenticated_at_ms, timestamp_precision_ms
            ) VALUES (?, 1, 'webauthn', 1, 4900000, 1000)
        `).run(OPERATOR_SESSION_ID);
    } finally {
        writer.close();
    }
};

const withRuntime = (run: (runtime: SqliteApplicationRuntime, filename: string) => void): void => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-iam-machine-services-'));
    temporaryDirectories.push(directory);
    const filename = join(directory, 'iam.sqlite');
    const runtime = new SqliteApplicationRuntime(filename);

    try {
        run(runtime, filename);
    } finally {
        runtime.onApplicationShutdown();
    }
};
