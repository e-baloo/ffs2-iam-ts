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
import { parseServicePrincipalId } from '../../domain/identifiers';
import { AddMachineClientBindingService } from './AddMachineClientBindingService';
import { CreateMachinePrincipalService } from './CreateMachinePrincipalService';
import { RetireMachineClientBindingService } from './RetireMachineClientBindingService';
import { ResolveMachinePrincipalService } from './ResolveMachinePrincipalService';

const ACTIVE_CUSTOMER_ID = '1000000001';
const CUSTOMER_ISSUER = 'https://issuer.example.test/realm';
const auditContext = Object.freeze({
    origin: 'internal' as const,
    actor: Object.freeze({ kind: 'platform-operator' as const, id: 'operator-1' }),
    correlationId: 'machine-registration-1',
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
                auditContext,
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
                auditContext,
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
                auditContext,
            })).toEqual({ status: 'denied', reasonCode: 'customer-unavailable', auditPersisted: true });

            expect(createPrincipal.execute({
                customerId: ACTIVE_CUSTOMER_ID,
                issuer: CUSTOMER_ISSUER,
                clientIdentifier: 'invoice-worker-v1',
                auditContext,
            }).status).toBe('completed');
            expect(createPrincipal.execute({
                customerId: ACTIVE_CUSTOMER_ID,
                issuer: CUSTOMER_ISSUER,
                clientIdentifier: 'invoice-worker-v1',
                auditContext,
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
                auditContext,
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
                auditContext,
            });
            const inactive = createPrincipal.execute({
                customerId: ACTIVE_CUSTOMER_ID,
                issuer: CUSTOMER_ISSUER,
                clientIdentifier: 'inactive-worker-v1',
                auditContext,
            });
            const customerSuspended = createPrincipal.execute({
                customerId: ACTIVE_CUSTOMER_ID,
                issuer: CUSTOMER_ISSUER,
                clientIdentifier: 'customer-suspended-worker-v1',
                auditContext,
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
                auditContext,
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
                auditContext,
            });
            if (initial.status !== 'completed') {
                throw new Error('Expected machine principal creation to complete.');
            }

            const { servicePrincipalId, bindingId: oldBindingId } = initial.value;
            const second = addBinding.execute({
                servicePrincipalId,
                issuer: CUSTOMER_ISSUER,
                clientIdentifier: 'invoice-worker-v2',
                auditContext,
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
                auditContext,
            })).toEqual({ status: 'denied', reasonCode: 'active-binding-limit-reached', auditPersisted: true });

            const retired = retireBinding.execute({ servicePrincipalId, bindingId: oldBindingId, auditContext });
            expect(retired).toEqual({
                status: 'completed',
                value: { servicePrincipalId, bindingId: oldBindingId, retired: true },
            });
            expect(retireBinding.execute({ servicePrincipalId, bindingId: oldBindingId, auditContext })).toEqual({
                status: 'completed',
                value: { servicePrincipalId, bindingId: oldBindingId, retired: false },
            });

            const third = addBinding.execute({
                servicePrincipalId,
                issuer: CUSTOMER_ISSUER,
                clientIdentifier: 'invoice-worker-v3',
                auditContext,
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
                auditContext,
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
                auditContext,
            })).toEqual({ status: 'denied', reasonCode: 'machine-principal-unavailable', auditPersisted: true });

            expect(retireBinding.execute({
                servicePrincipalId: parseServicePrincipalId('018f47a2-7b3c-7def-8abc-1234567890ac'),
                bindingId,
                auditContext,
            })).toEqual({ status: 'denied', reasonCode: 'binding-not-found', auditPersisted: true });

            expect(retireBinding.execute({ servicePrincipalId, bindingId, auditContext }).status).toBe('completed');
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
                auditContext,
            });
            if (created.status !== 'completed') {
                throw new Error('Expected machine principal creation to complete.');
            }

            retireBinding.execute({
                servicePrincipalId: created.value.servicePrincipalId,
                bindingId: created.value.bindingId,
                auditContext,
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
});

const createServices = (runtime: SqliteApplicationRuntime) => {
    const uuidV7 = new NodeUuidV7Adapter();
    const auditEvents = new CatalogMachinePrincipalAuditEventFactoryAdapter(uuidV7);
    const clock = { now: () => parseUnixTimestampSeconds(5_000) };

    return {
        createPrincipal: new CreateMachinePrincipalService(runtime, clock, uuidV7, auditEvents),
        addBinding: new AddMachineClientBindingService(runtime, clock, uuidV7, auditEvents),
        retireBinding: new RetireMachineClientBindingService(runtime, clock, auditEvents),
        resolvePrincipal: new ResolveMachinePrincipalService(runtime),
    };
};

const seedCustomer = (filename: string): void => {
    const writer = new SqliteUnitOfWorkAdapter(filename, () => undefined);

    try {
        writer.connectionForInfrastructure.prepare(`
            INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms)
            VALUES (?, 'Customer Alpha', 'active', 1, 1)
        `).run(ACTIVE_CUSTOMER_ID);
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
