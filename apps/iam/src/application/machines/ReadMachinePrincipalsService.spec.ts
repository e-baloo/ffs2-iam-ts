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
import { describe, expect, it } from 'vitest';
import { SqliteApplicationRuntime } from '../../adapters/outbound/sqlite/SqliteApplicationRuntime';
import { SqliteUnitOfWorkAdapter } from '../../adapters/outbound/sqlite/SqliteUnitOfWorkAdapter';
import { parseCustomerId, parseMachineClientBindingId, parseServicePrincipalId } from '../../domain/identifiers';
import {
    MachineClientBindingItemSchema,
    MachinePrincipalItemSchema,
} from '../../contracts/http/MachinePrincipalHttpContract';
import { numberedPageSchema } from '../../contracts/http/CommonHttpContract';
import { ReadMachinePrincipalsService } from './ReadMachinePrincipalsService';

const ALPHA = '1000000001';
const BETA = '1000000002';
const id = (n: number): string => `018f47a2-7b3c-7def-8abc-${n.toString(16).padStart(12, '0')}`;
const ISSUER = 'https://issuer.example.test/realm';

describe('ReadMachinePrincipalsService', () => {
    it('lists a customer’s principals as ordered numbered pages with their active binding counts', () => {
        withFixture(({ service }) => {
            const first = service.listCustomerPrincipals(ALPHA, { pageSize: 10 });

            expect(first?.pagination).toEqual({ page: 1, pageSize: 10, totalItems: 12, totalPages: 2 });
            expect(first?.items.map(item => item.servicePrincipalId)).toEqual(
                Array.from({ length: 10 }, (_, i) => id(0x100 + i))
            );
            expect(first?.items[0]).toEqual({
                servicePrincipalId: id(0x100),
                customerId: ALPHA,
                isActive: true,
                createdAtMs: 1_000,
                activeBindingCount: 2,
            });
            expect(first?.items[1]).toMatchObject({ activeBindingCount: 0 }); // its only binding is retired
            expect(service.listCustomerPrincipals(ALPHA, { page: 2, pageSize: 10 })?.items).toHaveLength(2);
            expect(service.listCustomerPrincipals(ALPHA, { page: 3, pageSize: 10 })?.items).toEqual([]);
            // Another customer's principals never appear, and an unknown customer is an empty list rather than absent.
            expect(service.listCustomerPrincipals(BETA)?.items.map(item => item.customerId)).toEqual([BETA]);
            expect(service.listCustomerPrincipals('1000000009')).toMatchObject({ items: [], pagination: { totalItems: 0 } });
            expect(service.listCustomerPrincipals('not-a-customer')).toBeUndefined();
        });
    });

    it('reads one principal, and treats malformed and absent ids alike', () => {
        withFixture(({ service }) => {
            expect(service.getPrincipal(id(0x100))).toMatchObject({ customerId: ALPHA, activeBindingCount: 2 });
            expect(service.getPrincipal(id(0x999))).toBeUndefined();
            expect(service.getPrincipal('nope')).toBeUndefined();
            expect(service.getPrincipal('')).toBeUndefined();
        });
    });

    it('pages every binding, retired ones included, with exact client identities and no secret field', () => {
        withFixture(({ service }) => {
            const page = service.listBindings(id(0x100));

            expect(page?.pagination.totalItems).toBe(3);
            expect(page?.items).toEqual([
                {
                    bindingId: id(0x201),
                    issuer: ISSUER,
                    clientIdentifier: 'worker-a-v1',
                    createdAtMs: 1_000,
                    retiredAtMs: 3_000,
                },
                {
                    bindingId: id(0x202),
                    issuer: ISSUER,
                    clientIdentifier: 'worker-a-v2',
                    createdAtMs: 2_000,
                    retiredAtMs: null,
                },
                {
                    bindingId: id(0x203),
                    issuer: ISSUER,
                    clientIdentifier: 'worker-a-v3',
                    createdAtMs: 2_500,
                    retiredAtMs: null,
                },
            ]);
            expect(Object.keys(page?.items[0] ?? {}).sort()).toEqual([
                'bindingId',
                'clientIdentifier',
                'createdAtMs',
                'issuer',
                'retiredAtMs',
            ]);
            expect(service.listBindings(id(0x101))?.items).toHaveLength(1);
            expect(service.listBindings(id(0x999))).toBeUndefined();
            expect(service.listBindings('nope')).toBeUndefined();
        });
    });

    it('returns exactly what the HTTP contract schemas describe', () => {
        withFixture(({ service }) => {
            const principals = service.listCustomerPrincipals(ALPHA, { pageSize: 10 });
            const bindings = service.listBindings(id(0x100));

            expect(numberedPageSchema(MachinePrincipalItemSchema).safeParse(principals).success).toBe(true);
            expect(MachinePrincipalItemSchema.safeParse(service.getPrincipal(id(0x100))).success).toBe(true);
            expect(numberedPageSchema(MachineClientBindingItemSchema).safeParse(bindings).success).toBe(true);
        });
    });

    it('rejects an invalid page request', () => {
        withFixture(({ service }) => {
            for (const request of [{ page: 0 }, { pageSize: 9 }, { pageSize: 101 }, { page: 1.5 }]) {
                expect(() => service.listCustomerPrincipals(ALPHA, request)).toThrow(TypeError);
                expect(() => service.listBindings(id(0x100), request)).toThrow(TypeError);
            }
        });
    });
});

const withFixture = (run: (fixture: { service: ReadMachinePrincipalsService }) => void): void => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-machine-read-'));
    const filename = join(directory, 'iam.sqlite');
    const runtime = new SqliteApplicationRuntime(filename);
    const writer = new SqliteUnitOfWorkAdapter<undefined>(filename, () => undefined);

    try {
        const db = writer.connectionForInfrastructure;

        for (const customerId of [ALPHA, BETA]) {
            db.prepare(
                "INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms) VALUES (?, 'C', 'active', 1, 1)"
            ).run(customerId);
        }

        runtime.runInTransaction(transaction => {
            const repository = transaction.machinePrincipals;
            // Twelve principals for ALPHA created one second apart, one for BETA.
            for (let index = 0; index < 12; index += 1) {
                repository.createPrincipal(parseServicePrincipalId(id(0x100 + index)), parseCustomerId(ALPHA), 1_000 + index);
            }
            repository.createPrincipal(parseServicePrincipalId(id(0x150)), parseCustomerId(BETA), 1_000);

            const bind = (bindingId: number, principal: number, clientIdentifier: string, createdAtMs: number) =>
                repository.createBinding({
                    bindingId: parseMachineClientBindingId(id(bindingId)),
                    servicePrincipalId: parseServicePrincipalId(id(principal)),
                    issuer: ISSUER,
                    clientIdentifier,
                    createdAtMs,
                });
            bind(0x201, 0x100, 'worker-a-v1', 1_000);
            bind(0x202, 0x100, 'worker-a-v2', 2_000);
            repository.retireBinding(parseMachineClientBindingId(id(0x201)), parseServicePrincipalId(id(0x100)), 3_000);
            bind(0x203, 0x100, 'worker-a-v3', 2_500);
            bind(0x204, 0x101, 'worker-b-v1', 1_001);
            repository.retireBinding(parseMachineClientBindingId(id(0x204)), parseServicePrincipalId(id(0x101)), 2_000);
        });

        run({ service: new ReadMachinePrincipalsService(runtime) });
    } finally {
        writer.close();
        runtime.onApplicationShutdown();
        rmSync(directory, { recursive: true, force: true });
    }
};
