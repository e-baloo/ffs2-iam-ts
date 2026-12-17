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

import { numberedPageSchema } from '../../contracts/http/CommonHttpContract';
import { PlatformOperatorItemSchema } from '../../contracts/http/OperatorAdministrationHttpContract';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { SqliteApplicationRuntime } from '../../adapters/outbound/sqlite/SqliteApplicationRuntime';
import { SqliteUnitOfWorkAdapter } from '../../adapters/outbound/sqlite/SqliteUnitOfWorkAdapter';
import { ListPlatformOperatorsService } from './ListPlatformOperatorsService';

describe('ListPlatformOperatorsService', () => {
    it('lists every binding, active and revoked, oldest first, with the User status and no identity data', () => {
        withFixture(({ service }) => {
            const page = service.execute();

            expect(page.pagination).toEqual({ page: 1, page_size: 25, total_items: 4, total_pages: 1 });
            expect(page.items).toEqual([
                { user_id: 'op-a', binding_status: 'active', user_status: 'active', created_at_ms: 100, revoked_at_ms: null },
                { user_id: 'op-b', binding_status: 'active', user_status: 'suspended', created_at_ms: 100, revoked_at_ms: null },
                { user_id: 'op-c', binding_status: 'revoked', user_status: 'active', created_at_ms: 200, revoked_at_ms: 900 },
                { user_id: 'op-d', binding_status: 'active', user_status: 'active', created_at_ms: 300, revoked_at_ms: null },
            ]);
            expect(JSON.stringify(page)).not.toMatch(/issuer|subject|session|plain/);
            expect(numberedPageSchema(PlatformOperatorItemSchema).safeParse(page).success).toBe(true);
        });
    });

    it('paginates with ADR-029 semantics and counts the total in the same read', () => {
        withFixture(({ service, addOperators }) => {
            addOperators(26);

            const first = service.execute({ page: 1, page_size: 10 });
            const last = service.execute({ page: 3, page_size: 10 });

            expect(first.items).toHaveLength(10);
            expect(first.pagination).toEqual({ page: 1, page_size: 10, total_items: 30, total_pages: 3 });
            expect(last.items).toHaveLength(10);
            expect(service.execute({ page: 4, page_size: 10 }).items).toEqual([]);
            expect(new Set([...first.items, ...last.items].map(item => item.user_id)).size).toBe(20);
        });
    });

    it('rejects an invalid page request instead of clamping it', () => {
        withFixture(({ service }) => {
            for (const request of [{ page: 0 }, { page: 1.5 }, { page_size: 9 }, { page_size: 101 }]) {
                expect(() => service.execute(request)).toThrow(TypeError);
            }
        });
    });
});

const withFixture = (run: (fixture: { service: ListPlatformOperatorsService; addOperators: (count: number) => void }) => void): void => {
    const directory = mkdtempSync(join(tmpdir(), 'ffs2-operator-list-'));
    const filename = join(directory, 'iam.sqlite');
    const runtime = new SqliteApplicationRuntime(filename);
    const writer = new SqliteUnitOfWorkAdapter<undefined>(filename, () => undefined);
    const db = writer.connectionForInfrastructure;

    try {
        const user = db.prepare('INSERT INTO users (user_id, status, security_epoch, created_at_ms, updated_at_ms) VALUES (?, ?, 0, 1, 1)');
        const binding = db.prepare('INSERT INTO platform_operator_bindings (user_id, status, created_at_ms, revoked_at_ms) VALUES (?, ?, ?, ?)');

        for (const [userId, userStatus, bindingStatus, createdAtMs, revokedAtMs] of [
            ['op-d', 'active', 'active', 300, null],
            ['op-b', 'suspended', 'active', 100, null],
            ['op-a', 'active', 'active', 100, null],
            ['op-c', 'active', 'revoked', 200, 900],
            ['plain', 'active', null, 0, null],
        ] as const) {
            user.run(userId, userStatus);

            if (bindingStatus !== null) {
                binding.run(userId, bindingStatus, createdAtMs, revokedAtMs);
            }
        }

        run({
            service: new ListPlatformOperatorsService(runtime),
            addOperators: count => {
                for (let index = 0; index < count; index += 1) {
                    const userId = `extra-${index.toString().padStart(3, '0')}`;

                    user.run(userId, 'active');
                    binding.run(userId, 'active', 1_000 + index, null);
                }
            },
        });
    } finally {
        writer.close();
        runtime.onApplicationShutdown();
        rmSync(directory, { recursive: true, force: true });
    }
};
