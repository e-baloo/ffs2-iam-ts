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
import { OrganizationFakeSnapshotStartup } from './OrganizationFakeSnapshotStartup';

const RESULT = Object.freeze({
    status: 'completed' as const,
    sourceId: 'fake-organization',
    watermark: 1,
    customers: 2,
    tenants: 4,
    results: Object.freeze({ created: 6, 'status-changed': 0, updated: 0, stale: 0, tombstoned: 0, quarantined: 0 }),
    absentCustomers: 0,
    absentTenants: 0,
});

describe('OrganizationFakeSnapshotStartup', () => {
    it('does nothing at all when disabled', async () => {
        const run = vi.fn(async () => RESULT);
        const write = vi.fn();

        await new OrganizationFakeSnapshotStartup(false, { run }, write).onModuleInit();

        expect(run).not.toHaveBeenCalled();
        expect(write).not.toHaveBeenCalled();
    });

    it('runs the bootstrap once when enabled and logs counts only, naming the fake snapshot', async () => {
        const run = vi.fn(async () => RESULT);
        const write = vi.fn();

        await new OrganizationFakeSnapshotStartup(true, { run }, write).onModuleInit();

        expect(run).toHaveBeenCalledTimes(1);
        expect(JSON.parse(write.mock.calls[0]![0] as string)).toEqual({
            component: 'iam',
            type: 'organization-fake-snapshot-bootstrapped',
            ...RESULT,
        });
    });

    it('aborts startup when the snapshot failed or could not be read, but not for a restart or an older snapshot', async () => {
        for (const status of ['failed', 'source-unavailable'] as const) {
            await expect(
                new OrganizationFakeSnapshotStartup(true, { run: async () => ({ ...RESULT, status }) }, () => undefined).onModuleInit()
            ).rejects.toThrow('could not be applied');
        }

        for (const status of ['already-applied', 'stale-snapshot'] as const) {
            await expect(
                new OrganizationFakeSnapshotStartup(true, { run: async () => ({ ...RESULT, status }) }, () => undefined).onModuleInit()
            ).resolves.toBeUndefined();
        }
    });

    it('aborts startup when the bootstrap fails, but never because a log line could not be written', async () => {
        await expect(
            new OrganizationFakeSnapshotStartup(true, {
                run: async () => {
                    throw new Error('rejected');
                },
            }).onModuleInit()
        ).rejects.toThrow('rejected');

        await expect(
            new OrganizationFakeSnapshotStartup(true, { run: async () => RESULT }, () => {
                throw new Error('stderr closed');
            }).onModuleInit()
        ).resolves.toBeUndefined();
    });
});
