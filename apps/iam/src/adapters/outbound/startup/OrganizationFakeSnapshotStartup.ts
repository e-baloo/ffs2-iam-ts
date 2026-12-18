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

import type { OnModuleInit } from '@nestjs/common';
import type { OrganizationResyncResult } from '../../../application/organization/ResyncOrganizationProjectionService';

/**
 * Runs the opt-in fake-snapshot resynchronization once, before the application starts serving. When disabled it
 * does nothing at all. A failed or unreadable snapshot aborts startup rather than serving a half-seeded projection;
 * a snapshot at or below the checkpoint (a restart, or newer data already applied) is not an error. It logs counts
 * only, and names the source as the fake snapshot: it says nothing about real Organization synchronization.
 */
export class OrganizationFakeSnapshotStartup implements OnModuleInit {
    constructor(
        private readonly enabled: boolean,
        private readonly resync: Readonly<{ run(): Promise<OrganizationResyncResult> }>,
        private readonly write: (line: string) => void = line => process.stderr.write(`${line}\n`)
    ) {}

    async onModuleInit(): Promise<void> {
        if (!this.enabled) {
            return;
        }

        const result = await this.resync.run();

        if (result.status === 'failed' || result.status === 'source-unavailable') {
            throw new Error('The Organization fake snapshot could not be applied.');
        }

        try {
            this.write(JSON.stringify({ component: 'iam', type: 'organization-fake-snapshot-bootstrapped', ...result }));
        } catch {
            // Diagnostics are best effort and never undo a completed bootstrap.
        }
    }
}
