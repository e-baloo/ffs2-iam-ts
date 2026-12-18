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

import type { OrganizationDirectoryPort } from '../../../application/ports/OrganizationDirectoryPort';
import type {
    OrganizationSnapshot,
    OrganizationSnapshotSourcePort,
} from '../../../application/ports/OrganizationSnapshotSourcePort';

/**
 * The versioned fake dataset as a snapshot source: its fixed revision is the watermark, so a restart with the same
 * data is `already-applied` and changed data needs a higher revision (see `FAKE_ORGANIZATION_SNAPSHOT_REVISION`).
 */
export class FakeOrganizationSnapshotSourceAdapter implements OrganizationSnapshotSourcePort {
    readonly sourceId = 'fake-organization';

    constructor(
        private readonly directory: OrganizationDirectoryPort,
        private readonly watermark: number
    ) {}

    async openSnapshot(): Promise<OrganizationSnapshot> {
        return Object.freeze({
            watermark: this.watermark,
            listCustomers: request => this.directory.listCustomers(request),
            listTenants: (customerId, request) => this.directory.listTenants(customerId, request),
        });
    }
}
