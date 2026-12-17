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

import { buildNumberedPage, normalizeNumberedPageRequest, type NumberedPage, type NumberedPageRequest } from '../pagination/NumberedPage';
import type { IamUnitOfWorkPort } from '../ports/IamTransactionPort';

/** One platform operator as another operator sees it: the User, the binding and its dates; no external identity. */
export type PlatformOperatorListItem = Readonly<{
    user_id: string;
    binding_status: 'active' | 'revoked';
    user_status: 'active' | 'suspended' | 'deleted';
    created_at_ms: number;
    revoked_at_ms: number | null;
}>;

/**
 * Read-only, numbered-page list of every platform-operator binding, active and revoked, oldest first. It does not
 * authorize: the caller must already be an active platform operator through the operator guard (ADR-064), which is
 * all a read needs (no strictly fresh proof). Count and page are read in one transaction. An invalid page request
 * throws. Neither the issuer/subject mapping nor any session data is exposed.
 */
export class ListPlatformOperatorsService {
    constructor(private readonly unitOfWork: IamUnitOfWorkPort) {}

    execute(command: NumberedPageRequest = {}): NumberedPage<PlatformOperatorListItem> {
        const request = normalizeNumberedPageRequest(command);

        return this.unitOfWork.runInTransaction(transaction => {
            const { items, totalItems } = transaction.platformOperators.listPlatformOperators({
                offset: (request.page - 1) * request.page_size,
                limit: request.page_size,
            });

            return buildNumberedPage(
                items.map(operator =>
                    Object.freeze({
                        user_id: operator.userId,
                        binding_status: operator.bindingStatus,
                        user_status: operator.userStatus,
                        created_at_ms: operator.createdAtMs,
                        revoked_at_ms: operator.revokedAtMs ?? null,
                    })
                ),
                totalItems,
                request
            );
        });
    }
}
