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

import { CustomerIdSchema, ServicePrincipalIdSchema } from '../../domain/identifiers';
import {
    buildNumberedPage,
    normalizeNumberedPageRequest,
    type NumberedPage,
    type NumberedPageRequest,
} from '../pagination/NumberedPage';
import type { IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import type { MachinePrincipalSummary } from '../ports/MachinePrincipalRepositoryPort';
import type { MachineClientBindingItem, MachinePrincipalItem } from '../../contracts/http/MachinePrincipalHttpContract';

export type { MachineClientBindingItem, MachinePrincipalItem };

/**
 * Read-only views of a customer's machine principals and their client bindings, for an operator. It does not
 * authorize: the caller must already be an active platform operator through the operator guard, which is all a
 * read needs. Bindings are a separate page because retired ones are kept forever (ADR-029). A malformed or absent
 * identifier is `undefined`, except that an unknown customer has an empty list. An invalid page request throws.
 */
export class ReadMachinePrincipalsService {
    constructor(private readonly unitOfWork: IamUnitOfWorkPort) {}

    listCustomerPrincipals(
        customerId: string,
        command: NumberedPageRequest = {}
    ): NumberedPage<MachinePrincipalItem> | undefined {
        const request = normalizeNumberedPageRequest(command);
        const parsed = CustomerIdSchema.safeParse(customerId);

        if (!parsed.success) {
            return undefined;
        }

        return this.unitOfWork.runInTransaction(transaction => {
            const { items, totalItems } = transaction.machinePrincipals.listPrincipals(parsed.data, offsetOf(request));

            return buildNumberedPage(items.map(toPrincipalItem), totalItems, request);
        });
    }

    getPrincipal(servicePrincipalId: string): MachinePrincipalItem | undefined {
        const parsed = ServicePrincipalIdSchema.safeParse(servicePrincipalId);

        if (!parsed.success) {
            return undefined;
        }

        return this.unitOfWork.runInTransaction(transaction => {
            const summary = transaction.machinePrincipals.findPrincipalSummary(parsed.data);

            return summary === undefined ? undefined : toPrincipalItem(summary);
        });
    }

    listBindings(
        servicePrincipalId: string,
        command: NumberedPageRequest = {}
    ): NumberedPage<MachineClientBindingItem> | undefined {
        const request = normalizeNumberedPageRequest(command);
        const parsed = ServicePrincipalIdSchema.safeParse(servicePrincipalId);

        if (!parsed.success) {
            return undefined;
        }

        return this.unitOfWork.runInTransaction(transaction => {
            if (transaction.machinePrincipals.findPrincipalSummary(parsed.data) === undefined) {
                return undefined;
            }

            const { items, totalItems } = transaction.machinePrincipals.listBindings(parsed.data, offsetOf(request));

            return buildNumberedPage(
                items.map(binding =>
                    Object.freeze({
                        bindingId: binding.bindingId,
                        issuer: binding.issuer,
                        clientIdentifier: binding.clientIdentifier,
                        createdAtMs: binding.createdAtMs,
                        retiredAtMs: binding.retiredAtMs ?? null,
                    })
                ),
                totalItems,
                request
            );
        });
    }
}

const offsetOf = (request: Required<NumberedPageRequest>) =>
    Object.freeze({ offset: (request.page - 1) * request.pageSize, limit: request.pageSize });

const toPrincipalItem = (summary: MachinePrincipalSummary): MachinePrincipalItem =>
    Object.freeze({
        servicePrincipalId: summary.servicePrincipalId,
        customerId: summary.customerId,
        isActive: summary.isActive,
        createdAtMs: summary.createdAtMs,
        activeBindingCount: summary.activeBindingCount,
    });
