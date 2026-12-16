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

/** ADR-029: positive integer `page` (default 1) and `page_size` 10–100 (default 25); invalid values are rejected. */
export type NumberedPageRequest = Readonly<{ page?: number; page_size?: number }>;

export type NumberedPage<T> = Readonly<{
    items: readonly T[];
    pagination: Readonly<{ page: number; page_size: number; total_items: number; total_pages: number }>;
}>;

export const MIN_PAGE_SIZE = 10;
export const MAX_PAGE_SIZE = 100;
export const DEFAULT_PAGE_SIZE = 25;

/** Throws on anything outside the contract, including offsets that leave the safe-integer range. */
export const normalizeNumberedPageRequest = (request: NumberedPageRequest): Required<NumberedPageRequest> => {
    const page = request.page ?? 1;
    const page_size = request.page_size ?? DEFAULT_PAGE_SIZE;

    if (
        !Number.isSafeInteger(page) ||
        page < 1 ||
        !Number.isSafeInteger(page_size) ||
        page_size < MIN_PAGE_SIZE ||
        page_size > MAX_PAGE_SIZE ||
        !Number.isSafeInteger((page - 1) * page_size + page_size)
    ) {
        throw new TypeError('Numbered page request is invalid.');
    }

    return Object.freeze({ page, page_size });
};

export const buildNumberedPage = <T>(
    items: readonly T[],
    totalItems: number,
    request: Required<NumberedPageRequest>
): NumberedPage<T> => {
    if (!Number.isSafeInteger(totalItems) || totalItems < 0) {
        throw new RangeError('Total item count is invalid.');
    }

    return Object.freeze({
        items: Object.freeze([...items]),
        pagination: Object.freeze({
            page: request.page,
            page_size: request.page_size,
            total_items: totalItems,
            total_pages: Math.ceil(totalItems / request.page_size),
        }),
    });
};
