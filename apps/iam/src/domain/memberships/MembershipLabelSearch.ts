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

export const MIN_MEMBERSHIP_SEARCH_LENGTH = 2;
export const MAX_MEMBERSHIP_SEARCH_LENGTH = 100;

const FORBIDDEN_CHARACTER = /[\p{C}\p{Zl}\p{Zp}]|[^\S ]/u;

/**
 * Search folding: Unicode-decomposed with combining marks removed, then lower-cased. Case and accents are
 * therefore ignored (`Zoë` matches `zoe`), nothing else is: no stemming, no transliteration, no wildcard.
 */
export const foldMembershipSearchText = (value: string): string =>
    value.normalize('NFD').replace(/\p{M}/gu, '').toLowerCase();

/**
 * A plain-text search term for member display labels, returned folded for substring comparison. It is 2–100
 * code points, trimmed, with no control or invisible characters. `%`, `_`, quotes and every other character are
 * literal: a term is never a pattern. An invalid term throws; it is never truncated or repaired.
 */
export const parseMembershipSearchQuery = (value: unknown): string => {
    if (typeof value !== 'string') {
        throw new TypeError('Membership search query is invalid.');
    }

    const query = value.normalize('NFC');
    const length = [...query].length;

    if (
        length < MIN_MEMBERSHIP_SEARCH_LENGTH ||
        length > MAX_MEMBERSHIP_SEARCH_LENGTH ||
        query !== query.trim() ||
        FORBIDDEN_CHARACTER.test(query)
    ) {
        throw new TypeError('Membership search query is invalid.');
    }

    return foldMembershipSearchText(query);
};
