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

export const MAX_MEMBERSHIP_DISPLAY_LABEL_LENGTH = 100;

/** Control, format, surrogate, private-use and unassigned code points, plus every separator except U+0020. */
const FORBIDDEN_CHARACTER = /[\p{C}\p{Zl}\p{Zp}]|[^\S ]/u;

/**
 * A customer-chosen display label for one member of that customer: human text only, never an identifier, never an
 * authorization key and never a link between Users (accounts are not merged by name). It is NFC-normalized, has no
 * leading/trailing/repeated spaces and no control or invisible characters, and is 1–100 code points. This is a
 * conservative provisional rule; the exact Unicode set of display labels is not frozen by an approved decision.
 */
export const parseMembershipDisplayLabel = (value: unknown): string => {
    if (typeof value !== 'string') {
        throw new TypeError('Membership display label is invalid.');
    }

    const label = value.normalize('NFC');
    const length = [...label].length;

    if (
        length < 1 ||
        length > MAX_MEMBERSHIP_DISPLAY_LABEL_LENGTH ||
        label !== label.trim() ||
        label.includes('  ') ||
        FORBIDDEN_CHARACTER.test(label)
    ) {
        throw new TypeError('Membership display label is invalid.');
    }

    return label;
};
