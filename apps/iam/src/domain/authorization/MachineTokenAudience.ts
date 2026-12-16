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

export type ExactMachineAudienceInput = {
    /** Audience values extracted by a token verifier; this function does not parse or verify tokens. */
    readonly tokenAudienceValues: readonly string[];
    /** Must be derived from the authenticated receiving-BC identity, never from request data. */
    readonly expectedAudience: string;
};

export type ExactMachineAudienceResult =
    | Readonly<{ status: 'accepted'; audience: string }>
    | Readonly<{ status: 'rejected'; reason: 'invalid-expected-audience' | 'audience-not-exact' }>;

const INVALID_EXPECTED_AUDIENCE: ExactMachineAudienceResult = Object.freeze({
    status: 'rejected',
    reason: 'invalid-expected-audience',
});

const AUDIENCE_NOT_EXACT: ExactMachineAudienceResult = Object.freeze({
    status: 'rejected',
    reason: 'audience-not-exact',
});

/** Validates one opaque, exact resource identifier without imposing a BC-specific URI grammar. */
export const isValidMachineResourceIdentifier = (value: unknown): value is string =>
    typeof value === 'string' &&
    value.length > 0 &&
    value.length <= 256 &&
    value === value.trim() &&
    !/\s/.test(value) &&
    !value.includes('*');

/** Enforces one exact machine resource audience without choosing its wire format or identifier grammar. */
export const validateExactMachineAudience = (
    input: ExactMachineAudienceInput
): ExactMachineAudienceResult => {
    if (!isValidMachineResourceIdentifier(input?.expectedAudience)) {
        return INVALID_EXPECTED_AUDIENCE;
    }

    if (
        !Array.isArray(input.tokenAudienceValues) ||
        input.tokenAudienceValues.length !== 1 ||
        typeof input.tokenAudienceValues[0] !== 'string'
    ) {
        return AUDIENCE_NOT_EXACT;
    }

    return input.tokenAudienceValues[0] === input.expectedAudience
        ? Object.freeze({ status: 'accepted', audience: input.expectedAudience })
        : AUDIENCE_NOT_EXACT;
};
