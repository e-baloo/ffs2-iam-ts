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

import { describe, expect, it } from 'vitest';
import { validateExactMachineAudience } from './MachineTokenAudience';

const expectedAudience = 'https://api.example.test/orders';

describe('exact machine resource audience', () => {
    it('accepts exactly the authenticated receiving BC resource', () => {
        expect(validateExactMachineAudience({
            tokenAudienceValues: [expectedAudience],
            expectedAudience,
        })).toEqual({ status: 'accepted', audience: expectedAudience });
    });

    it('rejects a missing, mismatched, or multi-resource audience', () => {
        for (const tokenAudienceValues of [[], ['https://api.example.test/billing'], [expectedAudience, 'iam']]) {
            expect(validateExactMachineAudience({ tokenAudienceValues, expectedAudience })).toEqual({
                status: 'rejected',
                reason: 'audience-not-exact',
            });
        }
    });

    it('compares exact values without normalization or wildcard acceptance', () => {
        expect(validateExactMachineAudience({
            tokenAudienceValues: [`${expectedAudience}/`],
            expectedAudience,
        })).toEqual({ status: 'rejected', reason: 'audience-not-exact' });

        expect(validateExactMachineAudience({
            tokenAudienceValues: ['*'],
            expectedAudience,
        })).toEqual({ status: 'rejected', reason: 'audience-not-exact' });

        expect(validateExactMachineAudience({
            tokenAudienceValues: [expectedAudience],
            expectedAudience: '*',
        })).toEqual({ status: 'rejected', reason: 'invalid-expected-audience' });

        expect(validateExactMachineAudience({
            tokenAudienceValues: [expectedAudience],
            expectedAudience: 'https://api.example.test/*',
        })).toEqual({ status: 'rejected', reason: 'invalid-expected-audience' });
    });

    it('rejects an empty configured audience', () => {
        expect(validateExactMachineAudience({ tokenAudienceValues: [''], expectedAudience })).toEqual({
            status: 'rejected',
            reason: 'audience-not-exact',
        });
        expect(validateExactMachineAudience({ tokenAudienceValues: ['orders'], expectedAudience: '' })).toEqual({
            status: 'rejected',
            reason: 'invalid-expected-audience',
        });
        expect(validateExactMachineAudience({ tokenAudienceValues: ['orders'], expectedAudience: '   ' })).toEqual({
            status: 'rejected',
            reason: 'invalid-expected-audience',
        });
    });
});
