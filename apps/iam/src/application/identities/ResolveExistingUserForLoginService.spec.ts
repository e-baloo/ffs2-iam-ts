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
import type { IamTransactionPort, IamUnitOfWorkPort, UserStatus } from '../ports/IamTransactionPort';
import type { VerifiedAuthenticationEvidence } from '../authentication/AuthenticationEvidencePort';
import { ResolveExistingUserForLoginService } from './ResolveExistingUserForLoginService';

const evidence: VerifiedAuthenticationEvidence = Object.freeze({
    issuer: 'https://idp.example.test/realms/customer',
    subject: 'opaque-subject-ForLogin-01',
    proof: Object.freeze({
        version: 1,
        method: 'webauthn',
        uv: true,
        authenticated_at_ms: 10_000,
    }),
    timestampPrecisionMs: 1_000,
});

describe('ResolveExistingUserForLoginService', () => {
    it('resolves an active User by the exact verified issuer and opaque subject', () => {
        const fixture = createFixture({ userId: 'user-existing-1', status: 'active' });

        expect(fixture.service.execute({ verifiedAuthenticationEvidence: evidence })).toEqual({
            status: 'resolved',
            userId: 'user-existing-1',
            userSecurityEpoch: 0,
        });
        expect(fixture.findUserIdByExternalIdentity).toHaveBeenCalledExactlyOnceWith(
            evidence.issuer,
            evidence.subject
        );
        expect(fixture.findUserStatus).toHaveBeenCalledExactlyOnceWith('user-existing-1');
        expect(fixture.findUserSecurityEpoch).toHaveBeenCalledExactlyOnceWith('user-existing-1');
    });

    it('returns the same unavailable result for an unknown external identity', () => {
        const fixture = createFixture({ userId: undefined, status: undefined });

        expect(fixture.service.execute({ verifiedAuthenticationEvidence: evidence })).toEqual({
            status: 'unavailable',
        });
        expect(fixture.findUserStatus).not.toHaveBeenCalled();
    });

    it.each<UserStatus | undefined>(['suspended', 'deleted', undefined])(
        'does not resolve a mapped User with status %s',
        status => {
            const fixture = createFixture({ userId: 'user-existing-1', status });

            expect(fixture.service.execute({ verifiedAuthenticationEvidence: evidence })).toEqual({
                status: 'unavailable',
            });
        }
    );

    it('does not resolve a User when its security epoch cannot be read safely', () => {
        const fixture = createFixture({ userId: 'user-existing-1', status: 'active', securityEpoch: undefined });

        expect(fixture.service.execute({ verifiedAuthenticationEvidence: evidence })).toEqual({
            status: 'unavailable',
        });
    });

    it('rejects malformed or weak evidence before opening the unit of work', () => {
        const runInTransaction = vi.fn();
        const service = new ResolveExistingUserForLoginService({
            runInTransaction,
        } as unknown as IamUnitOfWorkPort);

        expect(() =>
            service.execute({
                verifiedAuthenticationEvidence: {
                    ...evidence,
                    proof: { ...evidence.proof, uv: false as never },
                },
            })
        ).toThrow('Existing-user login resolution command is invalid.');
        expect(runInTransaction).not.toHaveBeenCalled();
    });

    it('does not normalize issuer or subject values before lookup', () => {
        const fixture = createFixture({ userId: undefined, status: undefined });
        const evidenceWithWhitespace = Object.freeze({
            ...evidence,
            issuer: `${evidence.issuer}/`,
            subject: `${evidence.subject} `,
        });

        expect(
            fixture.service.execute({ verifiedAuthenticationEvidence: evidenceWithWhitespace })
        ).toEqual({ status: 'unavailable' });
        expect(fixture.findUserIdByExternalIdentity).toHaveBeenCalledExactlyOnceWith(
            evidenceWithWhitespace.issuer,
            evidenceWithWhitespace.subject
        );
    });
});

const createFixture = (input: {
    readonly userId: string | undefined;
    readonly status: UserStatus | undefined;
    readonly securityEpoch?: number | undefined;
}) => {
    const findUserIdByExternalIdentity = vi.fn(() => input.userId);
    const findUserStatus = vi.fn(() => input.status);
    const findUserSecurityEpoch = vi.fn(() =>
        Object.hasOwn(input, 'securityEpoch') ? input.securityEpoch : 0
    );
    const transaction = {
        identities: { findUserIdByExternalIdentity, findUserStatus, findUserSecurityEpoch },
    } as unknown as IamTransactionPort;
    const unitOfWork = {
        runInTransaction: <T>(operation: (value: IamTransactionPort) => T): T => operation(transaction),
    } as IamUnitOfWorkPort;

    return {
        service: new ResolveExistingUserForLoginService(unitOfWork),
        findUserIdByExternalIdentity,
        findUserStatus,
        findUserSecurityEpoch,
    };
};
