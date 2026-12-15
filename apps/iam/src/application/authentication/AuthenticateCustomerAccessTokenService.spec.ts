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
import { parseUnixTimestampSeconds } from '../../domain/durations';
import { parseCustomerId } from '../../domain/identifiers';
import type { CustomerAccessTokenClaims, CustomerAccessTokenVerifierPort } from '../ports/CustomerAccessTokenPort';
import type { IamTransactionPort, IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import type { SynchronousTransactionResult } from '../ports/UnitOfWorkPort';
import type { CustomerSessionRecord } from '../ports/SessionRepositoryPort';
import { parseUuidV7 } from '../../types/UuidV7';
import { AuthenticateCustomerAccessTokenService } from './AuthenticateCustomerAccessTokenService';

const TOKEN = 'synthetic-iam-access-token';
const USER_ID = 'user-synthetic-1';
const SESSION_ID = parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890ad');
const CUSTOMER_ID = parseCustomerId('1000000001');
const TOKEN_CLAIMS: CustomerAccessTokenClaims = Object.freeze({
    userId: USER_ID,
    sessionId: SESSION_ID,
    customerId: CUSTOMER_ID,
    userSecurityEpoch: 7,
    issuedAtSeconds: parseUnixTimestampSeconds(100),
    notBeforeSeconds: parseUnixTimestampSeconds(100),
    expiresAtSeconds: parseUnixTimestampSeconds(115),
});

describe('AuthenticateCustomerAccessTokenService', () => {
    it('authenticates only against the matching current session and does not record activity', async () => {
        const fixture = createFixture();

        await expect(fixture.service.execute({ accessToken: TOKEN })).resolves.toEqual({
            status: 'authenticated',
            principal: {
                userId: USER_ID,
                sessionId: SESSION_ID,
                customerId: CUSTOMER_ID,
                userSecurityEpoch: 7,
                accessTokenExpiresAtMs: 115_000,
                sessionVersion: 3,
                authenticationConnectionId: 'human-connection-v1',
                authenticationEvidence: fixture.session?.authenticationEvidence,
            },
        });
        expect(fixture.accessTokens.verifyCustomerAccessToken).toHaveBeenCalledExactlyOnceWith(
            TOKEN,
            parseUnixTimestampSeconds(101)
        );
        expect(fixture.transaction.sessions.findCustomerSession).toHaveBeenCalledExactlyOnceWith(SESSION_ID);
        expect(fixture.transaction.sessions.recordAuthorizedActivity).not.toHaveBeenCalled();
    });

    it('accepts a refreshed token bounded by the current durable idle deadline', async () => {
        const fixture = createFixture({
            claims: { expiresAtSeconds: parseUnixTimestampSeconds(125) },
            session: { idleExpiresAtMs: 130_000 },
        });

        await expect(fixture.service.execute({ accessToken: TOKEN })).resolves.toMatchObject({
            status: 'authenticated',
            principal: { accessTokenExpiresAtMs: 125_000 },
        });
    });

    it('does not open a persistence transaction when cryptographic verification fails', async () => {
        const fixture = createFixture({ validToken: false });

        await expect(fixture.service.execute({ accessToken: TOKEN })).resolves.toEqual({ status: 'unauthenticated' });
        expect(fixture.runInTransaction).not.toHaveBeenCalled();
    });

    it.each([
        { name: 'a missing session', options: { session: null } },
        { name: 'a revoked session', options: { session: { revokedAtMs: 101_000 } } },
        { name: 'an inactive User', options: { userStatus: 'suspended' as const } },
        { name: 'a changed current User epoch', options: { currentSecurityEpoch: 8 } },
        { name: 'an epoch mismatch between token and session', options: { claims: { userSecurityEpoch: 8 } } },
        { name: 'a different User binding', options: { claims: { userId: 'user-other' } } },
        { name: 'a different customer binding', options: { claims: { customerId: parseCustomerId('1000000002') } } },
        { name: 'a not-yet-created session', options: { session: { createdAtMs: 102_000 } } },
        { name: 'an idle-expired session', options: { session: { idleExpiresAtMs: 101_000 } } },
        { name: 'an absolute-expired session', options: { session: { absoluteExpiresAtMs: 101_000 } } },
        { name: 'a suspended customer membership', options: { membershipStatus: 'suspended' as const } },
        { name: 'an inactive customer', options: { customerStatus: 'suspended' as const } },
        { name: 'a session without verified evidence', options: { session: { authenticationEvidence: null } } },
        { name: 'a token exceeding its session creation deadline', options: { claims: { expiresAtSeconds: parseUnixTimestampSeconds(121) } } },
    ])('fails closed for $name', async ({ options }) => {
        const fixture = createFixture(options);

        await expect(fixture.service.execute({ accessToken: TOKEN })).resolves.toEqual({ status: 'unauthenticated' });
        expect(fixture.transaction.sessions.recordAuthorizedActivity).not.toHaveBeenCalled();
    });

    it('rechecks expiry inside the transaction if verification takes time', async () => {
        const fixture = createFixture({
            onVerify: () => fixture.setNowSeconds(115),
        });

        await expect(fixture.service.execute({ accessToken: TOKEN })).resolves.toEqual({ status: 'unauthenticated' });
    });
});

interface FixtureOptions {
    readonly validToken?: boolean;
    readonly nowSeconds?: number;
    readonly session?: Partial<CustomerSessionRecord> | null;
    readonly userStatus?: 'active' | 'suspended' | 'deleted';
    readonly currentSecurityEpoch?: number;
    readonly membershipStatus?: 'active' | 'suspended';
    readonly customerStatus?: 'active' | 'suspended' | 'deleted';
    readonly claims?: Partial<CustomerAccessTokenClaims>;
    readonly onVerify?: () => void;
}

const createFixture = (options: FixtureOptions = {}) => {
    let nowSeconds = options.nowSeconds ?? 101;
    const claims = Object.freeze({ ...TOKEN_CLAIMS, ...options.claims });
    const session: CustomerSessionRecord | undefined =
        options.session === null
            ? undefined
            : Object.freeze({
                  sessionId: SESSION_ID,
                  userId: USER_ID,
                  customerId: CUSTOMER_ID,
                  userSecurityEpoch: 7,
                  createdAtMs: 100_000,
                  idleTimeoutMs: 20_000,
                  absoluteExpiresAtMs: 200_000,
                  authenticationConnectionId: 'human-connection-v1',
                  lastActivityAtMs: 100_000,
                  idleExpiresAtMs: 120_000,
                  revokedAtMs: null,
                  version: 3,
                  authenticationEvidence: Object.freeze({
                      proof: Object.freeze({
                          version: 1 as const,
                          method: 'webauthn' as const,
                          uv: true as const,
                          authenticated_at_ms: 99_000,
                      }),
                      timestampPrecisionMs: 1_000,
                  }),
                  ...options.session,
              });
    const transaction = {
        identities: {
            findUserStatus: vi.fn(() => options.userStatus ?? 'active'),
            findUserSecurityEpoch: vi.fn(() => options.currentSecurityEpoch ?? 7),
        },
        memberships: {
            findCustomerMembership: vi.fn(() =>
                options.membershipStatus === undefined
                    ? { userId: USER_ID, customerId: CUSTOMER_ID, status: 'active' as const }
                    : { userId: USER_ID, customerId: CUSTOMER_ID, status: options.membershipStatus }
            ),
            findCustomerStatus: vi.fn(() => options.customerStatus ?? 'active'),
        },
        sessions: {
            findCustomerSession: vi.fn((_sessionId: string) => session),
            recordAuthorizedActivity: vi.fn(),
        },
    } as unknown as IamTransactionPort;
    const runInTransaction = vi.fn();
    const unitOfWork: IamUnitOfWorkPort = {
        runInTransaction<T>(operation: (current: IamTransactionPort) => SynchronousTransactionResult<T>): T {
            runInTransaction();
            return operation(transaction);
        },
    };
    const accessTokens: CustomerAccessTokenVerifierPort = {
        verifyCustomerAccessToken: vi.fn(async () => {
            options.onVerify?.();
            return options.validToken === false ? undefined : claims;
        }),
    };
    const service = new AuthenticateCustomerAccessTokenService(accessTokens, unitOfWork, {
        now: () => parseUnixTimestampSeconds(nowSeconds),
    });

    return {
        service,
        accessTokens,
        unitOfWork,
        runInTransaction,
        transaction,
        session,
        setNowSeconds(value: number) {
            nowSeconds = value;
        },
    };
};
