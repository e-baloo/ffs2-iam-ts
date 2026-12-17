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

import { KeyObject } from 'node:crypto';
import { decodeProtectedHeader, jwtVerify } from 'jose';
import type {
    OperatorAccessTokenClaims,
    OperatorAccessTokenVerifierPort,
} from '../../../application/ports/OperatorAccessTokenPort';
import { parseUnixTimestampSeconds } from '../../../domain/durations';
import { parseUuidV7 } from '../../../types/UuidV7';
import type { CustomerAccessTokenVerificationKey } from './JoseCustomerAccessTokenVerifierAdapter';

const MAX_OPERATOR_ACCESS_TOKEN_LIFETIME_SECONDS = 60 * 60;
const MAX_TOKEN_LENGTH = 16_384;
/** Exactly these claims: any `cid` (a customer token) or extra claim makes the token foreign to this contract. */
const REQUIRED_CLAIMS = ['iss', 'aud', 'sub', 'sid', 'epoch', 'iat', 'nbf', 'exp'];
const REQUIRED_HEADER = Object.freeze(['alg', 'kid', 'typ']);

export type JoseOperatorAccessTokenVerifierConfiguration = {
    /** The shared trusted IAM issuer; never taken from the token before signature verification. */
    readonly issuer: string;
    /** The trusted operator-only audience. */
    readonly audience: string;
    /** Current and retiring verification keys, each addressed only by a trusted key id. */
    readonly verificationKeys: readonly CustomerAccessTokenVerificationKey[];
};

/** Verifies only the pinned RS256 operator-token contract and never resolves keys remotely. */
export class JoseOperatorAccessTokenVerifierAdapter implements OperatorAccessTokenVerifierPort {
    private readonly verificationKeys: ReadonlyMap<string, KeyObject>;

    constructor(private readonly configuration: JoseOperatorAccessTokenVerifierConfiguration) {
        validateConfiguration(configuration);
        this.verificationKeys = new Map(
            configuration.verificationKeys.map(({ keyId, publicKey }) => [keyId, publicKey] as const)
        );
    }

    async verifyOperatorAccessToken(
        token: string,
        nowSeconds: OperatorAccessTokenClaims['issuedAtSeconds']
    ): Promise<OperatorAccessTokenClaims | undefined> {
        if (
            typeof token !== 'string' ||
            token.length === 0 ||
            token.length > MAX_TOKEN_LENGTH ||
            !Number.isSafeInteger(nowSeconds) ||
            nowSeconds < 0
        ) {
            return undefined;
        }

        try {
            const unverifiedHeader = decodeProtectedHeader(token);

            if (
                !hasExactKeys(unverifiedHeader, REQUIRED_HEADER) ||
                unverifiedHeader.alg !== 'RS256' ||
                unverifiedHeader.typ !== 'JWT' ||
                typeof unverifiedHeader.kid !== 'string' ||
                !/^[A-Za-z0-9._-]{1,128}$/.test(unverifiedHeader.kid)
            ) {
                return undefined;
            }

            const publicKey = this.verificationKeys.get(unverifiedHeader.kid);

            if (publicKey === undefined) {
                return undefined;
            }

            const { payload, protectedHeader } = await jwtVerify(token, publicKey, {
                algorithms: ['RS256'],
                issuer: this.configuration.issuer,
                audience: this.configuration.audience,
                requiredClaims: REQUIRED_CLAIMS,
                currentDate: new Date(nowSeconds * 1_000),
                clockTolerance: 0,
            });

            if (
                !hasExactKeys(protectedHeader, REQUIRED_HEADER) ||
                !hasExactKeys(payload, REQUIRED_CLAIMS) ||
                protectedHeader.alg !== 'RS256' ||
                protectedHeader.kid !== unverifiedHeader.kid ||
                protectedHeader.typ !== 'JWT' ||
                payload.iss !== this.configuration.issuer ||
                payload.aud !== this.configuration.audience ||
                typeof payload.sub !== 'string' ||
                payload.sub.length === 0 ||
                payload.sub.length > 128 ||
                payload.sub !== payload.sub.trim() ||
                typeof payload.sid !== 'string' ||
                !Number.isSafeInteger(payload.epoch) ||
                (payload.epoch as number) < 0 ||
                !Number.isSafeInteger(payload.iat) ||
                !Number.isSafeInteger(payload.nbf) ||
                !Number.isSafeInteger(payload.exp)
            ) {
                return undefined;
            }

            const issuedAtSeconds = parseUnixTimestampSeconds(payload.iat as number);
            const notBeforeSeconds = parseUnixTimestampSeconds(payload.nbf as number);
            const expiresAtSeconds = parseUnixTimestampSeconds(payload.exp as number);
            const lifetimeSeconds = expiresAtSeconds - issuedAtSeconds;

            if (
                notBeforeSeconds !== issuedAtSeconds ||
                issuedAtSeconds > nowSeconds ||
                lifetimeSeconds < 1 ||
                lifetimeSeconds > MAX_OPERATOR_ACCESS_TOKEN_LIFETIME_SECONDS
            ) {
                return undefined;
            }

            return Object.freeze({
                userId: payload.sub,
                sessionId: parseUuidV7(payload.sid),
                userSecurityEpoch: payload.epoch as number,
                issuedAtSeconds,
                notBeforeSeconds,
                expiresAtSeconds,
            });
        } catch {
            return undefined;
        }
    }
}

const validateConfiguration = (configuration: JoseOperatorAccessTokenVerifierConfiguration): void => {
    let issuer: URL;

    try {
        issuer = new URL(configuration.issuer);
    } catch {
        throw new TypeError('IAM operator access-token verifier issuer configuration is invalid.');
    }

    const keyIds = new Set<string>();
    const invalidKey = configuration.verificationKeys.some(({ keyId, publicKey }) => {
        const modulusLength = publicKey instanceof KeyObject ? publicKey.asymmetricKeyDetails?.modulusLength : undefined;
        const invalid =
            !/^[A-Za-z0-9._-]{1,128}$/.test(keyId) ||
            keyIds.has(keyId) ||
            !(publicKey instanceof KeyObject) ||
            publicKey.type !== 'public' ||
            publicKey.asymmetricKeyType !== 'rsa' ||
            !Number.isSafeInteger(modulusLength) ||
            (modulusLength as number) < 2_048;

        keyIds.add(keyId);
        return invalid;
    });

    if (
        issuer.protocol !== 'https:' ||
        issuer.username.length > 0 ||
        issuer.password.length > 0 ||
        issuer.search.length > 0 ||
        issuer.hash.length > 0 ||
        configuration.audience.length === 0 ||
        configuration.audience.length > 256 ||
        configuration.audience !== configuration.audience.trim() ||
        /\s/.test(configuration.audience) ||
        configuration.verificationKeys.length === 0 ||
        configuration.verificationKeys.length > 16 ||
        invalidKey
    ) {
        throw new TypeError('IAM operator access-token verification configuration is invalid.');
    }
};

const hasExactKeys = (value: object, requiredKeys: readonly string[]): boolean => {
    const keys = Object.keys(value);
    return keys.length === requiredKeys.length && requiredKeys.every(key => Object.hasOwn(value, key));
};
