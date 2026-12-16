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
import { decodeProtectedHeader, SignJWT, jwtVerify } from 'jose';
import type {
    MachineAccessTokenClaims,
    MachineAccessTokenRuntimePort,
} from '../../../application/ports/MachineAccessTokenPort';
import {
    MACHINE_ACCESS_TOKEN_CLOCK_TOLERANCE_SECONDS,
    MACHINE_ACCESS_TOKEN_LIFETIME_SECONDS,
    MachineAccessTokenClaimsSchema,
} from '../../../application/ports/MachineAccessTokenPort';
import { parseMachineTokenScope, serializeMachineTokenScope } from '../../../domain/authorization/MachineTokenScope';
import { isValidMachineResourceIdentifier } from '../../../domain/authorization/MachineTokenAudience';
import { parseUnixTimestampSeconds } from '../../../domain/durations';
import { parseMachineClientBindingId, parseServicePrincipalId } from '../../../domain/identifiers';
import { parseUuidV7 } from '../../../types/UuidV7';
import type { CustomerAccessTokenVerificationKey } from './JoseCustomerAccessTokenVerifierAdapter';

const MAX_TOKEN_LENGTH = 16_384;
const REQUIRED_HEADER_KEYS = Object.freeze(['alg', 'kid', 'typ']);
const REQUIRED_PAYLOAD_KEYS = Object.freeze(['iss', 'aud', 'sub', 'bid', 'scope', 'jti', 'iat', 'nbf', 'exp']);

export type JoseMachineAccessTokenConfiguration = {
    readonly issuer: string;
    readonly keyId?: string;
    readonly privateKey?: KeyObject;
    readonly verificationKeys?: readonly CustomerAccessTokenVerificationKey[];
};

/** Signs and verifies the distinct IAM machine access-token profile using only local trusted keys. */
export class JoseMachineAccessTokenAdapter implements MachineAccessTokenRuntimePort {
    private readonly verificationKeys: ReadonlyMap<string, KeyObject>;

    constructor(private readonly configuration: JoseMachineAccessTokenConfiguration) {
        validateConfiguration(configuration);
        this.verificationKeys = new Map(
            (configuration.verificationKeys ?? []).map(({ keyId, publicKey }) => [keyId, publicKey] as const)
        );
    }

    get hasMachineSigner(): boolean {
        return this.configuration.privateKey !== undefined;
    }

    get hasMachineVerifier(): boolean {
        return this.verificationKeys.size > 0;
    }

    async issueMachineAccessToken(input: MachineAccessTokenClaims): Promise<string> {
        const key = this.configuration.privateKey;
        const keyId = this.configuration.keyId;

        if (key === undefined || keyId === undefined) {
            throw new Error('IAM machine access-token signer is not configured.');
        }

        const claims = validateClaims(input);
        const scope = serializeMachineTokenScope(claims.permissionIds);

        if (scope === undefined) {
            throw new TypeError('IAM machine access-token claims are invalid.');
        }

        try {
            const token = await new SignJWT({ bid: claims.bindingId, scope })
                .setProtectedHeader({ alg: 'RS256', kid: keyId, typ: 'at+jwt' })
                .setIssuer(this.configuration.issuer)
                .setAudience(claims.resource)
                .setSubject(claims.servicePrincipalId)
                .setJti(claims.tokenId)
                .setIssuedAt(claims.issuedAtSeconds)
                .setNotBefore(claims.notBeforeSeconds)
                .setExpirationTime(claims.expiresAtSeconds)
                .sign(key);

            if (token.length === 0 || token.length > MAX_TOKEN_LENGTH) {
                throw new Error('Token size is invalid.');
            }

            return token;
        } catch {
            throw new Error('IAM machine access token could not be issued.');
        }
    }

    async verifyMachineAccessToken(
        token: string,
        expectedResource: string,
        nowSeconds: MachineAccessTokenClaims['issuedAtSeconds']
    ): Promise<MachineAccessTokenClaims | undefined> {
        if (
            typeof token !== 'string' ||
            token.length === 0 ||
            token.length > MAX_TOKEN_LENGTH ||
            !isValidMachineResourceIdentifier(expectedResource) ||
            !Number.isSafeInteger(nowSeconds) ||
            nowSeconds < 0
        ) {
            return undefined;
        }

        try {
            const unverifiedHeader = decodeProtectedHeader(token);

            if (
                !hasExactKeys(unverifiedHeader, REQUIRED_HEADER_KEYS) ||
                unverifiedHeader.alg !== 'RS256' ||
                unverifiedHeader.typ !== 'at+jwt' ||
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
                audience: expectedResource,
                requiredClaims: [...REQUIRED_PAYLOAD_KEYS],
                currentDate: new Date(nowSeconds * 1_000),
                clockTolerance: MACHINE_ACCESS_TOKEN_CLOCK_TOLERANCE_SECONDS,
            });

            if (
                !hasExactKeys(protectedHeader, REQUIRED_HEADER_KEYS) ||
                !hasExactKeys(payload, REQUIRED_PAYLOAD_KEYS) ||
                protectedHeader.alg !== 'RS256' ||
                protectedHeader.typ !== 'at+jwt' ||
                protectedHeader.kid !== unverifiedHeader.kid ||
                payload.iss !== this.configuration.issuer ||
                payload.aud !== expectedResource ||
                !isValidMachineResourceIdentifier(payload.aud) ||
                typeof payload.sub !== 'string' ||
                typeof payload.bid !== 'string' ||
                typeof payload.jti !== 'string' ||
                typeof payload.scope !== 'string' ||
                !Number.isSafeInteger(payload.iat) ||
                !Number.isSafeInteger(payload.nbf) ||
                !Number.isSafeInteger(payload.exp)
            ) {
                return undefined;
            }

            const parsedScope = parseMachineTokenScope(payload.scope);

            if (parsedScope.status !== 'accepted') {
                return undefined;
            }

            const issuedAtSeconds = parseUnixTimestampSeconds(payload.iat as number);
            const notBeforeSeconds = parseUnixTimestampSeconds(payload.nbf as number);
            const expiresAtSeconds = parseUnixTimestampSeconds(payload.exp as number);

            if (
                notBeforeSeconds !== issuedAtSeconds ||
                issuedAtSeconds > nowSeconds + MACHINE_ACCESS_TOKEN_CLOCK_TOLERANCE_SECONDS ||
                expiresAtSeconds - issuedAtSeconds !== MACHINE_ACCESS_TOKEN_LIFETIME_SECONDS
            ) {
                return undefined;
            }

            return Object.freeze({
                servicePrincipalId: parseServicePrincipalId(payload.sub),
                bindingId: parseMachineClientBindingId(payload.bid),
                resource: expectedResource,
                permissionIds: parsedScope.permissionIds,
                tokenId: parseUuidV7(payload.jti),
                issuedAtSeconds,
                notBeforeSeconds,
                expiresAtSeconds,
            });
        } catch {
            return undefined;
        }
    }
}

const validateConfiguration = (configuration: JoseMachineAccessTokenConfiguration): void => {
    let issuer: URL;

    try {
        issuer = new URL(configuration.issuer);
    } catch {
        throw new TypeError('IAM machine access-token configuration is invalid.');
    }

    const signingConfigured = configuration.privateKey !== undefined || configuration.keyId !== undefined;
    const verificationKeys = configuration.verificationKeys ?? [];
    const keyIds = new Set<string>();
    const invalidVerificationKey = verificationKeys.some(({ keyId, publicKey }) => {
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
    const privateKey = configuration.privateKey;
    const modulusLength = privateKey instanceof KeyObject ? privateKey.asymmetricKeyDetails?.modulusLength : undefined;

    if (
        issuer.protocol !== 'https:' ||
        issuer.username.length > 0 ||
        issuer.password.length > 0 ||
        issuer.search.length > 0 ||
        issuer.hash.length > 0 ||
        (signingConfigured &&
            (!/^[A-Za-z0-9._-]{1,128}$/.test(configuration.keyId ?? '') ||
                !(privateKey instanceof KeyObject) ||
                privateKey.type !== 'private' ||
                privateKey.asymmetricKeyType !== 'rsa' ||
                !Number.isSafeInteger(modulusLength) ||
                (modulusLength as number) < 2_048)) ||
        invalidVerificationKey ||
        verificationKeys.length > 16 ||
        (!signingConfigured && verificationKeys.length === 0)
    ) {
        throw new TypeError('IAM machine access-token configuration is invalid.');
    }
}

const validateClaims = (input: MachineAccessTokenClaims): MachineAccessTokenClaims => {
    const parsed = MachineAccessTokenClaimsSchema.safeParse(input);

    if (!parsed.success) {
        throw new TypeError('IAM machine access-token claims are invalid.');
    }

    const claims = parsed.data;
    const scope = serializeMachineTokenScope(claims.permissionIds);
    const lifetimeSeconds = claims.expiresAtSeconds - claims.issuedAtSeconds;

    if (
        !isValidMachineResourceIdentifier(claims.resource) ||
        scope === undefined ||
        claims.notBeforeSeconds !== claims.issuedAtSeconds ||
        !Number.isSafeInteger(lifetimeSeconds) ||
        lifetimeSeconds !== MACHINE_ACCESS_TOKEN_LIFETIME_SECONDS
    ) {
        throw new TypeError('IAM machine access-token claims are invalid.');
    }

    return Object.freeze({
        ...claims,
        permissionIds: Object.freeze([...claims.permissionIds]),
    });
};

const hasExactKeys = (value: object, requiredKeys: readonly string[]): boolean => {
    const keys = Object.keys(value);
    return keys.length === requiredKeys.length && requiredKeys.every(key => Object.hasOwn(value, key));
};
