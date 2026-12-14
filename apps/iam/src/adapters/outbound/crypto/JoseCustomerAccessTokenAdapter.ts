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
import { SignJWT } from 'jose';
import type { CustomerAccessTokenClaims, CustomerAccessTokenPort } from '../../../application/ports/CustomerAccessTokenPort';
import { parseCustomerId } from '../../../domain/identifiers';
import { parseUuidV7 } from '../../../types/UuidV7';

const MAX_CUSTOMER_ACCESS_TOKEN_LIFETIME_SECONDS = 60 * 60;
const MAX_TOKEN_LENGTH = 16_384;

export interface JoseCustomerAccessTokenConfiguration {
    /** Stable IAM issuer identifier; must be an absolute HTTPS URL. */
    readonly issuer: string;
    /** Trusted application audience, not copied from a browser or request. */
    readonly audience: string;
    /** Key identifier advertised to trusted verifiers. */
    readonly keyId: string;
    /** Parsed private key supplied by trusted runtime configuration; never logged or persisted here. */
    readonly privateKey: KeyObject;
}

/** Issues RS256 customer-bound IAM access tokens with an explicit claim and key allowlist. */
export class JoseCustomerAccessTokenAdapter implements CustomerAccessTokenPort {
    constructor(private readonly configuration: JoseCustomerAccessTokenConfiguration) {
        validateConfiguration(configuration);
    }

    async issueCustomerAccessToken(input: CustomerAccessTokenClaims): Promise<string> {
        const claims = validateClaims(input);

        try {
            const token = await new SignJWT({
                sid: claims.sessionId,
                cid: claims.customerId,
                epoch: claims.userSecurityEpoch,
            })
                .setProtectedHeader({ alg: 'RS256', kid: this.configuration.keyId, typ: 'JWT' })
                .setIssuer(this.configuration.issuer)
                .setAudience(this.configuration.audience)
                .setSubject(claims.userId)
                .setIssuedAt(claims.issuedAtSeconds)
                .setNotBefore(claims.notBeforeSeconds)
                .setExpirationTime(claims.expiresAtSeconds)
                .sign(this.configuration.privateKey);

            if (token.length === 0 || token.length > MAX_TOKEN_LENGTH) {
                throw new Error('Token size is invalid.');
            }

            return token;
        } catch {
            throw new Error('IAM access token could not be issued.');
        }
    }
}

const validateConfiguration = (configuration: JoseCustomerAccessTokenConfiguration): void => {
    let issuer: URL;

    try {
        issuer = new URL(configuration.issuer);
    } catch {
        throw new TypeError('IAM access-token issuer configuration is invalid.');
    }

    const privateKey = configuration.privateKey;
    const modulusLength = privateKey instanceof KeyObject ? privateKey.asymmetricKeyDetails?.modulusLength : undefined;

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
        !/^[A-Za-z0-9._-]{1,128}$/.test(configuration.keyId) ||
        !(privateKey instanceof KeyObject) ||
        privateKey.type !== 'private' ||
        privateKey.asymmetricKeyType !== 'rsa' ||
        !Number.isSafeInteger(modulusLength) ||
        (modulusLength as number) < 2_048
    ) {
        throw new TypeError('IAM access-token signing configuration is invalid.');
    }
};

const validateClaims = (input: CustomerAccessTokenClaims): CustomerAccessTokenClaims => {
    const sessionId = parseUuidV7(input.sessionId);
    const customerId = parseCustomerId(input.customerId);
    const lifetimeSeconds = input.expiresAtSeconds - input.issuedAtSeconds;

    if (
        typeof input.userId !== 'string' ||
        input.userId.length === 0 ||
        input.userId.length > 128 ||
        input.userId !== input.userId.trim() ||
        !Number.isSafeInteger(input.userSecurityEpoch) ||
        input.userSecurityEpoch < 0 ||
        !Number.isSafeInteger(input.issuedAtSeconds) ||
        input.issuedAtSeconds < 0 ||
        !Number.isSafeInteger(input.notBeforeSeconds) ||
        input.notBeforeSeconds !== input.issuedAtSeconds ||
        !Number.isSafeInteger(input.expiresAtSeconds) ||
        !Number.isSafeInteger(lifetimeSeconds) ||
        lifetimeSeconds < 1 ||
        lifetimeSeconds > MAX_CUSTOMER_ACCESS_TOKEN_LIFETIME_SECONDS
    ) {
        throw new TypeError('IAM access-token claims are invalid.');
    }

    return Object.freeze({ ...input, sessionId, customerId });
};
