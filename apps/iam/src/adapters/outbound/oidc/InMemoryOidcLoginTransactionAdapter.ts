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

import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import type {
    BegunOidcLoginTransaction,
    OidcLoginTransaction,
    OidcLoginTransactionPort,
    OidcLoginTransactionStartInput,
} from '../../../application/ports/OidcLoginTransactionPort';
import { OIDC_LOGIN_TRANSACTION_TTL_MS } from '../../../application/authentication/StartKeycloakAuthorizationService';

const OIDC_RANDOM_VALUE_BYTES = 32;
const OPAQUE_VALUE_PATTERN = /^[A-Za-z0-9_-]{43}$/;

interface StoredOidcLoginTransaction {
    readonly browserBindingDigest: Buffer;
    readonly transaction: OidcLoginTransaction;
}

export class OidcLoginTransactionCapacityError extends Error {
    constructor() {
        super('OIDC login transaction capacity is exhausted.');
        this.name = 'OidcLoginTransactionCapacityError';
    }
}

/**
 * Bounded, process-local storage. Only digests of state/browser binding are retained;
 * nonce and PKCE verifier never leave process memory and are discarded on consumption/expiry.
 */
export class InMemoryOidcLoginTransactionAdapter implements OidcLoginTransactionPort {
    private readonly transactions = new Map<string, StoredOidcLoginTransaction>();

    constructor(private readonly capacity: number) {
        if (!Number.isSafeInteger(capacity) || capacity < 1) {
            throw new RangeError('OIDC login transaction capacity must be positive.');
        }
    }

    begin(transaction: OidcLoginTransactionStartInput, nowMs: number): BegunOidcLoginTransaction {
        validateTime(nowMs);
        validateTransactionWindow(transaction, nowMs);
        this.removeExpired(nowMs);

        if (this.transactions.size >= this.capacity) {
            throw new OidcLoginTransactionCapacityError();
        }

        const state = createOpaqueValue();
        const browserBindingToken = createOpaqueValue();
        const nonce = createOpaqueValue();
        const codeVerifier = createOpaqueValue();
        const stateDigest = digest(state).toString('hex');

        if (this.transactions.has(stateDigest)) {
            throw new Error('OIDC login transaction identifier collision.');
        }

        const storedTransaction = Object.freeze({
            connectionId: transaction.connectionId,
            issuer: transaction.issuer,
            clientId: transaction.clientId,
            redirectUri: transaction.redirectUri,
            nonce,
            codeVerifier,
            createdAtMs: transaction.createdAtMs,
            expiresAtMs: transaction.expiresAtMs,
        });

        this.transactions.set(
            stateDigest,
            Object.freeze({
                browserBindingDigest: digest(browserBindingToken),
                transaction: storedTransaction,
            })
        );

        return Object.freeze({
            state,
            browserBindingToken,
            nonce,
            codeChallenge: createCodeChallenge(codeVerifier),
            expiresAtMs: transaction.expiresAtMs,
        });
    }

    consume(state: string, browserBindingToken: string, nowMs: number): OidcLoginTransaction | undefined {
        validateTime(nowMs);

        if (!OPAQUE_VALUE_PATTERN.test(state) || !OPAQUE_VALUE_PATTERN.test(browserBindingToken)) {
            return undefined;
        }

        const stateDigest = digest(state).toString('hex');
        const stored = this.transactions.get(stateDigest);

        if (stored === undefined) {
            return undefined;
        }

        if (nowMs < stored.transaction.createdAtMs || nowMs >= stored.transaction.expiresAtMs) {
            this.transactions.delete(stateDigest);
            return undefined;
        }

        const suppliedBindingDigest = digest(browserBindingToken);

        if (!timingSafeEqual(stored.browserBindingDigest, suppliedBindingDigest)) {
            return undefined;
        }

        this.transactions.delete(stateDigest);
        return stored.transaction;
    }

    private removeExpired(nowMs: number): void {
        for (const [stateDigest, stored] of this.transactions) {
            if (nowMs >= stored.transaction.expiresAtMs) {
                this.transactions.delete(stateDigest);
            }
        }
    }
}

const validateTransactionWindow = (transaction: OidcLoginTransactionStartInput, nowMs: number): void => {
    if (
        transaction.createdAtMs !== nowMs ||
        !Number.isSafeInteger(transaction.expiresAtMs) ||
        transaction.expiresAtMs <= nowMs ||
        transaction.expiresAtMs - nowMs > OIDC_LOGIN_TRANSACTION_TTL_MS ||
        transaction.connectionId.length === 0 ||
        transaction.issuer.length === 0 ||
        transaction.clientId.length === 0 ||
        transaction.redirectUri.length === 0
    ) {
        throw new TypeError('OIDC login transaction input is invalid.');
    }
};

const createOpaqueValue = (): string => randomBytes(OIDC_RANDOM_VALUE_BYTES).toString('base64url');

const digest = (value: string): Buffer => createHash('sha256').update(value, 'utf8').digest();

const createCodeChallenge = (codeVerifier: string): string => digest(codeVerifier).toString('base64url');

const validateTime = (nowMs: number): void => {
    if (!Number.isSafeInteger(nowMs) || nowMs < 0) {
        throw new TypeError('OIDC login transaction time is invalid.');
    }
};
