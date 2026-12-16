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

import { createPublicKey } from 'node:crypto';
import type {
    CustomerAccessTokenClaims,
    CustomerAccessTokenPort,
    CustomerAccessTokenVerifierPort,
} from '../../../application/ports/CustomerAccessTokenPort';
import type {
    MachineAccessTokenClaims,
    MachineAccessTokenRuntimePort,
} from '../../../application/ports/MachineAccessTokenPort';
import type { CustomerAccessTokenRuntimePort } from '../../../application/ports/CustomerAccessTokenRuntimeConfigurationPort';
import type { CustomerAccessTokenRuntimeConfiguration } from './CustomerAccessTokenRuntimeConfiguration';
import { JoseCustomerAccessTokenAdapter } from './JoseCustomerAccessTokenAdapter';
import { JoseCustomerAccessTokenVerifierAdapter } from './JoseCustomerAccessTokenVerifierAdapter';
import { JoseMachineAccessTokenAdapter } from './JoseMachineAccessTokenAdapter';

type RuntimeAdapters = {
    readonly signer: CustomerAccessTokenPort | undefined;
    readonly verifier: CustomerAccessTokenVerifierPort | undefined;
    readonly machineTokens: MachineAccessTokenRuntimePort | undefined;
};

/** Signs and verifies against one immutable snapshot, atomically replaced on trusted reload. */
export class AtomicCustomerAccessTokenAdapter
    implements
        CustomerAccessTokenPort,
        CustomerAccessTokenVerifierPort,
        CustomerAccessTokenRuntimePort,
        MachineAccessTokenRuntimePort
{
    private adapters: RuntimeAdapters;

    constructor(configuration: CustomerAccessTokenRuntimeConfiguration) {
        this.adapters = createAdapters(configuration);
    }

    get hasSigner(): boolean {
        return this.adapters.signer !== undefined;
    }

    get hasVerifier(): boolean {
        return this.adapters.verifier !== undefined;
    }

    get hasMachineSigner(): boolean {
        return this.adapters.machineTokens?.hasMachineSigner === true;
    }

    get hasMachineVerifier(): boolean {
        return this.adapters.machineTokens?.hasMachineVerifier === true;
    }

    replaceConfiguration(configuration: CustomerAccessTokenRuntimeConfiguration): void {
        const candidate = createAdapters(configuration);
        this.adapters = candidate;
    }

    issueCustomerAccessToken(claims: CustomerAccessTokenClaims): Promise<string> {
        const signer = this.adapters.signer;

        if (signer === undefined) {
            throw new Error('IAM access-token signer is not configured.');
        }

        return signer.issueCustomerAccessToken(claims);
    }

    verifyCustomerAccessToken(
        token: string,
        nowSeconds: CustomerAccessTokenClaims['issuedAtSeconds']
    ): Promise<CustomerAccessTokenClaims | undefined> {
        const verifier = this.adapters.verifier;

        if (verifier === undefined) {
            return Promise.resolve(undefined);
        }

        return verifier.verifyCustomerAccessToken(token, nowSeconds);
    }

    issueMachineAccessToken(claims: MachineAccessTokenClaims): Promise<string> {
        const machineTokens = this.adapters.machineTokens;

        if (machineTokens === undefined || !machineTokens.hasMachineSigner) {
            throw new Error('IAM machine access-token signer is not configured.');
        }

        return machineTokens.issueMachineAccessToken(claims);
    }

    verifyMachineAccessToken(
        token: string,
        expectedResource: string,
        nowSeconds: MachineAccessTokenClaims['issuedAtSeconds']
    ): Promise<MachineAccessTokenClaims | undefined> {
        const machineTokens = this.adapters.machineTokens;

        if (machineTokens === undefined || !machineTokens.hasMachineVerifier) {
            return Promise.resolve(undefined);
        }

        return machineTokens.verifyMachineAccessToken(token, expectedResource, nowSeconds);
    }
}

const createAdapters = (configuration: CustomerAccessTokenRuntimeConfiguration): RuntimeAdapters => {
    validatePair(configuration);
    const signer = configuration.signing === undefined ? undefined : new JoseCustomerAccessTokenAdapter(configuration.signing);
    const verifier =
        configuration.verification === undefined
            ? undefined
            : new JoseCustomerAccessTokenVerifierAdapter(configuration.verification);
    const machineTokenIssuer = configuration.signing?.issuer ?? configuration.verification?.issuer;
    const machineTokens =
        machineTokenIssuer === undefined
            ? undefined
            : new JoseMachineAccessTokenAdapter({
                  issuer: machineTokenIssuer,
                  ...(configuration.signing === undefined
                      ? {}
                      : { keyId: configuration.signing.keyId, privateKey: configuration.signing.privateKey }),
                  ...(configuration.verification === undefined
                      ? {}
                      : { verificationKeys: configuration.verification.verificationKeys }),
              });

    return Object.freeze({ signer, verifier, machineTokens });
};

const validatePair = (configuration: CustomerAccessTokenRuntimeConfiguration): void => {
    const signing = configuration.signing;
    const verification = configuration.verification;

    if (signing === undefined || verification === undefined) {
        return;
    }

    const key = verification.verificationKeys.find(({ keyId }) => keyId === signing.keyId);

    try {
        const signingPublic = createPublicKey(signing.privateKey).export({ format: 'jwk' });
        const verificationPublic = key?.publicKey.export({ format: 'jwk' });

        if (
            signing.issuer !== verification.issuer ||
            signing.audience !== verification.audience ||
            signingPublic.kty !== 'RSA' ||
            verificationPublic?.kty !== 'RSA' ||
            signingPublic.n !== verificationPublic.n ||
            signingPublic.e !== verificationPublic.e
        ) {
            throw new Error('incompatible');
        }
    } catch {
        throw new TypeError('IAM access-token runtime configuration is invalid.');
    }
};
