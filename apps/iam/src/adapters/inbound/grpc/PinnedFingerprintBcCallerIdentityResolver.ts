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

import type {
    AuthenticatedBcCaller,
    BcCallerIdentityResolverPort,
    PeerCertificateIdentity,
} from '../../../application/ports/BcCallerIdentityResolverPort';

export type PinnedBcCaller = AuthenticatedBcCaller &
    Readonly<{
        /** SHA-256 fingerprints of the BC's certificates: current and, during a rotation, the next one. */
        fingerprintsSha256: readonly string[];
    }>;

/**
 * Resolves a peer by exact certificate fingerprint. A fingerprint belongs to at most one BC, so an identity can
 * never be claimed by two callers; this is checked when the resolver is built.
 */
export class PinnedFingerprintBcCallerIdentityResolver implements BcCallerIdentityResolverPort {
    private readonly callersByFingerprint = new Map<string, AuthenticatedBcCaller>();

    constructor(callers: readonly PinnedBcCaller[]) {
        for (const caller of callers) {
            const identity: AuthenticatedBcCaller = Object.freeze({
                bcId: caller.bcId,
                allowedMethods: caller.allowedMethods,
                allowedPermissionNamespaces: caller.allowedPermissionNamespaces,
                ...(caller.machineResource === undefined ? {} : { machineResource: caller.machineResource }),
            });

            for (const fingerprint of caller.fingerprintsSha256) {
                if (this.callersByFingerprint.has(fingerprint)) {
                    throw new Error('A certificate fingerprint is pinned to more than one caller.');
                }

                this.callersByFingerprint.set(fingerprint, identity);
            }
        }
    }

    resolve(peer: PeerCertificateIdentity): AuthenticatedBcCaller | undefined {
        return this.callersByFingerprint.get(peer.fingerprintSha256);
    }
}
