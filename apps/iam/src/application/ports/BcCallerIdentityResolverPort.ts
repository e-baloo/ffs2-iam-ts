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

/** What a verified transport leaves about the connecting peer; extendable (for example with SAN URIs) without touching callers. */
export type PeerCertificateIdentity = Readonly<{
    /** SHA-256 of the DER certificate, lowercase hex without separators. */
    fingerprintSha256: string;
}>;

/** One business BC that IAM recognises on the gRPC transport, with everything it may call. */
export type AuthenticatedBcCaller = Readonly<{
    bcId: string;
    /** Exact gRPC method names, for example `CheckPermission`. */
    allowedMethods: ReadonlySet<string>;
    /** First segment of the PermissionIds the BC may ask about: a BC only asks about its own catalog. */
    allowedPermissionNamespaces: ReadonlySet<string>;
    /**
     * The exact resource audience of IAM machine tokens this BC consumes. It is the only audience IAM accepts on
     * this BC's `CheckMachinePermission` calls; the request never supplies it. Absent: no machine decisions.
     */
    machineResource?: string;
}>;

/**
 * Binds a transport-verified peer certificate to a business BC (ADR-099). The binding is replaceable: V1 pins
 * certificate fingerprints because no PKI is provided; a SAN-URI binding can be added behind the same port when
 * the infrastructure BC delivers one. Unknown peers resolve to `undefined` (deny by default).
 */
export type BcCallerIdentityResolverPort = Readonly<{
    resolve(peer: PeerCertificateIdentity): AuthenticatedBcCaller | undefined;
}>;
