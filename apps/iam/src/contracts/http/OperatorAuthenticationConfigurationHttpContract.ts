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

import { z } from 'zod';
import { CustomerIdSchema } from '../../domain/identifiers';
import { HttpErrorBodySchema, platformOperatorGuardResponses } from './CommonHttpContract';
import type { HttpOperationContract } from './HttpOperationContract';

/**
 * Operator routes that make a customer eligible for a normal human login (ADR-087): approve the configured OIDC
 * connection, and activate the assurance policy. The approval has no body because its issuer is read from
 * configuration, never from a request; the policy body names the one supported profile and nothing else.
 */
export const ConnectionIdParameterSchema = z
    .string()
    .min(1)
    .max(128)
    .describe('The configured human-login connection id; any other value is refused with `404`.');

export const AssurancePolicyBodySchema = z.strictObject({
    requiredAssuranceProfile: z.literal('webauthn_uv_v1').describe('The only supported profile: WebAuthn with user verification.'),
});

const error = (description: string) => ({ description, schema: HttpErrorBodySchema });
const failures = {
    503: error('A use case failed or is not configured; no detail is given.'),
} as const;

export const operatorAuthenticationConfigurationContracts = {
    approveConnection: {
        summary: 'Approve the configured OIDC connection for a customer.',
        description:
            'Repeating the approval of an already approved connection is a no-op without a new audit event. Revoking never ends sessions that already exist.',
        pathParameters: { customerId: CustomerIdSchema, connectionId: ConnectionIdParameterSchema },
        responses: {
            ...platformOperatorGuardResponses(true),
            ...failures,
            204: { description: 'Approved, or already approved.' },
            404: error('Unknown or inactive customer, a connection that is not the configured one, or a malformed id.'),
        },
    },
    revokeConnection: {
        summary: 'Revoke the approval of the configured OIDC connection for a customer.',
        pathParameters: { customerId: CustomerIdSchema, connectionId: ConnectionIdParameterSchema },
        responses: {
            ...platformOperatorGuardResponses(true),
            ...failures,
            204: { description: 'Revoked, or nothing was approved.' },
            404: error('Unknown customer, a connection that is not the configured one, or a malformed id.'),
        },
    },
    activateAssurancePolicy: {
        summary: 'Require the WebAuthn user-verification profile for a customer.',
        pathParameters: { customerId: CustomerIdSchema },
        body: AssurancePolicyBodySchema,
        responses: {
            ...platformOperatorGuardResponses(true),
            ...failures,
            204: { description: 'Activated, or already active.' },
            400: error('Unknown fields or an unsupported profile.'),
            404: error('Unknown or inactive customer, or a malformed customer id.'),
            415: error('The request is not `application/json`.'),
        },
    },
    revokeAssurancePolicy: {
        summary: 'Revoke the assurance policy of a customer.',
        pathParameters: { customerId: CustomerIdSchema },
        responses: {
            ...platformOperatorGuardResponses(true),
            ...failures,
            204: { description: 'Revoked, or no policy was active.' },
            404: error('Unknown customer, or a malformed customer id.'),
        },
    },
} as const satisfies Record<string, HttpOperationContract>;
