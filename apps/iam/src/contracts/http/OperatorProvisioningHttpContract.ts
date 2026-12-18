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
import { CustomerIdSchema, TenantIdSchema } from '../../domain/identifiers';
import { UuidV7Schema } from '../../types/UuidV7';
import { HttpErrorBodySchema, platformOperatorGuardResponses } from './CommonHttpContract';
import type { HttpOperationContract } from './HttpOperationContract';

/**
 * Operator routes that create a User with its provider identity and give that User memberships (ADR-086). The
 * User id is chosen by IAM and returned; nothing here carries a credential, a token or a secret, and unknown fields
 * are rejected. The issuer must be a configured trusted one: that rule is the use case's (also `400`).
 */
export const CreateUserBodySchema = z.strictObject({
    issuer: z.string().min(1).describe('Exact issuer of the provider that authenticates this person; must be a configured trusted issuer.'),
    subject: z
        .string()
        .min(1)
        .describe('Exact `sub` the provider uses for this person, entered by the operator and not verified with the provider here.'),
});

export const CreateCustomerMembershipBodySchema = z.strictObject({
    userId: UuidV7Schema.describe('The IAM User to add to the customer.'),
    displayLabel: z.string().min(1).optional().describe('Optional label this customer gives the member (1 to 100 characters).'),
});

export const CreateTenantMembershipBodySchema = z.strictObject({
    userId: UuidV7Schema.describe('The IAM User to add to the tenant; it must already be an active member of the tenant\'s customer.'),
});

export const CreateUserResponseSchema = z.strictObject({ userId: UuidV7Schema });
export const CreateCustomerMembershipResponseSchema = z.strictObject({ userId: UuidV7Schema, customerId: CustomerIdSchema });
export const CreateTenantMembershipResponseSchema = z.strictObject({
    userId: UuidV7Schema,
    customerId: CustomerIdSchema,
    tenantId: TenantIdSchema,
});

const error = (description: string) => ({ description, schema: HttpErrorBodySchema });
const writeFailures = {
    415: error('The request is not `application/json`.'),
    503: error('A use case failed or is not configured; no detail is given.'),
} as const;

export const operatorProvisioningContracts = {
    createUser: {
        summary: 'Create an active User with its exact provider identity (issuer, sub).',
        description:
            'IAM chooses the User id. The issuer must be a configured trusted one. A User alone cannot sign in: it also needs a membership, an approved connection and an assurance policy for a customer.',
        body: CreateUserBodySchema,
        responses: {
            ...platformOperatorGuardResponses(true),
            ...writeFailures,
            201: { description: 'Created.', schema: CreateUserResponseSchema },
            400: error('Unknown fields, a missing or non-string value, an untrusted issuer or an invalid subject.'),
            409: error('`external-identity-already-bound` or `user-id-already-exists`.'),
        },
    },
    createCustomerMembership: {
        summary: 'Give an existing active User an active membership of a customer.',
        pathParameters: { customerId: CustomerIdSchema },
        body: CreateCustomerMembershipBodySchema,
        responses: {
            ...platformOperatorGuardResponses(true),
            ...writeFailures,
            201: { description: 'Created.', schema: CreateCustomerMembershipResponseSchema },
            400: error('Unknown fields, a malformed User id or an invalid label.'),
            404: error('Unknown or inactive customer, or a malformed customer id.'),
            409: error('`user-unavailable` or `membership-already-exists`.'),
        },
    },
    createTenantMembership: {
        summary: 'Give an existing active member of a customer an active membership of one of its tenants.',
        pathParameters: { customerId: CustomerIdSchema, tenantId: TenantIdSchema },
        body: CreateTenantMembershipBodySchema,
        responses: {
            ...platformOperatorGuardResponses(true),
            ...writeFailures,
            201: { description: 'Created.', schema: CreateTenantMembershipResponseSchema },
            400: error('Unknown fields or a malformed User id.'),
            404: error('Unknown or inactive customer or tenant, or a malformed id.'),
            409: error('`user-unavailable`, `customer-membership-unavailable` or `tenant-membership-already-exists`.'),
        },
    },
} as const satisfies Record<string, HttpOperationContract>;
