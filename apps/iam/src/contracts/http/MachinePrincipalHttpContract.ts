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
import { CustomerIdSchema, MachineClientBindingIdSchema, ServicePrincipalIdSchema } from '../../domain/identifiers';
import {
    NumberedPageQuerySchema,
    HttpErrorBodySchema,
    numberedPageSchema,
    platformOperatorGuardResponses,
} from './CommonHttpContract';
import type { HttpOperationContract } from './HttpOperationContract';

/**
 * Operator routes for machine principals and their exact client bindings (ADR-078). The body is the OAuth client
 * identity only: there is no field for a secret, and unknown fields are rejected. Blank or NUL-bearing values are
 * refused by the use case (also `400`), which keeps the one rule that decides what an identity is.
 */
export const ClientIdentityBodySchema = z.strictObject({
    issuer: z.string().min(1).describe('Exact issuer of the OAuth client, as the provider names it.'),
    clientIdentifier: z.string().min(1).describe('Exact OAuth client identifier at that issuer.'),
});

export const MachinePrincipalItemSchema = z.strictObject({
    servicePrincipalId: ServicePrincipalIdSchema,
    customerId: CustomerIdSchema,
    isActive: z.boolean(),
    createdAtMs: z.number().int().min(0),
    activeBindingCount: z.number().int().min(0).max(2),
});

/** One exact client identity of a principal. Identifiers only: no secret is stored, so none can be read. */
export const MachineClientBindingItemSchema = z.strictObject({
    bindingId: MachineClientBindingIdSchema,
    issuer: z.string().min(1),
    clientIdentifier: z.string().min(1),
    createdAtMs: z.number().int().min(0),
    retiredAtMs: z.number().int().min(0).nullable(),
});

export const CreateMachinePrincipalResponseSchema = z.strictObject({
    servicePrincipalId: ServicePrincipalIdSchema,
    bindingId: MachineClientBindingIdSchema,
});

export const AddMachineClientBindingResponseSchema = z.strictObject({ bindingId: MachineClientBindingIdSchema });

export type MachinePrincipalItem = z.infer<typeof MachinePrincipalItemSchema>;
export type MachineClientBindingItem = z.infer<typeof MachineClientBindingItemSchema>;

const error = (description: string) => ({ description, schema: HttpErrorBodySchema });
const writeFailures = {
    400: error('Unknown fields, a missing or non-string identity value, or a blank/NUL-bearing value.'),
    415: error('The request is not `application/json`.'),
    503: error('A use case failed or is not configured; no detail is given.'),
} as const;

export const machinePrincipalContracts = {
    create: {
        summary: 'Create a customer-bound machine principal with its first exact client binding.',
        pathParameters: { customerId: CustomerIdSchema },
        body: ClientIdentityBodySchema,
        responses: {
            ...platformOperatorGuardResponses(true),
            ...writeFailures,
            201: { description: 'Created.', schema: CreateMachinePrincipalResponseSchema },
            404: error('Unknown or inactive customer, or a malformed customer id.'),
            409: error('`client-identity-already-bound` or `machine-principal-already-exists`.'),
        },
    },
    addBinding: {
        summary: 'Add the second (overlap) exact client binding of a principal.',
        pathParameters: { servicePrincipalId: ServicePrincipalIdSchema },
        body: ClientIdentityBodySchema,
        responses: {
            ...platformOperatorGuardResponses(true),
            ...writeFailures,
            201: { description: 'Created.', schema: AddMachineClientBindingResponseSchema },
            404: error('Unknown or inactive principal, or a malformed id.'),
            409: error('`client-identity-already-bound` or `active-binding-limit-reached` (two active bindings at most).'),
        },
    },
    retireBinding: {
        summary: 'Retire one binding terminally; repeating the retirement is a no-op.',
        pathParameters: { servicePrincipalId: ServicePrincipalIdSchema, bindingId: MachineClientBindingIdSchema },
        responses: {
            ...platformOperatorGuardResponses(true),
            400: error('Rejected by the use case.'),
            503: error('A use case failed or is not configured; no detail is given.'),
            204: { description: 'Retired, or already retired (no new audit event).' },
            404: error('Unknown binding for this principal, or a malformed id.'),
        },
    },
    retirePrincipal: {
        summary:
            'Retire a machine principal terminally, with its active bindings; repeating the retirement is a no-op.',
        pathParameters: { servicePrincipalId: ServicePrincipalIdSchema },
        responses: {
            ...platformOperatorGuardResponses(true),
            400: error('Rejected by the use case.'),
            503: error('A use case failed or is not configured; no detail is given.'),
            204: { description: 'Retired, or already retired (no new audit event).' },
            404: error('Unknown principal, or a malformed id.'),
        },
    },
    listPrincipals: {
        summary: 'List the machine principals of a customer, oldest first. An unknown customer has an empty list.',
        pathParameters: { customerId: CustomerIdSchema },
        query: NumberedPageQuerySchema,
        responses: {
            ...platformOperatorGuardResponses(false),
            200: { description: 'One numbered page.', schema: numberedPageSchema(MachinePrincipalItemSchema) },
            400: error('An unknown or invalid query parameter.'),
            404: error('A malformed customer id.'),
        },
    },
    getPrincipal: {
        summary: 'Read one machine principal.',
        pathParameters: { servicePrincipalId: ServicePrincipalIdSchema },
        responses: {
            ...platformOperatorGuardResponses(false),
            200: { description: 'The principal.', schema: MachinePrincipalItemSchema },
            404: error('Unknown principal, or a malformed id.'),
        },
    },
    listBindings: {
        summary: 'List every binding of a principal, retired ones included, oldest first.',
        pathParameters: { servicePrincipalId: ServicePrincipalIdSchema },
        query: NumberedPageQuerySchema,
        responses: {
            ...platformOperatorGuardResponses(false),
            200: { description: 'One numbered page.', schema: numberedPageSchema(MachineClientBindingItemSchema) },
            400: error('An unknown or invalid query parameter.'),
            404: error('Unknown principal, or a malformed id.'),
        },
    },
} as const satisfies Record<string, HttpOperationContract>;
