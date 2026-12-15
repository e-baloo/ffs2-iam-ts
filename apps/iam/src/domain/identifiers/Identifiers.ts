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
import { UuidV7Schema } from '../../types/UuidV7';

const MAX_RAW_IDENTIFIER_BYTES = 128;
const utf8Encoder = new TextEncoder();
const canonicalCustomerIdPattern =
    /^(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9]{10})(?![\s\S])/;
const canonicalTenantIdPattern = /^[a-z0-9]+(?:-[a-z0-9]+)*(?![\s\S])/;

/** A canonical CustomerId: lowercase UUID or exactly ten ASCII digits. */
export const CustomerIdSchema = z.string().regex(canonicalCustomerIdPattern).brand<'CustomerId'>();

/** A canonical customer identity used by the IAM domain. */
export type CustomerId = z.infer<typeof CustomerIdSchema>;

/** A canonical customer-scoped ASCII tenant slug, 1–63 characters. */
export const TenantIdSchema = z
    .string()
    .min(1)
    .max(63)
    .regex(canonicalTenantIdPattern)
    .brand<'TenantId'>();

/** A canonical tenant identifier; uniqueness is scoped to its CustomerId. */
export type TenantId = z.infer<typeof TenantIdSchema>;

/** Stable, distinct IAM identity for a customer-bound machine principal. */
export const ServicePrincipalIdSchema = UuidV7Schema.brand<'ServicePrincipalId'>();
export type ServicePrincipalId = z.infer<typeof ServicePrincipalIdSchema>;

/** Stable, distinct identity for one exact external OAuth client binding. */
export const MachineClientBindingIdSchema = UuidV7Schema.brand<'MachineClientBindingId'>();
export type MachineClientBindingId = z.infer<typeof MachineClientBindingIdSchema>;

/** Safe validation error that does not include the rejected identifier. */
export class InvalidCustomerIdError extends Error {
    constructor() {
        super('CustomerId is not valid.');
        this.name = 'InvalidCustomerIdError';
    }
}

/** Safe validation error that does not include the rejected identifier. */
export class InvalidTenantIdError extends Error {
    constructor() {
        super('TenantId is not valid.');
        this.name = 'InvalidTenantIdError';
    }
}

/** Normalizes an untrusted raw CustomerId under the approved ASCII-only rules. */
export const parseCustomerId = (raw: string): CustomerId => {
    if (utf8Encoder.encode(raw).length > MAX_RAW_IDENTIFIER_BYTES) {
        throw new InvalidCustomerIdError();
    }

    const canonical = lowercaseAscii(trimAllowedAsciiWhitespace(raw));
    const result = CustomerIdSchema.safeParse(canonical);

    if (!result.success) {
        throw new InvalidCustomerIdError();
    }

    return result.data;
};

/** Normalizes an untrusted raw TenantId under the approved ASCII-only rules. */
export const parseTenantId = (raw: string): TenantId => {
    if (utf8Encoder.encode(raw).length > MAX_RAW_IDENTIFIER_BYTES) {
        throw new InvalidTenantIdError();
    }

    const canonical = lowercaseAscii(trimAllowedAsciiWhitespace(raw));
    const result = TenantIdSchema.safeParse(canonical);

    if (!result.success) {
        throw new InvalidTenantIdError();
    }

    return result.data;
};

export const parseServicePrincipalId = (raw: string): ServicePrincipalId => {
    const result = ServicePrincipalIdSchema.safeParse(raw);

    if (!result.success) {
        throw new TypeError('ServicePrincipalId is not valid.');
    }

    return result.data;
};

export const parseMachineClientBindingId = (raw: string): MachineClientBindingId => {
    const result = MachineClientBindingIdSchema.safeParse(raw);

    if (!result.success) {
        throw new TypeError('MachineClientBindingId is not valid.');
    }

    return result.data;
};

/** Numeric ten-digit CustomerIds beginning with zero are reserved for system customers. */
export const isSystemCustomerId = (customerId: CustomerId): boolean =>
    customerId.length === 10 && customerId.charCodeAt(0) === 48;

const trimAllowedAsciiWhitespace = (value: string): string => {
    let start = 0;
    let end = value.length;

    while (start < end && isAllowedAsciiWhitespace(value.charCodeAt(start))) {
        start += 1;
    }

    while (end > start && isAllowedAsciiWhitespace(value.charCodeAt(end - 1))) {
        end -= 1;
    }

    return value.slice(start, end);
};

const isAllowedAsciiWhitespace = (codeUnit: number): boolean =>
    codeUnit === 0x20 || (codeUnit >= 0x09 && codeUnit <= 0x0d);

const lowercaseAscii = (value: string): string =>
    value.replace(/[A-Z]/g, character => String.fromCharCode(character.charCodeAt(0) + 0x20));
