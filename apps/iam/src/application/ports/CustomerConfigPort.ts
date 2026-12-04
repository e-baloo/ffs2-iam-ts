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

/** A concrete business-customer configuration scope. */
export const CustomerConfigScopeSchema = z.strictObject({
    kind: z.literal('customer'),
    customerId: CustomerIdSchema,
});

/** The shared configuration scope; this is never a domain CustomerId. */
export const CommonConfigScopeSchema = z.strictObject({
    kind: z.literal('common'),
});

/** A configuration-only scope, deliberately separate from business scopes. */
export const ConfigScopeSchema = z.discriminatedUnion('kind', [
    CustomerConfigScopeSchema,
    CommonConfigScopeSchema,
]);

/** Customer-scoped configuration namespace. */
export const IamConfigNamespaceSchema = z.literal('bc-iam');

/** Global infrastructure configuration namespace. */
export const AuditConfigNamespaceSchema = z.literal('bc-audit');

/** The two namespaces used by this local IAM configuration contract. */
export const ConfigNamespaceSchema = z.enum(['bc-iam', 'bc-audit']);

/** Exact session-duration setting names; no normalization or aliases. */
export const IamConfigKeySchema = z.enum([
    'JWT_LIFETIME',
    'REFRESH_LIFETIME',
    'SESSION_IDLE_TIMEOUT',
    'SESSION_ABSOLUTE_TIMEOUT',
]);

/** Exact global audit-retention setting name. */
export const AuditConfigKeySchema = z.literal('AUDIT_RETENTION');

/** All exact keys known to IAM in this contract. */
export const ConfigKeySchema = z.union([IamConfigKeySchema, AuditConfigKeySchema]);

/** A permitted concrete-customer IAM configuration lookup. */
export const CustomerConfigLookupSchema = z.strictObject({
    scope: CustomerConfigScopeSchema,
    namespace: IamConfigNamespaceSchema,
    key: IamConfigKeySchema,
});

/** The only permitted common-scope lookup: global audit retention. */
export const CommonConfigLookupSchema = z.strictObject({
    scope: CommonConfigScopeSchema,
    namespace: AuditConfigNamespaceSchema,
    key: AuditConfigKeySchema,
});

/** Closed local lookup contract; future namespaces/keys need a separate contract. */
export const ConfigLookupSchema = z.union([CustomerConfigLookupSchema, CommonConfigLookupSchema]);

/** A concrete customer configuration scope. */
export type CustomerConfigScope = z.infer<typeof CustomerConfigScopeSchema>;

/** The common configuration scope, mapped to `"*"` only at a future Config BC boundary. */
export type CommonConfigScope = z.infer<typeof CommonConfigScopeSchema>;

/** A local configuration scope; `"*"` is intentionally not accepted here. */
export type ConfigScope = z.infer<typeof ConfigScopeSchema>;

/** Exact namespace literals accepted by the current IAM configuration boundary. */
export type ConfigNamespace = z.infer<typeof ConfigNamespaceSchema>;

/** Exact IAM session-duration key literals. */
export type IamConfigKey = z.infer<typeof IamConfigKeySchema>;

/** Exact global audit-retention key literal. */
export type AuditConfigKey = z.infer<typeof AuditConfigKeySchema>;

/** Exact key literals accepted by the current IAM configuration boundary. */
export type ConfigKey = z.infer<typeof ConfigKeySchema>;

/** One permitted local configuration lookup. */
export type ConfigLookup = z.infer<typeof ConfigLookupSchema>;

/**
 * Resolves one configuration value. The future Config BC owns customer → common →
 * supplied-default lookup; IAM makes one call and never duplicates that fallback.
 */
export interface CustomerConfigPort {
    getConfig(
        scope: CustomerConfigScope,
        namespace: 'bc-iam',
        key: IamConfigKey,
        defaultValue: string
    ): Promise<string>;
    getConfig(
        scope: CommonConfigScope,
        namespace: 'bc-audit',
        key: 'AUDIT_RETENTION',
        defaultValue: string
    ): Promise<string>;
}
