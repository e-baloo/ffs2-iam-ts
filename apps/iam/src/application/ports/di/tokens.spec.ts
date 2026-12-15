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

import { describe, expect, it } from 'vitest';
import { COMMON_DI_TOKENS, IAM_DI_TOKENS } from './tokens';

describe('shared technical DI token declarations', () => {
    it('uses the single canonical owner and a frozen registry', () => {
        expect(Object.isFrozen(COMMON_DI_TOKENS)).toBe(true);
        expect(Symbol.keyFor(COMMON_DI_TOKENS.CLOCK)).toBe('common:clock');
        expect(Symbol.keyFor(COMMON_DI_TOKENS.DURATION_PARSER)).toBe('common:duration-parser');
        expect(Symbol.keyFor(COMMON_DI_TOKENS.UUID_V7)).toBe('common:uuid-v7');
        expect(Symbol.keyFor(COMMON_DI_TOKENS.REFRESH_CREDENTIALS)).toBe('common:refresh-credentials');
        expect(Object.isFrozen(IAM_DI_TOKENS)).toBe(true);
        expect(Symbol.keyFor(IAM_DI_TOKENS.SQLITE_DATABASE_PATH)).toBe('iam:sqlite-database-path');
        expect(Symbol.keyFor(IAM_DI_TOKENS.ORGANIZATION_DIRECTORY)).toBe('iam:organization-directory');
        expect(Symbol.keyFor(IAM_DI_TOKENS.SQLITE_RUNTIME)).toBe('iam:sqlite-runtime');
        expect(Symbol.keyFor(IAM_DI_TOKENS.OUTBOX_DELIVERY)).toBe('iam:outbox-delivery');
        expect(Symbol.keyFor(IAM_DI_TOKENS.OUTBOX_METRICS)).toBe('iam:outbox-metrics');
        expect(Symbol.keyFor(IAM_DI_TOKENS.OUTBOX_PUBLISHER)).toBe('iam:outbox-publisher');
        expect(Symbol.keyFor(IAM_DI_TOKENS.CUSTOMER_CONFIG)).toBe('iam:customer-config');
        expect(Symbol.keyFor(IAM_DI_TOKENS.AUDIT_WRITE_METRICS)).toBe('iam:audit-write-metrics');
        expect(Symbol.keyFor(IAM_DI_TOKENS.AUDIT_FAILURE_LOGGER)).toBe('iam:audit-failure-logger');
        expect(Symbol.keyFor(IAM_DI_TOKENS.AUDIT_RETENTION_MAINTENANCE)).toBe('iam:audit-retention-maintenance');
        expect(Symbol.keyFor(IAM_DI_TOKENS.AUDIT_RETENTION_CLEANUP)).toBe('iam:audit-retention-cleanup');
        expect(Symbol.keyFor(IAM_DI_TOKENS.USER_IDENTITY_AUDIT_EVENTS)).toBe('iam:user-identity-audit-events');
        expect(Symbol.keyFor(IAM_DI_TOKENS.MEMBERSHIP_AUDIT_EVENTS)).toBe('iam:membership-audit-events');
        expect(Symbol.keyFor(IAM_DI_TOKENS.CUSTOMER_SESSION_AUDIT_EVENTS)).toBe('iam:customer-session-audit-events');
        expect(Symbol.keyFor(IAM_DI_TOKENS.CUSTOMER_ACCESS_TOKEN_SIGNER)).toBe('iam:customer-access-token-signer');
        expect(Symbol.keyFor(IAM_DI_TOKENS.CUSTOMER_ACCESS_TOKEN_VERIFIER)).toBe('iam:customer-access-token-verifier');
        expect(Symbol.keyFor(IAM_DI_TOKENS.CUSTOMER_ACCESS_TOKEN_RUNTIME)).toBe('iam:customer-access-token-runtime');
        expect(Symbol.keyFor(IAM_DI_TOKENS.CUSTOMER_ACCESS_TOKEN_AUTHENTICATOR)).toBe(
            'iam:customer-access-token-authenticator'
        );
        expect(Symbol.keyFor(IAM_DI_TOKENS.CUSTOMER_SESSION_SWITCHER)).toBe('iam:customer-session-switcher');
    });
});
