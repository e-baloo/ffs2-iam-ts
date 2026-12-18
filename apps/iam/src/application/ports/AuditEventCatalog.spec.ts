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
import { AUDIT_EVENT_CATALOG, isApprovedAuditEvent } from './AuditEventCatalog';

describe('AuditEventCatalog', () => {
    it('has no authorization decision action: the calling BC audits its own decisions (ADR-104)', () => {
        expect(Object.keys(AUDIT_EVENT_CATALOG)).not.toContain('authorization.decision_denied');
        expect(isApprovedAuditEvent('authorization.decision_denied', 'permission-not-in-role')).toBe(false);
        expect(isApprovedAuditEvent('authorization.decision_denied', 'explicit-deny')).toBe(false);
    });

    it('still approves the mutation and machine-token events that remain audited', () => {
        expect(isApprovedAuditEvent('machine.token.issued', 'completed')).toBe(true);
        expect(isApprovedAuditEvent('machine.token.issuance_denied', 'invalid-client')).toBe(true);
    });
});
