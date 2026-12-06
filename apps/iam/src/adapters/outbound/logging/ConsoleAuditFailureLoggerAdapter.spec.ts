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

import { describe, expect, it, vi } from 'vitest';
import { parseUuidV7 } from '../../../types/UuidV7';
import { ConsoleAuditFailureLoggerAdapter } from './ConsoleAuditFailureLoggerAdapter';

describe('ConsoleAuditFailureLoggerAdapter', () => {
    it('logs only safe event metadata and suppresses logger failures', () => {
        const write = vi.fn<(line: string) => void>();
        const logger = new ConsoleAuditFailureLoggerAdapter(write);

        logger.log({
            failureCode: 'audit-transaction-rolled-back',
            operation: 'audit-outbox-append',
            eventId: parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890ab'),
            action: 'session.refresh.replay_detected',
            reasonCode: 'refresh-credential-reuse',
        });

        expect(write).toHaveBeenCalledOnce();
        const logged = write.mock.calls[0]?.[0] ?? '';
        expect(JSON.parse(logged)).toEqual({
            component: 'iam',
            type: 'audit-persistence-failed',
            failureCode: 'audit-transaction-rolled-back',
            operation: 'audit-outbox-append',
            eventId: '018f47a2-7b3c-7def-8abc-1234567890ab',
            action: 'session.refresh.replay_detected',
            reasonCode: 'refresh-credential-reuse',
        });
        expect(logged).not.toContain('user-id');
        expect(logged).not.toContain('session-id');
        expect(logged).not.toContain('refresh-token');
        expect(logged).not.toContain('coordinationId');

        logger.log({ failureCode: 'local-state-store-unavailable', operation: 'customer-session-refresh' });
        expect(JSON.parse(write.mock.calls[1]?.[0] ?? '{}')).toMatchObject({
            type: 'local-state-store-unavailable',
            failureCode: 'local-state-store-unavailable',
            operation: 'customer-session-refresh',
        });

        const failingLogger = new ConsoleAuditFailureLoggerAdapter(() => {
            throw new Error('console unavailable');
        });
        expect(() =>
            failingLogger.log({ failureCode: 'local-state-store-unavailable', operation: 'customer-session-refresh' })
        ).not.toThrow();
    });
});
