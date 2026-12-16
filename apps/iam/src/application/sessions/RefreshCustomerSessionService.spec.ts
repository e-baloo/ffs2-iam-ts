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
import { NodeRefreshCredentialAdapter } from '../../adapters/outbound/crypto/NodeRefreshCredentialAdapter';
import { Iso8601DurationParserAdapter } from '../../adapters/outbound/durations/Iso8601DurationParserAdapter';
import type { CustomerConfigPort } from '../ports/CustomerConfigPort';
import type { IamUnitOfWorkPort } from '../ports/IamTransactionPort';
import type { CustomerSessionRecord } from '../ports/SessionRepositoryPort';
import { parseUnixTimestampSeconds } from '../../domain/durations';
import { RefreshCustomerSessionService } from './RefreshCustomerSessionService';
import type { RotateCustomerSessionRefreshCredentialService } from './RotateCustomerSessionRefreshCredentialService';

const CREDENTIAL = 'C'.repeat(43);
const CUSTOMER_ID = '1000000001';
const NOW_SECONDS = 1_000;
const context = { origin: 'http' as const };
const SESSION = { customerId: CUSTOMER_ID } as CustomerSessionRecord;

describe('RefreshCustomerSessionService', () => {
    it('resolves the owning customer\'s lifetimes before rotating', async () => {
        const { service, rotation, config } = createService({
            session: SESSION,
            values: { JWT_LIFETIME: 'PT10M', REFRESH_LIFETIME: 'PT2H', SESSION_IDLE_TIMEOUT: 'PT3H', SESSION_ABSOLUTE_TIMEOUT: 'PT5H' },
        });

        await service.execute({ refreshCredential: CREDENTIAL, auditContext: context });

        expect(config).toHaveBeenCalledTimes(4);
        expect(config.mock.calls.every(call => (call[0] as { customerId?: string }).customerId === CUSTOMER_ID)).toBe(true);
        expect(rotation.execute).toHaveBeenCalledExactlyOnceWith({
            refreshCredential: CREDENTIAL,
            jwtLifetimeMs: 600_000,
            refreshLifetimeMs: 7_200_000,
            auditContext: context,
        });
    });

    it('clamps the planned lifetimes to the configured idle and absolute timeouts', async () => {
        const { service, rotation } = createService({
            session: SESSION,
            values: { JWT_LIFETIME: 'PT1H', REFRESH_LIFETIME: 'P1D', SESSION_IDLE_TIMEOUT: 'PT30M', SESSION_ABSOLUTE_TIMEOUT: 'PT2H' },
        });

        await service.execute({ refreshCredential: CREDENTIAL, auditContext: context });

        expect(rotation.execute).toHaveBeenCalledWith(
            expect.objectContaining({ jwtLifetimeMs: 1_800_000, refreshLifetimeMs: 1_800_000 })
        );
    });

    it('still forwards an unknown credential with the default profile so replay detection stays with the rotation', async () => {
        const { service, rotation, config } = createService({ session: undefined });

        const result = await service.execute({ refreshCredential: CREDENTIAL, auditContext: context });

        expect(config).not.toHaveBeenCalled();
        expect(rotation.execute).toHaveBeenCalledExactlyOnceWith({
            refreshCredential: CREDENTIAL,
            jwtLifetimeMs: 3_600_000,
            refreshLifetimeMs: 3_600_000,
            auditContext: context,
        });
        expect(result).toEqual({ status: 'denied', reasonCode: 'refresh-credential-unavailable' });
    });

    it('does not decide anything when the preflight read fails', async () => {
        const { service, rotation } = createService({ preflightFails: true });

        await service.execute({ refreshCredential: CREDENTIAL, auditContext: context });

        expect(rotation.execute).toHaveBeenCalledOnce();
    });

    it('propagates configuration failures instead of reporting a denial', async () => {
        const { service, rotation } = createService({ session: SESSION, values: { JWT_LIFETIME: 'not-a-duration' } });

        await expect(service.execute({ refreshCredential: CREDENTIAL, auditContext: context })).rejects.toThrow();
        expect(rotation.execute).not.toHaveBeenCalled();
    });
});

const createService = (options: {
    readonly session?: CustomerSessionRecord | undefined;
    readonly values?: Readonly<Record<string, string>>;
    readonly preflightFails?: boolean;
}) => {
    const rotation = {
        execute: vi.fn(async () => ({ status: 'denied', reasonCode: 'refresh-credential-unavailable' })),
    };
    const config = vi.fn(async (_scope: unknown, _namespace: string, key: string, defaultValue: string) =>
        options.values?.[key] ?? defaultValue
    );
    const unitOfWork = {
        runInTransaction: (callback: (transaction: unknown) => unknown) => {
            if (options.preflightFails === true) {
                throw new Error('store unavailable');
            }

            return callback({ sessions: { findCustomerRefreshCredentialSession: () => options.session } });
        },
    } as unknown as IamUnitOfWorkPort;
    const service = new RefreshCustomerSessionService(
        unitOfWork,
        rotation as unknown as RotateCustomerSessionRefreshCredentialService,
        new NodeRefreshCredentialAdapter(),
        { getConfig: config } as unknown as CustomerConfigPort,
        new Iso8601DurationParserAdapter(),
        { now: () => parseUnixTimestampSeconds(NOW_SECONDS) }
    );

    return { service, rotation, config };
};
