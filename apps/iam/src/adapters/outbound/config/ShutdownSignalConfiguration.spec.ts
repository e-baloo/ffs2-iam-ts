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

import { ShutdownSignal } from '@nestjs/common';
import { describe, expect, it } from 'vitest';
import { selectShutdownSignals } from './ShutdownSignalConfiguration';

describe('selectShutdownSignals', () => {
    it('keeps every framework shutdown signal when no runtime configuration file is set', () => {
        expect(selectShutdownSignals({})).toEqual(Object.values(ShutdownSignal));
        expect(selectShutdownSignals({})).toContain(ShutdownSignal.SIGHUP);
    });

    it('leaves SIGHUP to the reload handler when the runtime configuration file is set', () => {
        const signals = selectShutdownSignals({
            IAM_CUSTOMER_ACCESS_TOKEN_RUNTIME_CONFIGURATION_FILE: '/etc/iam/manifest.json',
        });

        expect(signals).not.toContain(ShutdownSignal.SIGHUP);
        expect(signals).toContain(ShutdownSignal.SIGTERM);
        expect(signals).toContain(ShutdownSignal.SIGINT);
    });
});
