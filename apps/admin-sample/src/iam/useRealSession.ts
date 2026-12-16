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

import { useSyncExternalStore } from 'react';
import type { RealSessionController, RealSessionState } from './RealSessionController';

const IDLE: RealSessionState = Object.freeze({ phase: 'idle' });
const subscribeNothing = (): (() => void) => () => undefined;
const idleState = (): RealSessionState => IDLE;

/** The real-session state, or a permanently idle state when the app runs as the simulated demo only. */
export const useRealSession = (controller: RealSessionController | undefined): RealSessionState =>
    useSyncExternalStore(controller?.subscribe ?? subscribeNothing, controller?.getState ?? idleState, idleState);
