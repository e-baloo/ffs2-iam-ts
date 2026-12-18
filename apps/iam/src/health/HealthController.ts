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

import { Controller, Get, Inject, Res } from '@nestjs/common';
import type { HttpReply } from '../adapters/inbound/http/HumanHttpSupport';
import { IAM_DI_TOKENS } from '../application/ports/di/tokens';
import { ApiContract } from '../contracts/http/HttpOperationContract';
import { healthContracts } from '../contracts/http/HealthHttpContract';
import { ReadinessMonitor } from './ReadinessMonitor';

@Controller('health')
export class HealthController {
    constructor(@Inject(IAM_DI_TOKENS.READINESS_MONITOR) private readonly readiness: ReadinessMonitor) {}

    @Get('live')
    @ApiContract(healthContracts.live)
    live(): { status: 'ok' } {
        return { status: 'ok' };
    }

    /** Ready only while the role's checks pass (ADR-102); the answer never says which one failed. */
    @Get('ready')
    @ApiContract(healthContracts.ready)
    ready(@Res({ passthrough: true }) reply: HttpReply): { status: 'ready' } | { status: 'not-ready' } {
        if (this.readiness.evaluate()) {
            return { status: 'ready' };
        }

        reply.code(503).header('Cache-Control', 'no-store');

        return { status: 'not-ready' };
    }
}
