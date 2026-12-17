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

import { Controller, Get } from '@nestjs/common';
import { ApiContract } from '../contracts/http/HttpOperationContract';
import { healthContracts } from '../contracts/http/HealthHttpContract';

@Controller('health')
export class HealthController {
    @Get('live')
    @ApiContract(healthContracts.live)
    live(): { status: 'ok' } {
        return { status: 'ok' };
    }

    @Get('ready')
    @ApiContract(healthContracts.ready)
    ready(): { status: 'ready' } {
        return { status: 'ready' };
    }
}
