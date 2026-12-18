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
import { IAM_DI_TOKENS } from '../../../application/ports/di/tokens';
import type { AccessTokenPublicKeySetPort } from '../../../application/ports/AccessTokenPublicKeySetPort';
import { ApiContract } from '../../../contracts/http/HttpOperationContract';
import { JwksResponseSchema, jwksContracts } from '../../../contracts/http/JwksHttpContract';
import { sendJson, sendText, type HttpReply } from './HumanHttpSupport';

/** Consumers may reuse the key set for five minutes; a rotation is therefore visible to them within that time. */
const KEY_SET_CACHE_CONTROL = 'public, max-age=300';

/**
 * Publishes the verification keys of IAM access tokens at the conventional well-known path. It is public and
 * read-only, serves the keyring currently in force (the trusted `SIGHUP` reload is visible on the next request) and
 * never exposes private material, configuration or file paths.
 */
@Controller('.well-known')
export class JwksController {
    constructor(
        @Inject(IAM_DI_TOKENS.ACCESS_TOKEN_PUBLIC_KEY_SET)
        private readonly keySet: AccessTokenPublicKeySetPort | null
    ) {}

    @Get('jwks.json')
    @ApiContract(jwksContracts.keys)
    keys(@Res() reply: HttpReply): HttpReply {
        let published;

        try {
            published = this.keySet?.currentPublicKeySet();
        } catch {
            published = undefined;
        }

        const parsed = published === undefined ? undefined : JwksResponseSchema.safeParse(published);

        reply.header('X-Content-Type-Options', 'nosniff');

        if (parsed === undefined || !parsed.success) {
            reply.header('Cache-Control', 'no-store');

            return sendText(reply, 503, 'The key set is unavailable.');
        }

        reply.header('Cache-Control', KEY_SET_CACHE_CONTROL);

        return sendJson(reply, 200, parsed.data);
    }
}
