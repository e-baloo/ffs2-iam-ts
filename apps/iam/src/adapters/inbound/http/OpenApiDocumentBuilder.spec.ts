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

import 'reflect-metadata';
import { Controller, Get, Post, UseGuards } from '@nestjs/common';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { ApiContract } from '../../../contracts/http/HttpOperationContract';
import { NumberedPageQuerySchema } from '../../../contracts/http/CommonHttpContract';
import { CustomerOperationGuard, RequireCustomerOperation } from './CustomerOperationGuard';
import { buildOpenApiDocument } from './OpenApiDocumentBuilder';
import { PlatformOperatorGuard, RequirePlatformOperator } from './PlatformOperatorGuard';
import { readNumberedPageQuery } from './HumanHttpSupport';

const info = { title: 'T', version: '1', description: 'D' };
const Id = z.string().regex(/^[a-z]+$/);

@Controller('things')
@UseGuards(PlatformOperatorGuard)
class ThingsController {
    @Get(':thingId')
    @RequirePlatformOperator({ requireRecentProof: false })
    @ApiContract({
        summary: 'Read a thing.',
        pathParameters: { thingId: Id },
        query: z.strictObject({ q: z.string().min(2).optional().describe('Search term.'), mode: z.enum(['a', 'b']) }),
        responses: { 200: { description: 'The thing.', schema: z.strictObject({ id: Id, count: z.number().int().nullable() }) } },
    })
    read(): void {}

    @Post()
    @RequirePlatformOperator({ requireRecentProof: true })
    @ApiContract({
        summary: 'Create a thing.',
        body: z.strictObject({ name: z.string().min(1) }),
        responses: {
            201: { description: 'Created.' },
            401: { description: 'No token.', headers: { 'WWW-Authenticate': 'Always Bearer.' } },
        },
    })
    create(): void {}

    notARoute(): void {}
}

@Controller('admin/roles')
@UseGuards(CustomerOperationGuard)
class RolesController {
    @Get()
    @RequireCustomerOperation({ permissionId: 'bc-iam:role.read', target: { kind: 'customer' } })
    list(): void {}
}

@Controller('auth')
class OpenController {
    @Get('start')
    start(): void {}

    @Get('page')
    @ApiContract({
        summary: 'A public page.',
        description: 'Plain text.',
        authentication: [],
        responses: { 200: { description: 'Text.', plainText: true } },
    })
    page(): void {}

    @Post('cookie')
    @ApiContract({
        summary: 'A cookie route.',
        authentication: ['selectionTicketCookie', 'refreshCookie'],
        requiresAllowedOrigin: true,
        responses: { 204: { description: 'Done.' } },
    })
    cookie(): void {}

    @Get()
    root(): void {}
}

describe('buildOpenApiDocument', () => {
    const document = buildOpenApiDocument([ThingsController, RolesController, OpenController], info) as {
        paths: Record<string, Record<string, Record<string, any>>>;
    };

    it('turns Nest paths into OpenAPI paths, skips non-route methods and orders paths and methods deterministically', () => {
        expect(Object.keys(document.paths)).toEqual(['/admin/roles', '/auth', '/auth/cookie', '/auth/page', '/auth/start', '/things', '/things/{thingId}']);
        expect(Object.keys(document.paths['/things'] ?? {})).toEqual(['post']);
        expect(JSON.stringify(Object.values(document.paths))).not.toContain('notARoute');
        expect(JSON.stringify(buildOpenApiDocument([OpenController, RolesController, ThingsController], info))).toBe(
            JSON.stringify(buildOpenApiDocument([ThingsController, RolesController, OpenController], info))
        );
    });

    it('derives authentication from the guards, never from the request', () => {
        expect(document.paths['/things/{thingId}']?.get).toMatchObject({
            security: [{ operatorAccessToken: [] }],
            'x-iam-requires-recent-proof': false,
        });
        expect(document.paths['/things']?.post).toMatchObject({ 'x-iam-requires-recent-proof': true });
        expect(document.paths['/admin/roles']?.get).toMatchObject({
            security: [{ customerAccessToken: [] }],
            'x-iam-permission-id': 'bc-iam:role.read',
        });
        expect(document.paths['/auth/start']?.get).toMatchObject({ 'x-iam-authentication': 'handled-in-controller' });
        expect(document.paths['/auth/start']?.get?.security).toBeUndefined();
    });

    it('records the authentication a described route without guard declares: public, or every credential it needs', () => {
        expect(document.paths['/auth/page']?.get).toMatchObject({
            security: [],
            'x-iam-authentication': 'public',
            description: 'Plain text.',
            responses: { 200: { content: { 'text/plain': { schema: { type: 'string' } } } } },
        });
        expect(document.paths['/auth/cookie']?.post).toMatchObject({
            security: [{ refreshCookie: [], selectionTicketCookie: [] }],
            'x-iam-authentication': 'handled-in-controller',
            'x-iam-requires-allowed-origin': true,
        });
        expect(document.paths['/auth/page']?.get?.['x-iam-requires-allowed-origin']).toBeUndefined();
    });

    it('describes a contracted operation from its Zod schemas and nothing more', () => {
        const read = document.paths['/things/{thingId}']?.get;

        expect(read).toMatchObject({
            operationId: 'Things_read',
            summary: 'Read a thing.',
            'x-iam-contract': 'described',
            parameters: [
                { name: 'thingId', in: 'path', required: true, schema: { type: 'string', pattern: '^[a-z]+$' } },
                { name: 'mode', in: 'query', required: true, schema: { type: 'string', enum: ['a', 'b'] } },
                {
                    name: 'q',
                    in: 'query',
                    required: false,
                    description: 'Search term.',
                    schema: { type: 'string', minLength: 2 },
                },
            ],
            responses: {
                200: {
                    content: {
                        'application/json': {
                            schema: { type: 'object', additionalProperties: false, required: ['id', 'count'] },
                        },
                    },
                },
            },
        });
        expect(document.paths['/things']?.post).toMatchObject({
            requestBody: { required: true, content: { 'application/json': { schema: { additionalProperties: false } } } },
            responses: {
                201: { description: 'Created.' },
                401: { headers: { 'WWW-Authenticate': { description: 'Always Bearer.' } } },
            },
        });
        expect(JSON.stringify(document)).not.toContain('$schema');
    });

    it('lists an operation without a contract as metadata-only, with its path parameters as plain strings', () => {
        expect(document.paths['/auth/start']?.get).toMatchObject({
            'x-iam-contract': 'metadata-only',
            responses: { default: { description: 'Not yet described by a runtime schema.' } },
        });
        expect(document.paths['/auth/start']?.get?.requestBody).toBeUndefined();
    });

    it('refuses a contract that does not name exactly the path parameters of its route', () => {
        @Controller('bad')
        class BadController {
            @Get(':a/:b')
            @ApiContract({ summary: 's', pathParameters: { a: Id }, responses: {} })
            run(): void {}
        }

        expect(() => buildOpenApiDocument([BadController], info)).toThrow(/does not declare exactly the path parameters/);
    });

    it('refuses two routes with the same method and path', () => {
        @Controller('dup')
        class DupController {
            @Get('x')
            one(): void {}

            @Get('/x')
            two(): void {}
        }

        expect(() => buildOpenApiDocument([DupController], info)).toThrow(/Duplicate HTTP operation/);
    });
});

describe('numbered page query contract', () => {
    it('documents every query the route accepts, and rejects unknown parameters like the route does', () => {
        for (const query of [
            {},
            { page: '1' },
            { page_size: '10' },
            { page: '2', page_size: '100' },
            { page: '1000000', page_size: '25' },
        ]) {
            expect(readNumberedPageQuery(query), JSON.stringify(query)).toBeDefined();
            expect(NumberedPageQuerySchema.safeParse(query).success, JSON.stringify(query)).toBe(true);
        }

        for (const query of [{ other: '1' }, { page: '1', extra: 'x' }]) {
            expect(readNumberedPageQuery(query)).toBeUndefined();
            expect(NumberedPageQuerySchema.safeParse(query).success).toBe(false);
        }

        // The pattern is syntactic: bounds (page_size 10-100) are enforced, and documented, by the route.
        for (const query of [
            { page: '0' },
            { page: '01' },
            { page: '-1' },
            { page: '1.5' },
            { page_size: 'ten' },
            { page_size: '' },
        ]) {
            expect(readNumberedPageQuery(query), JSON.stringify(query)).toBeUndefined();
            expect(NumberedPageQuerySchema.safeParse(query).success, JSON.stringify(query)).toBe(false);
        }
    });
});
