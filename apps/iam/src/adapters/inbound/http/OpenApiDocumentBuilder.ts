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
import { RequestMethod } from '@nestjs/common';
import { GUARDS_METADATA, METHOD_METADATA, PATH_METADATA } from '@nestjs/common/constants';
import { z, type ZodType } from 'zod';
import { HTTP_OPERATION_CONTRACT_METADATA_KEY, type HttpOperationContract } from '../../../contracts/http/HttpOperationContract';
import { CustomerOperationGuard, readCustomerOperationRequirement } from './CustomerOperationGuard';
import {
    OPERATOR_REFRESH_COOKIE,
    REFRESH_COOKIE,
    SELECTION_BINDING_COOKIE,
    SELECTION_TICKET_COOKIE,
} from './HumanHttpSupport';
import { PlatformOperatorGuard, readPlatformOperatorRequirement } from './PlatformOperatorGuard';

type Json = null | boolean | number | string | readonly Json[] | { readonly [key: string]: Json };
type JsonObject = { [key: string]: Json };
type Controller = abstract new (...args: never[]) => unknown;

export type OpenApiInfo = Readonly<{ title: string; version: string; description: string }>;

const METHOD_NAMES: Readonly<Partial<Record<number, string>>> = {
    [RequestMethod.GET]: 'get',
    [RequestMethod.POST]: 'post',
    [RequestMethod.PUT]: 'put',
    [RequestMethod.DELETE]: 'delete',
    [RequestMethod.PATCH]: 'patch',
};
const METHOD_ORDER = ['get', 'post', 'put', 'patch', 'delete'] as const;

/**
 * Builds the OpenAPI 3.1 document of the HTTP surface from the Nest controller metadata and the Zod contracts
 * attached with `@ApiContract` (ADR-052): there is no second schema model. A route without a contract is still
 * listed (method, path, path parameters, authentication) and flagged `x-iam-contract: metadata-only`, so the
 * document never claims a body or answer that no runtime schema backs. The output is deterministic.
 */
export const buildOpenApiDocument = (controllers: readonly Controller[], info: OpenApiInfo): JsonObject => {
    const paths: Record<string, Record<string, JsonObject>> = {};
    const operationIds = new Set<string>();

    for (const controller of controllers) {
        const prefix = readPath(Reflect.getMetadata(PATH_METADATA, controller));
        const tag = controller.name.replace(/Controller$/, '');
        const guards = (Reflect.getMetadata(GUARDS_METADATA, controller) ?? []) as readonly unknown[];

        for (const methodName of Object.getOwnPropertyNames(controller.prototype)) {
            const handler = (controller.prototype as Record<string, unknown>)[methodName];
            const requestMethod =
                typeof handler === 'function' ? METHOD_NAMES[Reflect.getMetadata(METHOD_METADATA, handler)] : undefined;

            if (typeof handler !== 'function' || requestMethod === undefined) {
                continue;
            }

            const routePath = toOpenApiPath(prefix, readPath(Reflect.getMetadata(PATH_METADATA, handler)));
            const operationId = `${tag}_${methodName}`;

            if (operationIds.has(operationId) || paths[routePath]?.[requestMethod] !== undefined) {
                throw new Error(`Duplicate HTTP operation: ${requestMethod.toUpperCase()} ${routePath}.`);
            }

            operationIds.add(operationId);
            const contract = Reflect.getMetadata(HTTP_OPERATION_CONTRACT_METADATA_KEY, handler) as
                HttpOperationContract | undefined;
            (paths[routePath] ??= {})[requestMethod] = buildOperation({
                operationId,
                tag,
                routePath,
                handler,
                controller,
                guards,
                contract,
            });
        }
    }

    const sortedPaths: JsonObject = {};

    for (const routePath of Object.keys(paths).sort()) {
        const operations = paths[routePath] as Record<string, JsonObject>;
        const sorted: JsonObject = {};

        for (const method of METHOD_ORDER) {
            if (operations[method] !== undefined) {
                sorted[method] = operations[method];
            }
        }

        sortedPaths[routePath] = sorted;
    }

    return {
        openapi: '3.1.0',
        info: { title: info.title, version: info.version, description: info.description },
        paths: sortedPaths,
        components: {
            securitySchemes: {
                operatorAccessToken: {
                    type: 'http',
                    scheme: 'bearer',
                    bearerFormat: 'JWT',
                    description: 'The global platform-operator IAM access token (dedicated audience, no customer).',
                },
                customerAccessToken: {
                    type: 'http',
                    scheme: 'bearer',
                    bearerFormat: 'JWT',
                    description:
                        'A customer-session IAM access token; the customer always comes from the token, never the request.',
                },
                refreshCookie: {
                    type: 'apiKey',
                    in: 'cookie',
                    name: REFRESH_COOKIE,
                    description: 'The opaque customer-session refresh credential (Strict, HttpOnly, Secure); set by IAM, never read by scripts.',
                },
                operatorRefreshCookie: {
                    type: 'apiKey',
                    in: 'cookie',
                    name: OPERATOR_REFRESH_COOKIE,
                    description: 'The opaque platform-operator refresh credential (Strict, HttpOnly, Secure); set by IAM, never read by scripts.',
                },
                selectionTicketCookie: {
                    type: 'apiKey',
                    in: 'cookie',
                    name: SELECTION_TICKET_COOKIE,
                    description: 'The pending customer-selection ticket (Strict, HttpOnly, Secure, at most five minutes); sent with its binding cookie.',
                },
                machineClientBasic: {
                    type: 'http',
                    scheme: 'basic',
                    description:
                        'The machine client identifier and secret (RFC 6749 §2.3.1, form-urlencoded before Base64); the secret is never part of the request body.',
                },
                selectionBindingCookie: {
                    type: 'apiKey',
                    in: 'cookie',
                    name: SELECTION_BINDING_COOKIE,
                    description: 'The independent browser binding of the selection ticket; both cookies are required together.',
                },
            },
        },
    };
};

const buildOperation = (input: {
    operationId: string;
    tag: string;
    routePath: string;
    handler: unknown;
    controller: Controller;
    guards: readonly unknown[];
    contract: HttpOperationContract | undefined;
}): JsonObject => {
    const { contract } = input;
    const pathNames = [...input.routePath.matchAll(/\{([^}]+)\}/g)].map(match => match[1] as string);

    if (contract?.pathParameters !== undefined) {
        const declared = Object.keys(contract.pathParameters).sort();

        if (JSON.stringify(declared) !== JSON.stringify([...pathNames].sort())) {
            throw new Error(
                `The contract of ${input.operationId} does not declare exactly the path parameters of ${input.routePath}.`
            );
        }
    }

    const parameters: Json[] = pathNames.map(name => {
        const schema = contract?.pathParameters?.[name];

        return {
            name,
            in: 'path',
            required: true,
            schema: schema === undefined ? { type: 'string' } : toJsonSchema(schema, 'input'),
        };
    });

    if (contract?.query !== undefined) {
        const query = toJsonSchema(contract.query, 'input') as { properties?: Record<string, JsonObject>; required?: string[] };

        for (const name of Object.keys(query.properties ?? {}).sort()) {
            const { description, ...schema } = (query.properties as Record<string, JsonObject>)[name] as JsonObject;

            parameters.push({
                name,
                in: 'query',
                required: (query.required ?? []).includes(name),
                ...(description === undefined ? {} : { description }),
                schema,
            });
        }
    }

    const operation: JsonObject = {
        operationId: input.operationId,
        tags: [input.tag],
        ...(contract === undefined ? {} : { summary: contract.summary }),
        ...(contract?.description === undefined ? {} : { description: contract.description }),
        ...(parameters.length === 0 ? {} : { parameters }),
        ...(contract?.body === undefined
            ? {}
            : {
                  requestBody: {
                      required: true,
                      content: {
                          [contract.bodyMediaType ?? 'application/json']: { schema: toJsonSchema(contract.body, 'input') },
                      },
                  },
              }),
        responses:
            contract === undefined
                ? { default: { description: 'Not yet described by a runtime schema.' } }
                : buildResponses(contract),
        'x-iam-contract': contract === undefined ? 'metadata-only' : 'described',
        ...(contract?.requiresAllowedOrigin === true ? { 'x-iam-requires-allowed-origin': true } : {}),
        ...describeAuthentication(input),
    };

    return operation;
};

const buildResponses = (contract: HttpOperationContract): JsonObject => {
    const responses: JsonObject = {};

    for (const status of Object.keys(contract.responses).sort()) {
        const response = contract.responses[Number(status)];

        if (response === undefined) {
            continue;
        }

        responses[status] = {
            description: response.description,
            ...(response.headers === undefined
                ? {}
                : {
                      headers: Object.fromEntries(
                          Object.entries(response.headers)
                              .sort(([a], [b]) => a.localeCompare(b))
                              .map(([name, description]) => [name, { description, schema: { type: 'string' } }])
                      ),
                  }),
            ...(response.schema === undefined
                ? {}
                : { content: { 'application/json': { schema: toJsonSchema(response.schema, 'output') } } }),
            ...(response.plainText === true ? { content: { 'text/plain': { schema: { type: 'string' } } } } : {}),
        };
    }

    return responses;
};

/** Derived from the guards the controller declares; a route with no guard handles its own credentials. */
const describeAuthentication = (input: {
    handler: unknown;
    controller: Controller;
    guards: readonly unknown[];
    contract: HttpOperationContract | undefined;
}): JsonObject => {
    const handler = input.handler as object;

    if (input.guards.includes(PlatformOperatorGuard)) {
        const requirement = readPlatformOperatorRequirement(handler, input.controller);

        return {
            security: [{ operatorAccessToken: [] }],
            ...(requirement === undefined ? {} : { 'x-iam-requires-recent-proof': requirement.requireRecentProof }),
        };
    }

    if (input.guards.includes(CustomerOperationGuard)) {
        const requirement = readCustomerOperationRequirement(handler, input.controller);

        return {
            security: [{ customerAccessToken: [] }],
            ...(requirement === undefined
                ? {}
                : {
                      'x-iam-permission-id': requirement.permissionId,
                      'x-iam-requires-recent-proof': requirement.requireRecentProof === true,
                  }),
        };
    }

    const authentication = input.contract?.authentication;

    if (authentication === undefined) {
        return { 'x-iam-authentication': 'handled-in-controller' };
    }

    return authentication.length === 0
        ? { security: [], 'x-iam-authentication': 'public' }
        : {
              security: [Object.fromEntries([...authentication].sort().map(name => [name, [] as Json]))],
              'x-iam-authentication': 'handled-in-controller',
          };
};

const toJsonSchema = (schema: ZodType, io: 'input' | 'output'): Json => {
    const { $schema: _ignored, ...rest } = z.toJSONSchema(schema, { target: 'draft-2020-12', io, unrepresentable: 'throw' });

    return withReadablePatterns(rest as Json);
};

/**
 * The code marks "end of the string" with the lookahead `(?![\\s\\S])`. Without the `m` flag, which no contract uses, `$`
 * means the same in ECMAScript, so the document says `$`. The validating regular expressions themselves are not touched.
 */
const END_OF_STRING_LOOKAHEAD = '(?![\\s\\S])';

/**
 * Swagger UI fills every example value from the schema, and from a bare pattern it draws random text: an unbounded
 * repetition such as `(?:-[a-z0-9]+)*` gave strings of tens of thousands of characters. Each pattern the contracts use
 * therefore carries one short, synthetic example (never a real identifier). `IamOpenApiDocument.spec.ts` fails on a
 * pattern without an example, or on an example its own pattern rejects.
 */
const PATTERN_EXAMPLES: Readonly<Record<string, string>> = Object.freeze({
    '^(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9]{10})$': '1000000001',
    '^[0-9a-f]{64}$': '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
    '^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$': '0190f3a2-5b6c-7d8e-9f01-23456789abcd',
    '^[1-9][0-9]{0,8}$': '1',
    '^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$': 'role-1',
    '^[A-Za-z0-9_-]{43}$': 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ',
    '^[a-z0-9]+(?:-[a-z0-9]+)*$': 'paris',
    '^[a-z0-9]+(?:-[a-z0-9]+)*(?:[:.][a-z0-9]+(?:-[a-z0-9]+)*)*$': 'crm:contact.read',
    '^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$': 'crm',
});

const withReadablePatterns = (value: Json): Json => {
    if (Array.isArray(value)) {
        return value.map(withReadablePatterns);
    }

    if (typeof value === 'object' && value !== null) {
        const entries = Object.entries(value).map(([key, entry]): [string, Json] => [
            key,
            key === 'pattern' && typeof entry === 'string' && entry.endsWith(END_OF_STRING_LOOKAHEAD)
                ? `${entry.slice(0, -END_OF_STRING_LOOKAHEAD.length)}$`
                : withReadablePatterns(entry as Json),
        ]);
        const pattern = entries.find(([key]) => key === 'pattern')?.[1];
        const example = typeof pattern === 'string' ? PATTERN_EXAMPLES[pattern] : undefined;

        return Object.fromEntries(
            example === undefined || 'example' in value || 'examples' in value ? entries : [...entries, ['example', example]]
        ) as Json;
    }

    return value;
};

const readPath = (value: unknown): string => (typeof value === 'string' ? value : '');

/** `/operator` + `customers/:customerId/roles` -> `/operator/customers/{customerId}/roles`. */
const toOpenApiPath = (prefix: string, routePath: string): string => {
    const segments = `${prefix}/${routePath}`
        .split('/')
        .filter(segment => segment.length > 0)
        .map(segment => (segment.startsWith(':') ? `{${segment.slice(1)}}` : segment));

    return `/${segments.join('/')}`;
};
