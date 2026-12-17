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
import { FastifyAdapter } from '@nestjs/platform-fastify';
import { Test } from '@nestjs/testing';
import { describe, expect, it, vi } from 'vitest';
import { IAM_DI_TOKENS } from '../../../application/ports/di/tokens';
import { numberedPageSchema } from '../../../contracts/http/CommonHttpContract';
import {
    ApprovePermissionCatalogResponseSchema,
    ImportPermissionCatalogResponseSchema,
    PlatformOperatorItemSchema,
    ProvisionCustomerAdministratorResponseSchema,
    RevokePermissionCatalogApprovalResponseSchema,
} from '../../../contracts/http/OperatorAdministrationHttpContract';
import { OperatorController } from './OperatorController';

const BEARER = { authorization: 'Bearer header.payload.signature' };
const JSON_HEADERS = { ...BEARER, 'content-type': 'application/json' };
const OPERATOR = Object.freeze({ userId: 'operator-1', sessionId: 'session-1', customerId: '1000000009' });
const ROLE_ID = '018f47a2-7b3c-7def-8abc-00000000a001';

describe('OperatorController', () => {
    describe('guard', () => {
        it('requires strictly fresh proof on every route and passes the authenticated principal to the use case', async () => {
            const f = await fixture();

            try {
                expect((await f.status('user-a', { status: 'suspended' })).statusCode).toBe(204);
                expect(f.authorizer.execute).toHaveBeenLastCalledWith({
                    accessToken: 'header.payload.signature',
                    requireRecentProof: true,
                });

                expect((await f.provision('1000000001', 'user-a')).statusCode).toBe(201);
                expect(f.authorizer.execute).toHaveBeenLastCalledWith({
                    accessToken: 'header.payload.signature',
                    requireRecentProof: true,
                });
                expect(f.statuses.suspendUser).toHaveBeenCalledExactlyOnceWith({
                    userId: 'user-a',
                    authenticatedOperator: OPERATOR,
                    origin: 'http',
                });
                expect(f.provisioner.provision).toHaveBeenCalledExactlyOnceWith({
                    customerId: '1000000001',
                    userId: 'user-a',
                    authenticatedOperator: OPERATOR,
                    origin: 'http',
                });
            } finally {
                await f.close();
            }
        });

        it('answers 401, a generic 404 for a non-operator, a specific 403 only for stale proof, and fails closed', async () => {
            const f = await fixture();

            try {
                const calls = [
                    () => f.status('user-a', { status: 'suspended' }, {}),
                    () => f.status('user-a', { status: 'suspended' }),
                    () => f.provision('1000000001', 'user-a', {}),
                    () => f.provision('1000000001', 'user-a'),
                ];

                for (const call of calls.filter((_, index) => index % 2 === 0)) {
                    const anonymous = await call();

                    expect(anonymous.statusCode).toBe(401);
                    expect(anonymous.headers['www-authenticate']).toBe('Bearer');
                }

                for (const call of calls.filter((_, index) => index % 2 === 1)) {
                    f.authorizer.execute.mockResolvedValueOnce({ status: 'unauthenticated' });
                    expect((await call()).statusCode).toBe(401);

                    f.authorizer.execute.mockResolvedValueOnce({ status: 'denied', reason: 'not-operator' });
                    const hidden = await call();

                    expect(hidden.statusCode).toBe(404);
                    expect(hidden.json()).toEqual({ error: 'not-found' });

                    f.authorizer.execute.mockResolvedValueOnce({ status: 'denied', reason: 'recent-proof-required' });
                    const stale = await call();

                    expect(stale.statusCode).toBe(403);
                    expect(stale.json()).toEqual({ error: 'recent-proof-required' });

                    f.authorizer.execute.mockResolvedValueOnce({ status: 'denied', reason: 'invalid-request' });
                    expect((await call()).statusCode).toBe(403);

                    f.authorizer.execute.mockRejectedValueOnce(new Error('database detail'));
                    const outage = await call();

                    expect(outage.statusCode).toBe(503);
                    expect(outage.body).not.toContain('database');
                }

                expect(f.statuses.suspendUser).not.toHaveBeenCalled();
                expect(f.provisioner.provision).not.toHaveBeenCalled();
            } finally {
                await f.close();
            }
        });

        it('is unavailable (503) without a configured authorizer, and never reaches a use case', async () => {
            const f = await fixture({ authorizer: null });

            try {
                expect((await f.status('user-a', { status: 'suspended' })).statusCode).toBe(503);
                expect((await f.provision('1000000001', 'user-a')).statusCode).toBe(503);
                expect(f.statuses.suspendUser).not.toHaveBeenCalled();
            } finally {
                await f.close();
            }
        });

        it('sets no-store headers on every answer', async () => {
            const f = await fixture();

            try {
                for (const response of [await f.status('user-a', { status: 'suspended' }), await f.status('user-a', { status: 'suspended' }, {})]) {
                    expect(response.headers['cache-control']).toContain('no-store');
                    expect(response.headers['x-content-type-options']).toBe('nosniff');
                }
            } finally {
                await f.close();
            }
        });
    });

    describe('PUT /operator/users/{userId}/status', () => {
        it('suspends and reactivates with 204, the status coming only from the body', async () => {
            const f = await fixture();

            try {
                expect((await f.status('user-a', { status: 'suspended' })).statusCode).toBe(204);
                expect((await f.status('user-a', { status: 'active' })).statusCode).toBe(204);
                expect(f.statuses.suspendUser).toHaveBeenCalledOnce();
                expect(f.statuses.reactivateUser).toHaveBeenCalledOnce();
            } finally {
                await f.close();
            }
        });

        it('rejects anything but exactly {status}, a wrong media type and a missing body before any change', async () => {
            const f = await fixture();

            try {
                for (const body of [{}, { status: 'deleted' }, { status: 'active', extra: 1 }, { status: 1 }, []]) {
                    const response = await f.status('user-a', body);

                    expect(response.statusCode, JSON.stringify(body)).toBe(400);
                    expect(response.json()).toEqual({ error: 'invalid-request' });
                }

                expect(
                    (await f.app.inject({ method: 'PUT', url: '/operator/users/user-a/status', headers: { ...BEARER, 'content-type': 'text/plain' }, payload: 'suspended' })).statusCode
                ).toBe(415);
                expect(f.statuses.suspendUser).not.toHaveBeenCalled();
                expect(f.statuses.reactivateUser).not.toHaveBeenCalled();
            } finally {
                await f.close();
            }
        });

        it('maps outcomes: 409 for last operator and deleted User, 403 for a lost authority, one 404 otherwise', async () => {
            const f = await fixture();

            try {
                const denied = (reasonCode: string) => ({ status: 'denied', reasonCode, auditPersisted: true });

                f.statuses.suspendUser.mockReturnValueOnce(denied('last-platform-operator'));
                const last = await f.status('user-a', { status: 'suspended' });
                expect([last.statusCode, last.json()]).toEqual([409, { error: 'last-platform-operator' }]);

                f.statuses.suspendUser.mockReturnValueOnce(denied('user-unavailable'));
                const deleted = await f.status('user-a', { status: 'suspended' });
                expect([deleted.statusCode, deleted.json()]).toEqual([409, { error: 'user-unavailable' }]);

                f.statuses.suspendUser.mockReturnValueOnce(denied('actor-not-authorized'));
                const lost = await f.status('user-a', { status: 'suspended' });
                expect([lost.statusCode, lost.json()]).toEqual([403, { error: 'forbidden' }]);

                for (const reason of ['user-not-found', 'invalid-command']) {
                    f.statuses.reactivateUser.mockReturnValueOnce(denied(reason));
                    const missing = await f.status('user-a', { status: 'active' });
                    expect([missing.statusCode, missing.json()]).toEqual([404, { error: 'not-found' }]);
                }
            } finally {
                await f.close();
            }
        });

        it('answers 404 for a malformed User id without calling the use case, and 503 on failure or when unconfigured', async () => {
            const f = await fixture();

            try {
                for (const id of ['%20', 'a%2Fb', '-leading', 'semi%3Bcolon']) {
                    expect((await f.status(id, { status: 'suspended' })).statusCode, id).toBe(404);
                }

                expect(f.statuses.suspendUser).not.toHaveBeenCalled();

                f.statuses.suspendUser.mockImplementationOnce(() => {
                    throw new Error('database detail');
                });
                const outage = await f.status('user-a', { status: 'suspended' });

                expect(outage.statusCode).toBe(503);
                expect(outage.body).not.toContain('database');
            } finally {
                await f.close();
            }

            const unconfigured = await fixture({ statuses: null });

            try {
                expect((await unconfigured.status('user-a', { status: 'suspended' })).statusCode).toBe(503);
            } finally {
                await unconfigured.close();
            }
        });
    });

    describe('POST /operator/customers/{customerId}/administrators/{userId}', () => {
        it('answers 201 with the role id, the User id and whether the role was created', async () => {
            const f = await fixture();

            try {
                const response = await f.provision('1000000001', 'user-a');

                expect(response.statusCode).toBe(201);
                expect(response.json()).toEqual({ role_id: ROLE_ID, user_id: 'user-a', role_created: true });
                expect(ProvisionCustomerAdministratorResponseSchema.safeParse(response.json()).success).toBe(true);
            } finally {
                await f.close();
            }
        });

        it('maps outcomes: 409 with the reason, 403 for a lost authority, one 404 otherwise', async () => {
            const f = await fixture();

            try {
                const denied = (reasonCode: string) => ({ status: 'denied', reasonCode, auditPersisted: true });

                for (const reason of ['assignment-already-exists', 'principal-unavailable', 'scope-unavailable', 'role-conflict']) {
                    f.provisioner.provision.mockReturnValueOnce(denied(reason));
                    const response = await f.provision('1000000001', 'user-a');

                    expect([response.statusCode, response.json()], reason).toEqual([409, { error: reason }]);
                }

                f.provisioner.provision.mockReturnValueOnce(denied('actor-not-authorized'));
                expect((await f.provision('1000000001', 'user-a')).statusCode).toBe(403);

                for (const reason of ['role-not-found', 'invalid-command']) {
                    f.provisioner.provision.mockReturnValueOnce(denied(reason));
                    expect((await f.provision('1000000001', 'user-a')).statusCode, reason).toBe(404);
                }
            } finally {
                await f.close();
            }
        });

        it('answers 404 for a malformed customer or User id without calling the use case, and 503 on failure or when unconfigured', async () => {
            const f = await fixture();

            try {
                for (const [customerId, userId] of [
                    ['1000000001', '%20'],
                    ['1000000001', 'a%2Fb'],
                    ['abc', 'user-a'],
                    ['100000000', 'user-a'],
                    ['10000000011', 'user-a'],
                    ['*', 'user-a'],
                ] as const) {
                    expect((await f.provision(customerId, userId)).statusCode, `${customerId}/${userId}`).toBe(404);
                }

                expect(f.provisioner.provision).not.toHaveBeenCalled();

                f.provisioner.provision.mockImplementationOnce(() => {
                    throw new Error('database detail');
                });
                const outage = await f.provision('1000000001', 'user-a');

                expect(outage.statusCode).toBe(503);
                expect(outage.body).not.toContain('database');
            } finally {
                await f.close();
            }

            const unconfigured = await fixture({ provisioner: null });

            try {
                expect((await unconfigured.provision('1000000001', 'user-a')).statusCode).toBe(503);
            } finally {
                await unconfigured.close();
            }
        });

        it('takes no customer from the request body or query: the path alone decides', async () => {
            const f = await fixture();

            try {
                await f.app.inject({
                    method: 'POST',
                    url: '/operator/customers/1000000001/administrators/user-a?customerId=1000000002',
                    headers: JSON_HEADERS,
                    payload: { customerId: '1000000003' },
                });

                expect(f.provisioner.provision).toHaveBeenCalledExactlyOnceWith(
                    expect.objectContaining({ customerId: '1000000001', userId: 'user-a' })
                );
            } finally {
                await f.close();
            }
        });
    });

    describe('operator binding routes (ADR-067)', () => {
        it('requires strictly fresh proof, passes the authenticated principal and the path User, and answers 204', async () => {
            const f = await fixture();

            try {
                expect((await f.grant('user-a')).statusCode).toBe(204);
                expect(f.authorizer.execute).toHaveBeenLastCalledWith({
                    accessToken: 'header.payload.signature',
                    requireRecentProof: true,
                });
                expect((await f.revoke('user-a')).statusCode).toBe(204);
                expect(f.authorizer.execute).toHaveBeenLastCalledWith({
                    accessToken: 'header.payload.signature',
                    requireRecentProof: true,
                });
                expect(f.operators.grantOperator).toHaveBeenCalledExactlyOnceWith({
                    userId: 'user-a',
                    authenticatedOperator: OPERATOR,
                    origin: 'http',
                });
                expect(f.operators.revokeOperator).toHaveBeenCalledExactlyOnceWith({
                    userId: 'user-a',
                    authenticatedOperator: OPERATOR,
                    origin: 'http',
                });
            } finally {
                await f.close();
            }
        });

        it('answers 401 and a generic 404 for a non-operator before any use case, on both routes', async () => {
            const f = await fixture();

            try {
                for (const call of [f.grant, f.revoke]) {
                    const anonymous = await call('user-a', {});

                    expect(anonymous.statusCode).toBe(401);
                    expect(anonymous.headers['www-authenticate']).toBe('Bearer');

                    f.authorizer.execute.mockResolvedValueOnce({ status: 'denied', reason: 'not-operator' });
                    expect((await call('user-a')).statusCode).toBe(404);

                    f.authorizer.execute.mockResolvedValueOnce({ status: 'denied', reason: 'recent-proof-required' });
                    expect((await call('user-a')).json()).toEqual({ error: 'recent-proof-required' });
                }

                expect(f.operators.grantOperator).not.toHaveBeenCalled();
                expect(f.operators.revokeOperator).not.toHaveBeenCalled();
            } finally {
                await f.close();
            }
        });

        it('maps outcomes: 409 for last operator and unavailable User, 403 for a lost authority, one 404 otherwise', async () => {
            const f = await fixture();

            try {
                const deny = (reasonCode: string) => ({ status: 'denied', reasonCode, auditPersisted: true });

                f.operators.grantOperator.mockReturnValueOnce(deny('user-unavailable'));
                expect((await f.grant('user-a')).json()).toEqual({ error: 'user-unavailable' });
                f.operators.revokeOperator.mockReturnValueOnce(deny('last-platform-operator'));
                const last = await f.revoke('user-a');

                expect(last.statusCode).toBe(409);
                expect(last.json()).toEqual({ error: 'last-platform-operator' });

                f.operators.grantOperator.mockReturnValueOnce(deny('actor-not-authorized'));
                expect((await f.grant('user-a')).statusCode).toBe(403);
                f.operators.revokeOperator.mockReturnValueOnce(deny('actor-not-authorized'));
                expect((await f.revoke('user-a')).statusCode).toBe(403);

                for (const reasonCode of ['user-not-found', 'invalid-command']) {
                    f.operators.grantOperator.mockReturnValueOnce(deny(reasonCode));
                    const notFound = await f.grant('user-a');

                    expect(notFound.statusCode).toBe(404);
                    expect(notFound.json()).toEqual({ error: 'not-found' });
                }
            } finally {
                await f.close();
            }
        });

        it('answers 404 for a malformed User id without calling the use case, and 503 on failure or when unconfigured', async () => {
            const f = await fixture();

            try {
                for (const id of ['%20', 'a%2Fb', '-leading', 'semi%3Bcolon']) {
                    expect((await f.grant(id)).statusCode, id).toBe(404);
                    expect((await f.revoke(id)).statusCode, id).toBe(404);
                }

                expect(f.operators.grantOperator).not.toHaveBeenCalled();
                expect(f.operators.revokeOperator).not.toHaveBeenCalled();

                f.operators.revokeOperator.mockImplementationOnce(() => {
                    throw new Error('database detail');
                });
                const outage = await f.revoke('user-a');

                expect(outage.statusCode).toBe(503);
                expect(outage.body).not.toContain('database');
            } finally {
                await f.close();
            }

            const unconfigured = await fixture({ operators: null });

            try {
                expect((await unconfigured.grant('user-a')).statusCode).toBe(503);
                expect((await unconfigured.revoke('user-a')).statusCode).toBe(503);
            } finally {
                await unconfigured.close();
            }
        });
    });

    describe('GET /operator/operators (ADR-071)', () => {
        it('returns the numbered page for an active operator without requiring strictly fresh proof', async () => {
            const f = await fixture();

            try {
                const response = await f.list('?page=2&page_size=10');

                expect(response.statusCode).toBe(200);
                expect(response.json().items[0]).toMatchObject({ user_id: 'op-a', binding_status: 'active' });
                expect(numberedPageSchema(PlatformOperatorItemSchema).safeParse(response.json()).success).toBe(true);
                expect(f.lister.execute).toHaveBeenCalledExactlyOnceWith({ page: 2, page_size: 10 });
                expect(f.authorizer.execute).toHaveBeenLastCalledWith({
                    accessToken: 'header.payload.signature',
                    requireRecentProof: false,
                });
                expect(response.headers['cache-control']).toContain('no-store');
            } finally {
                await f.close();
            }
        });

        it('rejects unknown or malformed query parameters without clamping, and answers 401 or 404 before reading', async () => {
            const f = await fixture();

            try {
                for (const query of ['?page=0', '?page_size=9', '?page_size=101', '?page=x', '?status=active', '?page=1&page=2']) {
                    expect((await f.list(query)).statusCode, query).toBe(400);
                }

                expect(f.lister.execute).not.toHaveBeenCalled();
                expect((await f.list('', {})).statusCode).toBe(401);
                f.authorizer.execute.mockResolvedValueOnce({ status: 'denied', reason: 'not-operator' });
                expect((await f.list()).statusCode).toBe(404);
                expect(f.lister.execute).not.toHaveBeenCalled();
            } finally {
                await f.close();
            }
        });

        it('answers 503 on failure without detail or when unconfigured', async () => {
            const f = await fixture();

            try {
                f.lister.execute.mockImplementationOnce(() => {
                    throw new Error('database detail');
                });
                const outage = await f.list();

                expect(outage.statusCode).toBe(503);
                expect(outage.body).not.toContain('database');
            } finally {
                await f.close();
            }

            const unconfigured = await fixture({ lister: null });

            try {
                expect((await unconfigured.list()).statusCode).toBe(503);
            } finally {
                await unconfigured.close();
            }
        });
    });

    describe('permission catalog routes (ADR-072)', () => {
        const MANIFEST = {
            catalogNamespace: 'crm',
            catalogVersion: 2,
            resourceIdentifier: 'https://crm.example.test/api',
            permissionIds: ['crm:contact.read'],
        };
        const APPROVAL = {
            expected_revision: { catalog_version: 2, manifest_sha256: 'a'.repeat(64) },
            permission_ids: ['crm:contact.read'],
        };
        const PATH = '1000000001/permission-catalogs/crm';

        it('imports a manifest with the strict-proof guard, the http origin and the untouched body', async () => {
            const f = await fixture();

            try {
                const created = await f.importCatalog(MANIFEST);

                expect(created.statusCode).toBe(201);
                expect(created.json()).toEqual({
                    catalog_namespace: 'crm',
                    revision: { catalog_version: 2, manifest_sha256: 'a'.repeat(64) },
                    change: 'created',
                    added_permission_ids: ['crm:contact.read'],
                    removed_permission_ids: [],
                });
                expect(ImportPermissionCatalogResponseSchema.safeParse(created.json()).success).toBe(true);
                expect(f.importer.execute).toHaveBeenCalledExactlyOnceWith({
                    manifest: MANIFEST,
                    authenticatedOperator: OPERATOR,
                    origin: 'http',
                });
                expect(f.authorizer.execute).toHaveBeenLastCalledWith({
                    accessToken: 'header.payload.signature',
                    requireRecentProof: true,
                });

                f.importer.execute.mockReturnValueOnce({
                    status: 'completed',
                    value: {
                        catalogNamespace: 'crm',
                        revision: { catalogVersion: 2, manifestSha256: 'a'.repeat(64) },
                        change: 'unchanged',
                        addedPermissionIds: [],
                        removedPermissionIds: [],
                    },
                });
                expect((await f.importCatalog(MANIFEST)).statusCode).toBe(200);
            } finally {
                await f.close();
            }
        });

        it('maps import denials without leaking detail, and requires a JSON body', async () => {
            const f = await fixture();

            try {
                for (const [reasonCode, statusCode, error] of [
                    ['schema-rejected', 400, 'invalid-manifest'],
                    ['revision-stale', 409, 'revision-stale'],
                    ['invalid-command', 409, 'catalog-conflict'],
                    ['source-untrusted', 403, 'forbidden'],
                ] as const) {
                    f.importer.execute.mockReturnValueOnce({ status: 'denied', reasonCode, auditPersisted: true });
                    const response = await f.importCatalog(MANIFEST);

                    expect(response.statusCode, reasonCode).toBe(statusCode);
                    expect(response.json()).toEqual({ error });
                }

                expect((await f.importCatalog('manifest', { ...BEARER, 'content-type': 'text/plain' })).statusCode).toBe(415);
                f.importer.execute.mockImplementationOnce(() => {
                    throw new Error('database detail');
                });
                const outage = await f.importCatalog(MANIFEST);

                expect(outage.statusCode).toBe(503);
                expect(outage.body).not.toContain('database');
            } finally {
                await f.close();
            }
        });

        it('approves with the reviewed revision and the complete PermissionId set taken from the body', async () => {
            const f = await fixture();

            try {
                const created = await f.approveCatalog(PATH, APPROVAL);

                expect(created.statusCode).toBe(201);
                expect(ApprovePermissionCatalogResponseSchema.safeParse(created.json()).success).toBe(true);
                expect(created.json()).toEqual({
                    catalog_namespace: 'crm',
                    customer_id: '1000000001',
                    revision: { catalog_version: 2, manifest_sha256: 'a'.repeat(64) },
                    permission_ids: ['crm:contact.read'],
                    change: 'created',
                });
                expect(f.approver.execute).toHaveBeenCalledExactlyOnceWith({
                    customerId: '1000000001',
                    catalogNamespace: 'crm',
                    expectedRevision: { catalogVersion: 2, manifestSha256: 'a'.repeat(64) },
                    requestedPermissionIds: ['crm:contact.read'],
                    authenticatedOperator: OPERATOR,
                    origin: 'http',
                });
                expect((await f.approveCatalog(PATH, { ...APPROVAL, permission_ids: [] })).statusCode).toBe(201);

                f.approver.execute.mockReturnValueOnce({
                    status: 'completed',
                    value: {
                        catalogNamespace: 'crm',
                        customerId: '1000000001',
                        revision: { catalogVersion: 2, manifestSha256: 'a'.repeat(64) },
                        permissionIds: [],
                        change: 'replaced',
                    },
                });
                expect((await f.approveCatalog(PATH, APPROVAL)).statusCode).toBe(200);
            } finally {
                await f.close();
            }
        });

        it('rejects malformed approval bodies and paths before any use case runs', async () => {
            const f = await fixture();

            try {
                const hash = 'a'.repeat(64);
                const bad = [
                    {},
                    { ...APPROVAL, extra: true },
                    { permission_ids: [] },
                    { ...APPROVAL, permission_ids: 'crm:contact.read' },
                    { ...APPROVAL, permission_ids: [1] },
                    { ...APPROVAL, expected_revision: { catalog_version: 0, manifest_sha256: hash } },
                    { ...APPROVAL, expected_revision: { catalog_version: 1.5, manifest_sha256: hash } },
                    { ...APPROVAL, expected_revision: { catalog_version: 1, manifest_sha256: 'A'.repeat(64) } },
                    { ...APPROVAL, expected_revision: { catalog_version: 1, manifest_sha256: hash, extra: 1 } },
                    [],
                ];

                for (const body of bad) {
                    expect((await f.approveCatalog(PATH, body)).statusCode, JSON.stringify(body)).toBe(400);
                }

                expect((await f.approveCatalog(PATH, 'approval', { ...BEARER, 'content-type': 'text/plain' })).statusCode).toBe(415);
                expect((await f.approveCatalog('abc/permission-catalogs/crm', APPROVAL)).statusCode).toBe(404);
                expect((await f.approveCatalog('1000000001/permission-catalogs/Bad_Name', APPROVAL)).statusCode).toBe(404);
                expect(f.approver.execute).not.toHaveBeenCalled();
            } finally {
                await f.close();
            }
        });

        it('maps approval denials, including the importer-cannot-approve rule as a plain 403', async () => {
            const f = await fixture();

            try {
                for (const [reasonCode, statusCode, error] of [
                    ['revision-not-imported', 409, 'revision-not-imported'],
                    ['invalid-command', 409, 'invalid-command'],
                    ['catalog-not-found', 404, 'not-found'],
                    ['approver-not-authorized', 403, 'forbidden'],
                ] as const) {
                    f.approver.execute.mockReturnValueOnce({ status: 'denied', reasonCode, auditPersisted: true });
                    const response = await f.approveCatalog(PATH, APPROVAL);

                    expect(response.statusCode, reasonCode).toBe(statusCode);
                    expect(response.json()).toEqual({ error });
                }

                f.approver.execute.mockImplementationOnce(() => {
                    throw new Error('database detail');
                });
                expect((await f.approveCatalog(PATH, APPROVAL)).statusCode).toBe(503);
            } finally {
                await f.close();
            }
        });

        it('revokes a customer approval with 200 and maps its refusals', async () => {
            const f = await fixture();

            try {
                const revoked = await f.revokeCatalog(PATH);

                expect(revoked.statusCode).toBe(200);
                expect(RevokePermissionCatalogApprovalResponseSchema.safeParse(revoked.json()).success).toBe(true);
                expect(revoked.json()).toEqual({
                    catalog_namespace: 'crm',
                    customer_id: '1000000001',
                    revision: { catalog_version: 2, manifest_sha256: 'a'.repeat(64) },
                    revoked_permission_ids: ['crm:contact.read'],
                });
                expect(f.revoker.execute).toHaveBeenCalledExactlyOnceWith({
                    customerId: '1000000001',
                    catalogNamespace: 'crm',
                    authenticatedOperator: OPERATOR,
                    origin: 'http',
                });

                for (const [reasonCode, statusCode, error] of [
                    ['role-references-remain', 409, 'role-references-remain'],
                    ['catalog-not-found', 404, 'not-found'],
                    ['approval-not-found', 404, 'not-found'],
                    ['invalid-command', 404, 'not-found'],
                    ['operator-not-authorized', 403, 'forbidden'],
                ] as const) {
                    f.revoker.execute.mockReturnValueOnce({ status: 'denied', reasonCode, auditPersisted: true });
                    const response = await f.revokeCatalog(PATH);

                    expect(response.statusCode, reasonCode).toBe(statusCode);
                    expect(response.json()).toEqual({ error });
                }

                expect((await f.revokeCatalog('abc/permission-catalogs/crm')).statusCode).toBe(404);
                expect(f.revoker.execute).toHaveBeenCalledTimes(6);
            } finally {
                await f.close();
            }
        });

        it('requires the strict operator guard and is unavailable when a use case is not configured', async () => {
            const f = await fixture();

            try {
                expect((await f.importCatalog(MANIFEST, { 'content-type': 'application/json' })).statusCode).toBe(401);
                expect((await f.revokeCatalog(PATH, {})).statusCode).toBe(401);

                f.authorizer.execute.mockResolvedValueOnce({ status: 'denied', reason: 'not-operator' });
                expect((await f.approveCatalog(PATH, APPROVAL)).statusCode).toBe(404);
                f.authorizer.execute.mockResolvedValueOnce({ status: 'denied', reason: 'recent-proof-required' });
                expect((await f.revokeCatalog(PATH)).statusCode).toBe(403);
                expect(f.importer.execute).not.toHaveBeenCalled();
                expect(f.approver.execute).not.toHaveBeenCalled();
                expect(f.revoker.execute).not.toHaveBeenCalled();
            } finally {
                await f.close();
            }

            const unconfigured = await fixture({ importer: null, approver: null, revoker: null });

            try {
                expect((await unconfigured.importCatalog(MANIFEST)).statusCode).toBe(503);
                expect((await unconfigured.approveCatalog(PATH, APPROVAL)).statusCode).toBe(503);
                expect((await unconfigured.revokeCatalog(PATH)).statusCode).toBe(503);
            } finally {
                await unconfigured.close();
            }
        });
    });
});

type Overrides = Partial<{ authorizer: unknown; statuses: unknown; provisioner: unknown; operators: unknown; lister: unknown; importer: unknown; approver: unknown; revoker: unknown }>;

const fixture = async (overrides: Overrides = {}) => {
    const authorizer = { execute: vi.fn(async (): Promise<unknown> => ({ status: 'allowed', principal: OPERATOR })) };
    const statuses = {
        suspendUser: vi.fn((_command: unknown): unknown => ({ status: 'completed', value: { userId: 'user-a', outcome: 'changed' } })),
        reactivateUser: vi.fn((_command: unknown): unknown => ({ status: 'completed', value: { userId: 'user-a', outcome: 'changed' } })),
    };
    const provisioner = {
        provision: vi.fn((_command: unknown): unknown => ({
            status: 'completed',
            value: { roleId: ROLE_ID, userId: 'user-a', roleCreated: true },
        })),
    };
    const operators = {
        grantOperator: vi.fn((_command: unknown): unknown => ({ status: 'completed', value: { userId: 'user-a', outcome: 'changed' } })),
        revokeOperator: vi.fn((_command: unknown): unknown => ({ status: 'completed', value: { userId: 'user-a', outcome: 'changed' } })),
    };
    const PAGE = {
        items: [{ user_id: 'op-a', binding_status: 'active', user_status: 'active', created_at_ms: 1, revoked_at_ms: null }],
        pagination: { page: 1, page_size: 25, total_items: 1, total_pages: 1 },
    };
    const lister = { execute: vi.fn((_page: unknown): unknown => PAGE) };
    const REVISION = { catalogVersion: 2, manifestSha256: 'a'.repeat(64) };
    const importer = {
        execute: vi.fn((_command: unknown): unknown => ({
            status: 'completed',
            value: {
                catalogNamespace: 'crm',
                revision: REVISION,
                change: 'created',
                addedPermissionIds: ['crm:contact.read'],
                removedPermissionIds: [],
            },
        })),
    };
    const approver = {
        execute: vi.fn((_command: unknown): unknown => ({
            status: 'completed',
            value: {
                catalogNamespace: 'crm',
                customerId: '1000000001',
                revision: REVISION,
                permissionIds: ['crm:contact.read'],
                change: 'created',
            },
        })),
    };
    const revoker = {
        execute: vi.fn((_command: unknown): unknown => ({
            status: 'completed',
            value: {
                catalogNamespace: 'crm',
                customerId: '1000000001',
                revision: REVISION,
                revokedPermissionIds: ['crm:contact.read'],
            },
        })),
    };
    const testingModule = await Test.createTestingModule({
        controllers: [OperatorController],
        providers: [
            { provide: IAM_DI_TOKENS.PLATFORM_OPERATOR_AUTHORIZER, useValue: 'authorizer' in overrides ? overrides.authorizer : authorizer },
            { provide: IAM_DI_TOKENS.USER_STATUS_MANAGER, useValue: 'statuses' in overrides ? overrides.statuses : statuses },
            { provide: IAM_DI_TOKENS.CUSTOMER_IAM_ADMIN_PROVISIONER, useValue: 'provisioner' in overrides ? overrides.provisioner : provisioner },
            { provide: IAM_DI_TOKENS.PLATFORM_OPERATOR_LISTER, useValue: 'lister' in overrides ? overrides.lister : lister },
            { provide: IAM_DI_TOKENS.PERMISSION_CATALOG_IMPORTER, useValue: 'importer' in overrides ? overrides.importer : importer },
            { provide: IAM_DI_TOKENS.PERMISSION_CATALOG_APPROVER, useValue: 'approver' in overrides ? overrides.approver : approver },
            { provide: IAM_DI_TOKENS.PERMISSION_CATALOG_REVOKER, useValue: 'revoker' in overrides ? overrides.revoker : revoker },
            { provide: IAM_DI_TOKENS.PLATFORM_OPERATOR_MANAGER, useValue: 'operators' in overrides ? overrides.operators : operators },
        ],
    }).compile();
    const nest = testingModule.createNestApplication(new FastifyAdapter());
    await nest.init();
    const app = nest.getHttpAdapter().getInstance();

    return {
        app,
        authorizer,
        statuses,
        provisioner,
        operators,
        lister,
        importer,
        approver,
        revoker,
        close: () => nest.close(),
        status: (userId: string, body: unknown, headers: Record<string, string> = JSON_HEADERS) =>
            app.inject({ method: 'PUT', url: `/operator/users/${userId}/status`, headers, payload: body as never }),
        importCatalog: (body: unknown, headers: Record<string, string> = JSON_HEADERS) =>
            app.inject({ method: 'POST', url: '/operator/permission-catalogs', headers, payload: body as never }),
        approveCatalog: (path: string, body: unknown, headers: Record<string, string> = JSON_HEADERS) =>
            app.inject({ method: 'PUT', url: `/operator/customers/${path}/approval`, headers, payload: body as never }),
        revokeCatalog: (path: string, headers: Record<string, string> = BEARER) =>
            app.inject({ method: 'DELETE', url: `/operator/customers/${path}/approval`, headers }),
        list: (query = '', headers: Record<string, string> = BEARER) =>
            app.inject({ method: 'GET', url: `/operator/operators${query}`, headers }),
        grant: (userId: string, headers: Record<string, string> = BEARER) =>
            app.inject({ method: 'PUT', url: `/operator/users/${userId}/operator-binding`, headers }),
        revoke: (userId: string, headers: Record<string, string> = BEARER) =>
            app.inject({ method: 'DELETE', url: `/operator/users/${userId}/operator-binding`, headers }),
        provision: (customerId: string, userId: string, headers: Record<string, string> = BEARER) =>
            app.inject({ method: 'POST', url: `/operator/customers/${customerId}/administrators/${userId}`, headers }),
    };
};
