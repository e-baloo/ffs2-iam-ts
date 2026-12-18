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

import { CatalogCustomerSessionAuditEventFactoryAdapter } from '../../adapters/outbound/audit/CatalogCustomerSessionAuditEventFactoryAdapter';
import { CatalogOrganizationAuditEventFactoryAdapter } from '../../adapters/outbound/audit/CatalogOrganizationAuditEventFactoryAdapter';
import { DefaultConfigAdapter } from '../../adapters/outbound/config/DefaultConfigAdapter';
import { NodeRefreshCredentialAdapter } from '../../adapters/outbound/crypto/NodeRefreshCredentialAdapter';
import { NodeUuidV7Adapter } from '../../adapters/outbound/crypto/NodeUuidV7Adapter';
import { Iso8601DurationParserAdapter } from '../../adapters/outbound/durations/Iso8601DurationParserAdapter';
import { SqliteAuditRetentionMaintenanceAdapter } from '../../adapters/outbound/sqlite/SqliteAuditRetentionMaintenanceAdapter';
import { SqliteOutboxDeliveryAdapter } from '../../adapters/outbound/sqlite/SqliteOutboxDeliveryAdapter';
import { SqliteSessionRetentionMaintenanceAdapter } from '../../adapters/outbound/sqlite/SqliteSessionRetentionMaintenanceAdapter';
import { AuthorizeCustomerOperationService } from '../../application/authorization/AuthorizeCustomerOperationService';
import { ListCustomerRolesService } from '../../application/authorization/ListCustomerRolesService';
import { ListMembershipsService } from '../../application/authorization/ListMembershipsService';
import { ReadPermissionCatalogsService } from '../../application/authorization/ReadPermissionCatalogsService';
import { AuditRetentionCleanupService } from '../../application/maintenance/AuditRetentionCleanupService';
import { SessionRetentionCleanupService } from '../../application/maintenance/SessionRetentionCleanupService';
import { ApplyOrganizationEventService } from '../../application/organization/ApplyOrganizationEventService';
import { OutboxRelayService } from '../../application/outbox/OutboxRelayService';
import type { CustomerAccessTokenClaims } from '../../application/ports/CustomerAccessTokenPort';
import { CreateCustomerSessionService } from '../../application/sessions/CreateCustomerSessionService';
import { RotateCustomerSessionRefreshCredentialService } from '../../application/sessions/RotateCustomerSessionRefreshCredentialService';
import { parseUnixTimestampSeconds } from '../../domain/durations';
import { parseCustomerId } from '../../domain/identifiers';
import { parseUuidV7 } from '../../types/UuidV7';
import { count, runRawWriters, seed, startRawWriter, withLoadDatabase, type LoadDatabase } from './LoadFixtures';
import { check, measure, measureBulk, summarize, type LoadResult } from './LoadMeasurement';

/** How much data and work each scenario uses. `smoke` only proves the scenarios are correct; `full` is the measurement. */
export type LoadScale = Readonly<{
    sessions: number;
    writerProcessCounts: readonly number[];
    writesPerWriter: number;
    authorizationDecisions: number;
    roles: number;
    permissionsPerRole: number;
    catalogPermissions: number;
    memberships: number;
    pageReads: number;
    auditEvents: number;
    endedSessions: number;
    outboxBacklog: number;
    organizationCustomers: number;
    tenantsPerCustomer: number;
    quarantinedTenants: number;
}>;

export const SMOKE_SCALE: LoadScale = Object.freeze({
    sessions: 20,
    writerProcessCounts: [1, 2],
    writesPerWriter: 15,
    authorizationDecisions: 40,
    roles: 12,
    permissionsPerRole: 5,
    catalogPermissions: 120,
    memberships: 300,
    pageReads: 10,
    auditEvents: 600,
    endedSessions: 60,
    outboxBacklog: 150,
    organizationCustomers: 20,
    tenantsPerCustomer: 3,
    quarantinedTenants: 30,
});

export const FULL_SCALE: LoadScale = Object.freeze({
    sessions: 2_000,
    writerProcessCounts: [1, 2, 4, 8],
    writesPerWriter: 1_000,
    authorizationDecisions: 5_000,
    roles: 200,
    permissionsPerRole: 20,
    catalogPermissions: 5_000,
    memberships: 100_000,
    pageReads: 200,
    auditEvents: 100_000,
    endedSessions: 5_000,
    outboxBacklog: 20_000,
    organizationCustomers: 2_000,
    tenantsPerCustomer: 5,
    quarantinedTenants: 2_000,
});

/** Re-expresses a series made of passes in the units each pass processed: operations and throughput count units. */
const perUnit = (result: LoadResult, units: number): LoadResult =>
    Object.freeze({
        ...result,
        operations: units,
        operationsPerSecond: result.elapsedMs === 0 ? 0 : Math.round((units / result.elapsedMs) * 100_000) / 100,
    });

export type ScenarioReport = Readonly<{ title: string; results: readonly LoadResult[] }>;

/** The concurrent writer of the cleanup scenario commits about every 5 ms (a steady load of a couple of hundred writes/s). */
const WRITER_PAUSE_MS = 5;
export const ISSUER = 'https://keycloak.example.test/oidc';
export const CONNECTION_ID = 'human-connection-v1';
const ALPHA = parseCustomerId('1000000001');
const COORDINATION_ID = parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890ab');
export const uuids = new NodeUuidV7Adapter();

/* ------------------------------------------------------------------ audited session writes */

export const seedUsersAndCustomer = (database: LoadDatabase, users: number): void =>
    seed(database, connection => {
        connection.exec(`
            INSERT INTO customer_refs (customer_id, label, status, source_revision, updated_at_ms) VALUES ('1000000001', 'Customer Alpha', 'active', 1, 1);
            INSERT INTO customer_oidc_connection_approvals (customer_id, connection_id, issuer, status, created_at_ms, updated_at_ms)
            VALUES ('1000000001', '${CONNECTION_ID}', '${ISSUER}', 'active', 1, 1);
            INSERT INTO customer_human_authentication_policies (customer_id, required_assurance_profile, status, created_at_ms, updated_at_ms)
            VALUES ('1000000001', 'webauthn_uv_v1', 'active', 1, 1);
        `);
        const user = connection.prepare("INSERT INTO users (user_id, status, created_at_ms, updated_at_ms) VALUES (?, 'active', 1, 1)");
        const identity = connection.prepare('INSERT INTO external_identities (issuer, subject, user_id, created_at_ms) VALUES (?, ?, ?, 1)');
        const membership = connection.prepare(
            "INSERT INTO customer_memberships (user_id, customer_id, status, created_at_ms, updated_at_ms) VALUES (?, '1000000001', 'active', 1, 1)"
        );

        for (let index = 0; index < users; index += 1) {
            const userId = `user-${index}`;

            user.run(userId);
            identity.run(ISSUER, `subject-${userId}`, userId);
            membership.run(userId);
        }
    });

const sessionServices = (database: LoadDatabase) => {
    const credentials = new NodeRefreshCredentialAdapter();
    const audit = new CatalogCustomerSessionAuditEventFactoryAdapter(uuids);

    return {
        create: new CreateCustomerSessionService(database.runtime, { now: () => parseUnixTimestampSeconds(2) }, audit, uuids, credentials),
        rotate: new RotateCustomerSessionRefreshCredentialService(
            database.runtime,
            { now: () => parseUnixTimestampSeconds(3) },
            audit,
            credentials,
            { log: () => undefined },
            { issueCustomerAccessToken: async () => 'synthetic-rotated-iam-access-token' }
        ),
    };
};

const createSession = (services: ReturnType<typeof sessionServices>, index: number) => {
    const userId = `user-${index}`;
    const result = services.create.execute({
        sessionId: uuids.generate(),
        userId,
        customerId: '1000000001',
        idleTimeoutMs: 7_000,
        refreshLifetimeMs: 20_000,
        absoluteExpiresAtMs: 10_000,
        authenticationConnectionId: CONNECTION_ID,
        verifiedAuthenticationEvidence: {
            issuer: ISSUER,
            subject: `subject-${userId}`,
            proof: { version: 1, method: 'webauthn', uv: true, authenticated_at_ms: 1_000 },
            timestampPrecisionMs: 1_000,
        },
        auditContext: { origin: 'internal' },
    });

    check(result.status === 'completed', `session ${index} was not created`);

    return result.status === 'completed' ? result.value.refreshCredential : '';
};

export const auditedSessionWrites = async (scale: LoadScale): Promise<ScenarioReport> =>
    withLoadDatabase(async database => {
        seedUsersAndCustomer(database, scale.sessions);
        const services = sessionServices(database);
        const refreshCredentials: string[] = [];
        const created = await measure('create session (session + evidence + refresh + audit + outbox)', scale.sessions, index =>
            refreshCredentials.push(createSession(services, index))
        );
        const auditAfterCreate = count(database, 'audit_events');

        check(count(database, 'sessions') === scale.sessions, 'every session must be stored');
        check(auditAfterCreate >= scale.sessions, 'every creation must be audited');
        check(count(database, 'outbox_events') === auditAfterCreate, 'every audit event must have its outbox row, atomically');

        let rotated = 0;
        const rotation = await measure('rotate refresh credential (RS256 signing stubbed)', scale.sessions, async index => {
            const result = await services.rotate.execute({
                refreshCredential: refreshCredentials[index] as string,
                refreshLifetimeMs: 20_000,
                jwtLifetimeMs: 60 * 60 * 1_000,
                auditContext: { origin: 'internal', coordinationId: COORDINATION_ID },
            });

            rotated += result.status === 'rotated' ? 1 : 0;
        });

        check(rotated === scale.sessions, 'every rotation must succeed');
        // A successful rotation has no audit event by approved design (docs/16 section 3).
        check(count(database, 'audit_events') === auditAfterCreate, 'a successful rotation must not add audit evidence');

        return {
            title: 'Audited session writes (one connection, synchronous = FULL)',
            results: [created, rotation],
        };
    });

/* ------------------------------------------------------------------ several writer processes */

export const multiProcessWriters = async (scale: LoadScale): Promise<ScenarioReport> =>
    withLoadDatabase(async database => {
        const results: LoadResult[] = [];
        let expected = 0;

        for (const [round, writers] of scale.writerProcessCounts.entries()) {
            results.push(await runRawWriters(database.filename, round, writers, scale.writesPerWriter, 1_000));
            expected += writers * scale.writesPerWriter;
        }

        const stored = count(database, 'audit_events');
        const busyFailures = results.reduce((total, result) => total + Number(/busy failures: (\d+)/.exec(result.notes ?? '')?.[1] ?? 0), 0);

        // Every commit that did not fail is stored with its outbox row: nothing is lost or half-written.
        check(stored === expected - busyFailures, `stored ${stored} audit rows, expected ${expected - busyFailures}`);
        check(count(database, 'outbox_events') === stored, 'every stored audit row must have its outbox row');

        return { title: 'Writer processes contending for the single SQLite writer (raw audit+outbox commits)', results };
    });

/* ------------------------------------------------------------------ authorization decisions */

const NOW_SECONDS = 1_000;
const USER = 'user-1';
const SESSION_ID = parseUuidV7('018f47a2-7b3c-7def-8abc-1234567890ad');
const CLAIMS: CustomerAccessTokenClaims = Object.freeze({
    userId: USER,
    sessionId: SESSION_ID,
    customerId: ALPHA,
    userSecurityEpoch: 0,
    issuedAtSeconds: parseUnixTimestampSeconds(990),
    notBeforeSeconds: parseUnixTimestampSeconds(990),
    expiresAtSeconds: parseUnixTimestampSeconds(1_100),
});
const permissionOf = (index: number): string => `crm:resource-${index}.read`;

/** What one decision has to read: the number of roles the caller holds and of exact rules each one carries. */
type AuthorizationProfile = Readonly<{ roles: number; permissionsPerRole: number; catalogPermissions: number }>;

export const authorizationDecisions = async (scale: LoadScale): Promise<ScenarioReport> => {
    const small = Math.min(scale.catalogPermissions, 200);
    // The same caller against a small and a large approved catalog tells the cost of the catalog apart from the cost of the roles.
    const results = [
        ...(await authorizationProfile(scale, { roles: 3, permissionsPerRole: 10, catalogPermissions: small })),
        ...(await authorizationProfile(scale, { roles: 3, permissionsPerRole: 10, catalogPermissions: scale.catalogPermissions })),
        ...(await authorizationProfile(scale, { roles: scale.roles, permissionsPerRole: scale.permissionsPerRole, catalogPermissions: scale.catalogPermissions })),
    ];

    return { title: 'Access decisions (AuthorizeCustomerOperationService, one worker)', results };
};

const authorizationProfile = async (scale: LoadScale, profile: AuthorizationProfile): Promise<readonly LoadResult[]> =>
    withLoadDatabase(async database => {
        seed(database, connection => {
            connection.exec(`
                INSERT INTO users (user_id, status, created_at_ms, updated_at_ms) VALUES ('${USER}', 'active', 1, 1);
                INSERT INTO users (user_id, status, created_at_ms, updated_at_ms) VALUES ('operator-1', 'active', 1, 1);
                INSERT INTO platform_operator_bindings VALUES ('operator-1', 'active', 1, NULL);
                INSERT INTO customer_refs VALUES ('1000000001', 'Alpha', 'active', 1, 1);
                INSERT INTO customer_memberships (user_id, customer_id, status, created_at_ms, updated_at_ms) VALUES ('${USER}', '1000000001', 'active', 1, 1);
            `);
        });

        const granted = profile.roles * profile.permissionsPerRole;
        const permissionIds = Array.from({ length: profile.catalogPermissions }, (_, index) => permissionOf(index));

        check(granted < profile.catalogPermissions, 'the roles must grant permissions that exist in the catalog');
        database.runtime.runInTransaction(transaction => {
            transaction.permissionCatalogs.applyCatalogImport({
                catalogNamespace: 'crm',
                resourceIdentifier: 'urn:ffs2:crm',
                revision: { catalogVersion: 1, manifestSha256: 'a'.repeat(64) },
                permissionIds: [...permissionIds].sort(),
                importedAtMs: 1,
                importedByOperatorUserId: 'operator-1',
            });
            transaction.permissionCatalogs.replaceCustomerApproval({
                customerId: ALPHA,
                catalogNamespace: 'crm',
                permissionIds: [...permissionIds].sort(),
                approvedAtMs: 1,
                approvedByOperatorUserId: 'operator-1',
            });

            const scope = { kind: 'customer', customerId: ALPHA } as const;

            for (let role = 0; role < profile.roles; role += 1) {
                const roleId = `role-${role}`;

                transaction.roles.createRole({
                    roleId,
                    name: roleId,
                    scope,
                    permissionIds: Array.from({ length: profile.permissionsPerRole }, (_, offset) => permissionOf(role * profile.permissionsPerRole + offset)),
                    deniedPermissionIds: [],
                    createdAtMs: 1,
                });
                transaction.roles.assignRoleToUser({ userId: USER, roleId, scope, createdAtMs: 1 });
            }

            check(
                transaction.sessions.createCustomerSession({
                    sessionId: SESSION_ID,
                    userId: USER,
                    customerId: ALPHA,
                    createdAtMs: 900_000,
                    idleTimeoutMs: 600_000,
                    absoluteExpiresAtMs: 5_000_000,
                    authenticationConnectionId: CONNECTION_ID,
                    authenticationEvidence: {
                        proof: { version: 1, method: 'webauthn', uv: true, authenticated_at_ms: 900_000 },
                        timestampPrecisionMs: 1_000,
                    },
                }),
                'the session must be created'
            );
        });

        const service = new AuthorizeCustomerOperationService(
            { verifyCustomerAccessToken: async (token: string) => (token === 'valid' ? CLAIMS : undefined) } as never,
            database.runtime,
            { now: () => parseUnixTimestampSeconds(NOW_SECONDS) },
            1_000
        );
        const decide = (permissionIndex: number) =>
            service.execute({
                accessToken: 'valid',
                permissionId: permissionOf(permissionIndex),
                target: { kind: 'customer' },
                requireRecentProof: false,
            });
        let allowed = 0;
        let denied = 0;
        const allows = await measure(
            `allow, ${profile.roles} roles x ${profile.permissionsPerRole} rules, catalog of ${profile.catalogPermissions} (read-only)`,
            scale.authorizationDecisions,
            async index => {
                allowed += (await decide(index % granted)).status === 'allowed' ? 1 : 0;
            }
        );
        const denials = await measure(`deny, ${profile.roles} roles x ${profile.permissionsPerRole} rules, catalog of ${profile.catalogPermissions} (no write)`, scale.authorizationDecisions, async index => {
            denied += (await decide(granted + (index % (profile.catalogPermissions - granted)))).status === 'denied' ? 1 : 0;
        });

        check(allowed === scale.authorizationDecisions, 'every granted permission must be allowed');
        check(denied === scale.authorizationDecisions, 'every ungranted permission must be denied');

        return [allows, denials];
    });

/* ------------------------------------------------------------------ paginated reads */

export const paginatedReads = async (scale: LoadScale): Promise<ScenarioReport> =>
    withLoadDatabase(async database => {
        seed(database, connection => {
            connection.exec(`
                INSERT INTO users (user_id, status, created_at_ms, updated_at_ms) VALUES ('operator-1', 'active', 1, 1);
                INSERT INTO platform_operator_bindings VALUES ('operator-1', 'active', 1, NULL);
                INSERT INTO customer_refs VALUES ('1000000001', 'Alpha', 'active', 1, 1);
            `);
            const user = connection.prepare("INSERT INTO users (user_id, status, created_at_ms, updated_at_ms) VALUES (?, 'active', 1, 1)");
            const membership = connection.prepare(
                "INSERT INTO customer_memberships (user_id, customer_id, status, created_at_ms, updated_at_ms, display_label) VALUES (?, '1000000001', 'active', 1, 1, ?)"
            );

            for (let index = 0; index < scale.memberships; index += 1) {
                const userId = `member-${String(index).padStart(7, '0')}`;

                user.run(userId);
                membership.run(userId, `Member ${index} of the Alpha team`);
            }
        });
        database.runtime.runInTransaction(transaction => {
            transaction.permissionCatalogs.applyCatalogImport({
                catalogNamespace: 'crm',
                resourceIdentifier: 'urn:ffs2:crm',
                revision: { catalogVersion: 1, manifestSha256: 'a'.repeat(64) },
                permissionIds: Array.from({ length: scale.catalogPermissions }, (_, index) => permissionOf(index)).sort(),
                importedAtMs: 1,
                importedByOperatorUserId: 'operator-1',
            });

            for (let role = 0; role < scale.roles * 10; role += 1) {
                transaction.roles.createRole({
                    roleId: `role-${String(role).padStart(6, '0')}`,
                    name: `role-${role}`,
                    scope: { kind: 'customer', customerId: ALPHA },
                    permissionIds: [permissionOf(role % scale.catalogPermissions)],
                    deniedPermissionIds: [],
                    createdAtMs: 1,
                });
            }
        });

        const memberships = new ListMembershipsService(database.runtime);
        const roles = new ListCustomerRolesService(database.runtime);
        const catalogs = new ReadPermissionCatalogsService(database.runtime);
        const memberPages = Math.ceil(scale.memberships / 100);
        const rolePages = Math.ceil((scale.roles * 10) / 100);
        const catalogPages = Math.ceil(scale.catalogPermissions / 100);
        const spread = (index: number, pages: number): number => 1 + Math.floor((index / scale.pageReads) * pages) % pages;

        const results = [
            await measure(`list memberships, page of 100 across ${scale.memberships} members`, scale.pageReads, index => {
                const page = memberships.listCustomerMemberships({ customerId: ALPHA, page: spread(index, memberPages), pageSize: 100 });

                check(page.items.length > 0 && page.pagination.totalItems === scale.memberships, 'a membership page must hold members');
            }),
            await measure(`list memberships, first page, label search over ${scale.memberships} members`, scale.pageReads, () => {
                const page = memberships.listCustomerMemberships({ customerId: ALPHA, page: 1, pageSize: 100, q: 'member 4 of' });

                check(page.pagination.totalItems > 0, 'a label search must find members');
            }),
            await measure(`list customer roles, page of 100 across ${scale.roles * 10} roles`, scale.pageReads, index => {
                const page = roles.execute({ customerId: ALPHA, page: spread(index, rolePages), pageSize: 100 });

                check(page.items.length > 0, 'a role page must hold roles');
            }),
            await measure(`list catalog PermissionIds, page of 100 across ${scale.catalogPermissions}`, scale.pageReads, index => {
                const page = catalogs.listCatalogPermissions('crm', { page: spread(index, catalogPages), pageSize: 100 });

                check(page !== undefined && page.items.length > 0, 'a catalog page must hold PermissionIds');
            }),
        ];

        return { title: 'Paginated reads on large collections (ADR-029 numbered pages)', results };
    });

/* ------------------------------------------------------------------ cleanups and outbox backlog under write load */

const seedAuditEvidence = (database: LoadDatabase, events: number, state: 'published' | 'pending', occurredAtMs: number): void =>
    seed(database, connection => {
        const audit = connection.prepare(
            "INSERT INTO audit_events (event_id, schema_version, occurred_at_ms, action, reason_code, origin) VALUES (?, 1, ?, 'session.customer.created', 'completed', 'internal')"
        );
        const outbox = connection.prepare(
            `INSERT INTO outbox_events (event_id, schema_version, payload_json, state, next_attempt_at_ms, published_at_ms, created_at_ms)
             VALUES (?, 1, '{}', '${state}', ?, ?, ?)`
        );

        for (let index = 0; index < events; index += 1) {
            const eventId = `${state}-${occurredAtMs}-${index}`;

            audit.run(eventId, occurredAtMs + index);
            outbox.run(eventId, occurredAtMs, state === 'published' ? occurredAtMs + index : null, occurredAtMs + index);
        }
    });

export const cleanupsUnderWriteLoad = async (scale: LoadScale): Promise<ScenarioReport> =>
    withLoadDatabase(async database => {
        const nowSeconds = 10_000_000;
        const clock = { now: () => parseUnixTimestampSeconds(nowSeconds) };

        // Old, already published evidence plus ended sessions: the backlog the two cleanups have to drain.
        seedAuditEvidence(database, scale.auditEvents, 'published', 1_000);
        seedUsersAndCustomer(database, scale.endedSessions);
        const services = sessionServices(database);

        for (let index = 0; index < scale.endedSessions; index += 1) {
            createSession(services, index);
        }

        check(count(database, 'sessions') === scale.endedSessions, 'the sessions to purge must exist');

        const connection = database.raw.connectionForInfrastructure;
        const auditCleanup = new AuditRetentionCleanupService(
            new DefaultConfigAdapter(),
            new Iso8601DurationParserAdapter(),
            new SqliteAuditRetentionMaintenanceAdapter(connection),
            clock
        );
        const sessionCleanup = new SessionRetentionCleanupService(new SqliteSessionRetentionMaintenanceAdapter(connection), clock, 86_400_000);
        const concurrentWriter = await startRawWriter(database.filename, 'concurrent', 0, nowSeconds * 1_000, WRITER_PAUSE_MS);
        const passes: number[] = [];
        let deleted = 0;
        let sessionsRemoved = 0;
        const startedAt = performance.now();

        // Each pass is bounded (20 rounds of 250); several passes drain the whole backlog while another process writes.
        for (let pass = 0; pass < 10_000; pass += 1) {
            const passStartedAt = performance.now();
            const audit = await auditCleanup.drain();
            const sessions = await sessionCleanup.runOnce();

            passes.push(performance.now() - passStartedAt);
            deleted += audit.deleted;
            sessionsRemoved += sessions.customerSessions;

            if (audit.deleted === 0 && sessions.customerSessions === 0) {
                break;
            }
        }

        const elapsedMs = performance.now() - startedAt;
        const writes = await concurrentWriter.stop();

        check(deleted === scale.auditEvents, `the cleanup removed ${deleted} audit events, expected ${scale.auditEvents}`);
        check(sessionsRemoved === scale.endedSessions, `the cleanup removed ${sessionsRemoved} sessions, expected ${scale.endedSessions}`);
        check(count(database, 'sessions') === 0, 'no ended session may remain');
        // The concurrent writer's own evidence is recent and pending: the cleanup never touches it.
        check(count(database, 'audit_events', "event_id LIKE 'concurrent-%'") === writes.latencies.length, 'the cleanup must not remove live evidence');

        return {
            title: 'Retention cleanups draining a backlog while another process writes',
            results: [
                perUnit(
                    summarize(
                        `cleanup, rows removed (latency is per pass of at most 20 batches of 250)`,
                        passes,
                        elapsedMs,
                        `${deleted} audit events and ${sessionsRemoved} sessions in ${passes.length} passes`
                    ),
                    deleted + sessionsRemoved
                ),
                summarize(
                    'concurrent raw writer commits during the cleanup',
                    writes.latencies,
                    writes.elapsedMs,
                    `busy failures: ${writes.busy}, other failures: ${writes.other}`
                ),
            ],
        };
    });

export const outboxBacklogDrain = async (scale: LoadScale): Promise<ScenarioReport> =>
    withLoadDatabase(async database => {
        seedAuditEvidence(database, scale.outboxBacklog, 'pending', 1_000);

        let leases = 0;
        const batchSize = 100;
        const relay = new OutboxRelayService(
            new SqliteOutboxDeliveryAdapter(database.raw.connectionForInfrastructure),
            { publish: async () => ({ durability: 'durable' as const }) },
            { nowMs: () => 5_000_000 },
            { next: () => `load-lease-${(leases += 1)}` },
            { batchSize, leaseDurationMs: 30_000, maximumAttempts: 3, initialRetryDelayMs: 1_000, maximumRetryDelayMs: 60_000 }
        );
        const passes: number[] = [];
        let published = 0;
        const startedAt = performance.now();

        for (;;) {
            const passStartedAt = performance.now();
            const result = await relay.runOnce();

            if (result.claimed === 0) {
                break;
            }

            passes.push(performance.now() - passStartedAt);
            published += result.published;
        }

        check(published === scale.outboxBacklog, `published ${published} events, expected ${scale.outboxBacklog}`);
        check(count(database, 'outbox_events', "state = 'published'") === scale.outboxBacklog, 'every event must end published');

        return {
            title: 'Outbox backlog relay (durable fake publisher, batches of 100)',
            results: [
                perUnit(
                    summarize(`relay, events published (latency is per pass of ${batchSize})`, passes, performance.now() - startedAt, `${passes.length} passes`),
                    published
                ),
            ],
        };
    });

/* ------------------------------------------------------------------ Organization projection */

export const organizationProjection = async (scale: LoadScale): Promise<ScenarioReport> =>
    withLoadDatabase(async database => {
        let counter = 0;
        const applier = new ApplyOrganizationEventService(
            database.runtime,
            { now: () => parseUnixTimestampSeconds(5_000) },
            new CatalogOrganizationAuditEventFactoryAdapter({ generate: () => uuids.generate() })
        );
        const customerId = (index: number): string => String(2_000_000_000 + index);
        const apply = (event: Record<string, unknown>) => {
            const outcome = applier.execute({ event: { eventId: `event-${(counter += 1)}`, sourceRevision: 1, status: 'active', ...event } });

            check(outcome.status === 'completed', `an Organization event was not applied: ${JSON.stringify(outcome)}`);

            return outcome.status === 'completed' ? outcome.value : undefined;
        };
        const customers = await measure('apply customer event (new customer, audited)', scale.organizationCustomers, index => {
            apply({ entity: 'customer', customerId: customerId(index), label: `Customer ${index}` });
        });
        const tenants = await measure('apply tenant event (new tenant, audited)', scale.organizationCustomers * scale.tenantsPerCustomer, index => {
            apply({
                entity: 'tenant',
                customerId: customerId(Math.floor(index / scale.tenantsPerCustomer)),
                tenantId: `tenant-${index % scale.tenantsPerCustomer}`,
                label: `Tenant ${index}`,
            });
        });
        const relabels = await measure('apply newer revision (label change, not audited)', scale.organizationCustomers, index => {
            apply({ entity: 'customer', customerId: customerId(index), sourceRevision: 2, label: `Customer ${index} renamed` });
        });
        const replays = await measure('replay an already applied event (idempotent no-op)', scale.organizationCustomers, index => {
            apply({ entity: 'customer', customerId: customerId(index), sourceRevision: 2, label: `Customer ${index} renamed` });
        });

        check(count(database, 'customer_refs') === scale.organizationCustomers, 'every customer must be projected');
        check(count(database, 'tenant_refs') === scale.organizationCustomers * scale.tenantsPerCustomer, 'every tenant must be projected');

        // Tenants that arrive before their customer wait in the persisted quarantine, then are released in one transaction.
        const orphanCustomer = customerId(scale.organizationCustomers + 1);
        const quarantined = await measure('apply tenant event whose customer is absent (quarantined, audited)', scale.quarantinedTenants, index => {
            apply({ entity: 'tenant', customerId: orphanCustomer, tenantId: `late-${index}`, label: `Late ${index}` });
        });

        check(count(database, 'organization_quarantined_tenants') === scale.quarantinedTenants, 'the tenants must be quarantined');

        let released = 0;
        const release = await measureBulk(
            `create the customer: release ${scale.quarantinedTenants} quarantined tenants atomically`,
            scale.quarantinedTenants,
            () => {
                released = apply({ entity: 'customer', customerId: orphanCustomer, label: 'Late customer' })?.releasedTenantCount ?? 0;
            }
        );

        check(released === scale.quarantinedTenants, `released ${released} tenants, expected ${scale.quarantinedTenants}`);
        check(count(database, 'organization_quarantined_tenants') === 0, 'the quarantine must be empty after the release');

        return { title: 'Organization projection (ApplyOrganizationEventService)', results: [customers, tenants, relabels, replays, quarantined, release] };
    });

export const ALL_SCENARIOS: readonly Readonly<{ name: string; run: (scale: LoadScale) => Promise<ScenarioReport> }>[] = [
    { name: 'audited-session-writes', run: auditedSessionWrites },
    { name: 'multi-process-writers', run: multiProcessWriters },
    { name: 'authorization-decisions', run: authorizationDecisions },
    { name: 'paginated-reads', run: paginatedReads },
    { name: 'cleanups-under-write-load', run: cleanupsUnderWriteLoad },
    { name: 'outbox-backlog-drain', run: outboxBacklogDrain },
    { name: 'organization-projection', run: organizationProjection },
];
