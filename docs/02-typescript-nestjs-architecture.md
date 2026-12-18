# TypeScript and NestJS architecture

Status: target architecture with an initial TypeScript/NestJS development foundation now present. SQLite migrations, authentication, business APIs, and other later roadmap slices are not implemented.
Scope: R01, R02, R13, R19–R22, R26–R27, R29, R32–R34, R36–R53.

## Dependency direction

```text
HTTP / gRPC / event handlers -> application use cases -> domain
database / cache / OIDC / broker adapters -> application ports
```

NestJS is the composition and inbound-adapter framework, not the domain model. Controllers, guards, pipes, interceptors, gRPC handlers, and event handlers translate transport concerns into application inputs. Use cases depend on application ports. The domain imports neither NestJS nor persistence, transport, cache, OIDC, or broker packages.

Use TypeScript `strict` mode. Runtime data is untrusted even when a TypeScript type says otherwise. Validate at each inbound boundary with Zod v4, then pass parsed, domain-specific values to the application layer. Do not use type assertions as substitutes for parsing.

## Proposed repository structure

```text
LICENSE.md
mise.toml
package.json
pnpm-lock.yaml
pnpm-workspace.yaml
apps/iam/
  package.json
  tsconfig.json
  vite.config.ts
  vitest.config.ts
  src/
    main.ts                       # NestJS bootstrap and process lifecycle
    app.module.ts                 # composition root
    domain/                       # identifiers, invariants, pure policies
    application/
      ports/                      # persistence, transactions, OIDC, config, messaging
      use-cases/                  # commands and queries
    adapters/
      inbound/{http,grpc,events,cli}/
      outbound/{sqlite,memory,oidc,nats,crypto,config,organization}/
    contracts/                    # Zod schemas, boundary types, error mapping
  tests/{unit,integration,e2e,conformance}/
contracts/
  proto/iam/v1/
  events/organization/v1/
  events/audit/v1/
  fixtures/{identifiers,organization,durations}/
migrations/sqlite/
examples/typescript-client/
tools/provisioning/
deploy/compose/
docs/
```

Use the pnpm workspace for package management and workspace-level scripts. Start with one IAM application package; do not create a package or Nest module per entity. Split independently versioned contract packages or deployable services only when a real ownership or release boundary requires it.

- `domain`: branded identifiers, entities/value objects, state transitions, pure authorization rules, and domain errors.
- `application`: use cases, ports, transaction orchestration, credential/session policy, and audit construction.
- `contracts`: Zod v4 runtime schemas and inferred boundary types; generated Protobuf types remain transport types, not domain entities.
- `adapters`: NestJS inbound handlers and outbound technology implementations.
- `main.ts` / root module: configuration, dependency composition, lifecycle, health, and supervised workers.

V1 can run HTTP, gRPC, the integrated fake Organization adapter, and the background work in one process (`main.js`, role `all`) or as separate processes with one entry point per role: `main-api.js`, `main-grpc.js`, `main-worker.js` and the one-shot `main-migrate.js` (ADR-101). No separate Customer/Tenant service is required. The organization event consumer/snapshot simulator remains a contract/integration-test harness; the fake profile is ready without a real Organization connection. Enabled background workers must be supervised, bounded, cancellable, and covered by graceful shutdown. A failed critical worker must affect readiness and be observable, not silently disappear as an unobserved background task: `/health/ready` answers `503` after three consecutive failed cycles of a scheduler, and the change of state is journaled (ADR-102).

## NestJS and Zod v4 boundary rules

The adoption sequence and detailed validation/error-handling rules are proposed in [ADR-052](adr/ADR-052-zod-v4-validation-strategy.md).

- Use NestJS modules/providers for composition and controllers/handlers for transport. Keep use cases callable without a Nest application context so domain and application tests stay fast and deterministic.
- Define one Zod v4 schema for each untrusted HTTP body, query, parameter, configuration payload, provider response, and event envelope. Parse before invoking a use case; never treat generated TypeScript declarations as runtime validation.
- Derive TypeScript boundary types from those schemas rather than maintaining parallel handwritten DTO interfaces. Convert boundary values to branded domain types through validated constructors/factories.
- Reject unknown fields for security-sensitive command/event contracts unless a specific forward-compatibility policy says otherwise. Normalize errors into safe, stable public responses; do not return raw Zod input values, tokens, or provider details.
- Keep NestJS exceptions and transport status codes at the inbound adapter. Application/domain errors use explicit discriminated error types; database, provider, and broker errors are mapped at their adapters and never translated into an authorization allow.
- Use injection tokens for application ports where needed. Avoid injecting database clients or Nest request objects into domain objects/use cases.
- Generate HTTP OpenAPI from the same schemas used at runtime. Select and qualify a Zod v4-compatible NestJS/OpenAPI integration before implementation; do not maintain a second handwritten schema model.
- For JSON events, keep a single versioned schema source and publish generated/derived JSON Schema or fixtures from it. Protobuf remains the source of truth for gRPC wire shape; validate semantic constraints after decoding.

## Shared TypeScript definitions

The following shared definitions are implemented under `apps/iam/src/types/` and are kept here as architecture references. Their headers match the canonical source header. The repository-root `LICENSE.md` is copied from `../ffs2/LICENSE.md`; keep the two files synchronized if the canonical license changes.

### Catalogue slug

Use this schema for lowercase kebab-case identifiers in catalogue contracts. It does not replace the separately approved `TenantId` grammar or establish the still-open general Config namespace grammar/length.

```ts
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

import { z } from 'zod';

/** A lowercase kebab-case identifier shared by catalogue contracts. */
export const SlugSchema = z.string().regex(/^[a-z][a-z0-9]*(?:-[a-z0-9]+)*(?![\s\S])/);

/** String type inferred from {@link SlugSchema}. */
export type Slug = z.infer<typeof SlugSchema>;
```

`SlugSchema` requires a leading lowercase letter and has no length bound in this definition. In contrast, the approved `TenantId` grammar may start with a digit and has a 1–63-character bound; do not substitute one for the other.

### Dependency-injection tokens

Use canonical colon-separated keys for stable, framework-independent DI token identity. The optional module path is an ordered list of validated segments.

```ts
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

import { z } from 'zod';

/** A canonical segment of a dependency-injection token key. */
const tokenSegmentSchema = z.string().regex(/^[a-z][a-z0-9]*(?:-[a-z0-9]+)*(?![\s\S])/);

/** Validated components of a framework-independent DI token key. */
export const DiTokenPartsSchema = z.strictObject({
    bc: tokenSegmentSchema,
    modules: z.array(tokenSegmentSchema).readonly().optional(),
    binding: tokenSegmentSchema,
});

/** Components used to construct one stable DI token identity. */
export type DiTokenParts = z.infer<typeof DiTokenPartsSchema>;

declare const diTokenType: unique symbol;

/** A compile-time association between a symbol and its dependency contract. */
export type DiToken<T> = symbol & {
    readonly [diTokenType]: T;
};

/** Validates token components and returns their canonical colon-separated key. */
export const createDiTokenKey = (parts: DiTokenParts): string => {
    const validated = DiTokenPartsSchema.parse(parts);
    return [validated.bc, ...(validated.modules ?? []), validated.binding].join(':');
};

/** Creates the globally registered symbol for a validated canonical token key. */
export const createDiToken = <T>(parts: DiTokenParts): DiToken<T> => Symbol.for(createDiTokenKey(parts)) as DiToken<T>;
```

The generic association on `DiToken<T>` is compile-time only: `Symbol.for` identifies a token by its string key and does not validate the provider value at runtime. Keep each canonical key bound to one dependency contract and validate untrusted provider/configuration values at their runtime boundary.

The root `mise.toml` provides Node.js `26` and pnpm `12` pins. The workspace lockfile selects Node-compatible NestJS 12, Vite 8, Vitest 4, Zod v4, TypeScript, and SWC versions. The current Linux container build and decorated-controller test pass; continue to verify maintenance/security status, generated-schema fidelity, and gRPC/mTLS compatibility before those integrations are used.

## Workspace, build, and test toolchain

- Manage the repository with pnpm workspaces. Keep the IAM backend as one application package initially; keep the non-production React sample in its own package, and use workspace filters/scripts for package-specific tasks rather than splitting the IAM domain into packages.
- Use Vite to produce the NestJS application build. Qualify its Node/server output, runtime dependency handling, and TypeScript transform for NestJS legacy decorators and `emitDecoratorMetadata` before relying on the build.
- Use Vitest for unit, integration, and end-to-end test execution. Qualify its TypeScript transform against the same NestJS decorator/metadata requirements; tests must exercise the emitted/runtime behavior, not only pass through a transform that drops required metadata.
- Run TypeScript type checking separately (for example, `tsc --noEmit`) in CI: Vite's transform/build is not a substitute for static type checking.
- Use and verify the Node.js/pnpm pins in the root `mise.toml`, commit the workspace lockfile, and run build, type-check, and test commands in the reproducible Linux-container workflow. Exact compatible Vite/Vitest/NestJS/Zod and related versions remain to be selected during implementation.

## Candidate components and constraints

| Concern | Target / constraint |
| --- | --- |
| Runtime and language | Node.js `26` initial pin in `mise.toml`; verify supported LTS status/compatibility; TypeScript `strict` mode |
| Package manager | pnpm `12` initial pin in `mise.toml`; pnpm workspaces, one IAM application package initially, committed lockfile |
| Application framework | NestJS; use its DI and transport adapters without placing framework dependencies in the domain |
| Runtime schemas | Zod v4; schemas validate untrusted data and are the source for inferred boundary types |
| Build and type checking | Vite builds the Node/NestJS application after decorator/metadata and runtime-dependency qualification; run a separate TypeScript type check in CI |
| Test runner | Vitest for unit, integration, and end-to-end tests; qualify NestJS decorator/metadata transforms |
| HTTP / OpenAPI | NestJS HTTP adapter; public OpenAPI and Swagger UI generated from the same Zod-backed contract |
| gRPC | `@grpc/grpc-js` and `@grpc/proto-loader` behind a thin inbound adapter (`adapters/inbound/grpc/`, ADR-099) with the versioned Protobuf embedded in the bundle; per-BC mTLS by pinned certificate fingerprint and method/namespace allowlists are delivered, deadlines and cancellation are left to the calling client |
| SQLite / PostgreSQL | Explicit SQL and mappings, versioned engine-specific migrations, no ORM or automatic schema synchronization |
| IAM in-process cache | Bounded memory cache with explicit TTL, capacity, and version fencing; the current standalone primitive uses native `Map`, while production integration and any external-library choice follow qualification. Separate from the optional per-BC authorization cache under R51. |
| NATS JetStream | Deferred: add a maintained Node.js client, durable acknowledgements, and bounded relay workers after the audit-event schema and subject ACL contract are frozen. The current local fake only logs and never marks events durably published. |
| OIDC/OAuth | Maintained OIDC/JOSE libraries; Keycloak is the initial human OIDC provider and upstream machine-client authenticator behind IAM-owned contracts. IAM validates human OIDC evidence and issues its application tokens; IAM owns the stable machine `client_credentials` token boundary and issues machine access JWTs. Bootstrap composition is separate; machine-token signing/verification, non-HTTP issue/authenticate slices, and empty-by-default SQLite policy tables/read adapter exist. Catalog import, customer approval provisioning, an HTTP route and end-to-end provider qualification remain outstanding. |
| Application JWT | Maintained JOSE library with an explicit algorithm allowlist, strict validation, and key rotation |
| Future storage/cache | SQLite is the only V1 database. PostgreSQL and SurrealDB are future storage targets; Redis/Valkey remain future cache-engine targets under R19. BC cache use is optional in V1. Require the applicable conformance proof; do not advertise placeholder adapters as supported. |
| Test helpers | Nest testing utilities, deterministic clock/randomness, HTTP/provider fakes, and container-backed dependencies where required |

Keycloak is the initial human OIDC provider and upstream machine-client authenticator behind the IAM-owned boundaries in [ADR-048/051](09-decisions-open-questions.md#accepted-architecture-decisions); see [the adoption record](19-keycloak-provider-adoption.md). An isolated passkey-test realm/client and required-WebAuthn/UV flow are provisioned, but no provider flow has been fully qualified. IAM has a bootstrap callback wired separately and a composed non-HTTP ordinary callback/context/confirmation flow with RS256 application-token signing plus an internal token verifier/session cross-check. The internal authenticator is wired through DI and loads a local current/retiring JWKS keyring at startup; there is still no public login/guard, public key publication/distribution to API BCs, or machine-token integration; controlled local signer/keyring reload is internal and SIGHUP-triggered only. Every consuming API BC must verify the IAM JWT locally and reject invalid tokens before calling IAM; valid tokens proceed to IAM gRPC for role/right checks. External publication/distribution and operational key rotation for BC APIs remain integration gates. Its custom AMR marker maps to UV only after positive and negative qualification of the WebAuthn execution and mapper. Preserve multiple approved connection records per customer. Entra/Google adapters and real sandbox qualification remain future work and are not V1 release gates.

No ORM is approved. Keep queries and persistence mappings in outbound adapters; migrations, not domain entities, define the database schema. See [schema creation and versioned migrations](04-storage-consistency.md#schema-creation-and-versioned-migrations).

## Application ports and adapters

Use cohesive application ports instead of one oversized repository abstraction, but do not create a port for every method.

- User/external identity lookup and administration.
- Membership and role persistence.
- Versioned permission-manifest import and explicit per-customer catalog/scope approvals.
- Session/refresh lifecycle persistence.
- Organization projection persistence and Customer/Tenant directory/snapshot source, with an integrated fake in V1.
- Transaction/unit-of-work boundary shared by business state, required audit, and outbox writes.
- IAM session cache; optional per-BC authorization cache only where a concrete use case justifies it.
- OIDC HTTP/DI authentication and guard wiring, Keycloak human-account status synchronization, and verified notifications only if Keycloak actually supports them. The bootstrap callback is wired; ordinary callback/context/confirmation, RS256 signing, and local token/session verification exist as internal slices, not as a public login/session integration. A trusted local verification keyring and internal authenticator DI are now configured; public verification-key publication/distribution and external API rotation remain outstanding; the internal key-pair reload uses a trusted manifest and SIGHUP.
- Customer-scoped configuration lookup.
- Application-token signing, clock, and secure randomness.
- Message publication.

Ports expose application/domain values and typed errors, not database-driver types, NestJS contexts, or open transactions. For transaction-scoped operations, pass an explicit unit-of-work context/facade so business, audit, and outbox repositories provably use the same underlying transaction. Do not rely on three independently injected pools to provide atomicity.

The initial SQLite spike implements a synchronous `UnitOfWorkPort<TTransaction>` over `better-sqlite3`; its transaction callback cannot return a Promise, and the adapter rejects/closes on a runtime async misuse. This proves the selected SQLite transaction boundary only; the complete IAM transaction facade, migration runner, and application persistence wiring remain later work.

Catalog imports validate business-BC namespaces and allowed scopes without overwriting IAM administrative definitions or granting operator capabilities. Operator approval enables a catalog/scope perimeter per customer, not User access. Reference validation and import commit share one transaction; reject the whole import when a removed permission remains referenced. The technical effect mapping requires recent verified proof and required mutation audit. Last-active-platform-operator checks share mutation concurrency control; no exception or bootstrap reopening is approved.

### Integrated Customer/Tenant fake adapter

Define an application source port such as `OrganizationDirectoryPort`, with typed Customer/Tenant lookups, numbered-page lists, and the snapshot data required by the projection. The domain sees canonical references, labels, and statuses, not fixture JSON or HTTP clients.

V1 injects `FakeOrganizationAdapter` with the approved Alpha/Beta dataset described in [storage and projections](04-storage-consistency.md#v1-integrated-fake-organization-source). It makes no network call and creates no separate process or live Organization BC. Source lists honor `page`/`pageSize`; application results apply IAM eligibility and scope filtering before pagination.

Keep this adapter separate from `DefaultConfigAdapter`: one supplies fixture Customer/Tenant references, the other returns caller-supplied configuration defaults. Neither creates an artificial customer, membership, connection approval, or grant. Do not add Customer/Tenant management CRUD to IAM. A future real source adapter replaces the fake behind the same application port.

Initialize Alpha/Beta's verified phishing-resistant passkey requirement through a separate controlled IAM policy-seeding path. Directory data must not approve connections or memberships, and restart seeding must not restore revoked grants. Fake projection initialization is idempotent and cannot overwrite newer revisions or tombstones. Operational status must identify fake-source mode honestly; static fixtures do not prove live synchronization or propagation latency.

### HTTP documentation and pagination

Generate OpenAPI from the same Zod v4 schemas used to validate HTTP inputs and responses, and serve the OpenAPI document and Swagger UI publicly in V1. The routes are `/api-docs` (UI) and `/api-docs/openapi.json` (document), switchable with `IAM_OPENAPI_ENABLED` (ADR-084); `@nestjs/swagger` only serves the document generated from the Zod contracts, with no `@Api*` decorators. Qualify the selected generator's handling of Zod v4 refinements, branded identifiers, errors, and NestJS routes before relying on it. Native gRPC remains documented by Protobuf; no HTTP gateway is added merely for Swagger.

Every resource-collection list, including fake source-port methods, self queries, memberships, roles, directories, and selection, follows [the approved list contract](05-contracts.md#numbered-page-list-contract). Filter by authorized scope before counting/slicing; use stable ordering with canonical-ID tie-breakers and checked offsets. Items and totals must be coherent in one current-state response, with no cross-page snapshot. A single-customer decision counts the entire eligible set, not one page.

Public documentation is not a public management API. Keep authentication, RBAC, CSRF, trusted scopes, and sensitive-operation freshness checks on interactive requests. Use synthetic examples only; never publish live directories, credentials, or tokens, and do not persist Swagger authorization credentials in browser storage.

### Customer configuration port and defaults-only adapter

The [duration parser port](13-configuration-duration-contract.md#integer-duration-grammar) isolates the ISO parsing dependency. Its outbound adapter maps the external library result into a validated domain `Duration`; session policy accepts elapsed units only, while global audit retention retains calendar arithmetic independent of that library.

The approved logical contract is specified in the [configuration/duration contract](13-configuration-duration-contract.md). A TypeScript port can represent the configuration scope as a discriminated union (`Customer` with a canonical `CustomerId`, or `Common` mapped to the literal `"*"` at the Config BC boundary). This marker never widens the domain `CustomerId` and is never a customer, membership, tenant, session, or RBAC scope.

The two namespaces and five keys are closed local contracts: `bc-iam` for IAM/customer session durations and `bc-audit` for global infrastructure audit retention. Preserve exact `UPPER_SNAKE_CASE` keys without trimming or lowercasing. The Config BC owns requested-customer → common `"*"` → supplied-default fallback on absence; IAM makes one call and never duplicates that algorithm. An explicit common-scope lookup reads the common value or supplied default.

V1 `DefaultConfigAdapter` always returns the supplied string unchanged for both concrete and common scopes. It has no network, common-value store, or override. Validate returned duration values in the application layer before entering a write transaction. The future Config BC and remote adapter are outside V1; remote errors, caching, and update semantics must be decided before enabling them.

| Namespace | Key | Default | Maximum | Scope |
| --- | --- | --- | --- | --- |
| `bc-iam` | `JWT_LIFETIME` | `PT1H` | `PT1H` | Customer-bound application JWT |
| `bc-iam` | `REFRESH_LIFETIME` | `PT1H` | `P7D` | Customer-bound refresh credential |
| `bc-iam` | `SESSION_IDLE_TIMEOUT` | `PT1H` | `PT24H` | Customer-bound session inactivity |
| `bc-iam` | `SESSION_ABSOLUTE_TIMEOUT` | `PT1H` | `P7D` | Customer-bound maximum session age |
| `bc-audit` | `AUDIT_RETENTION` | `P30D` | `P1Y`; minimum `P1D` | One global infrastructure value, common scope only |

Session duration values are capped at `PT720H` overall, in addition to the stricter per-setting maxima shown above; calendar years/months are not accepted for session settings. The global operator profile follows the same rule.

The four global operator durations use the same defaults/caps without customer lookup. Selection ticket lifetime is global `PT5M`, bounded by `PT1S` and `PT5M`. Resolve customer settings before database transactions. Persist absolute expiry at session creation; refresh, activity, and restart cannot extend it. Credential validity is capped by session validity and is not an authorization-cache TTL.

All IAM audit scopes use exactly one `getConfig("*", "bc-audit", "AUDIT_RETENTION", "P30D")` lookup. This is infrastructure maintenance input, not an IAM management endpoint or customer option. NATS deployment retention `P7D` is independent. Cleanup preserves unpublished outbox rows and linked evidence until required publication succeeds.

The separate less-than-`PT5M` qualifying-proof check applies only to the approved most-sensitive operation classes. Do not substitute JWT issuance or refresh time. Persist every authorized protected call's activity in a short local transaction without coalescing; on write failure, the prior durable idle deadline remains authoritative and cannot be extended in RAM.

### Provisioning and first-operator tools

The semi-automatic provisioning tool is a controlled Node.js/TypeScript API client, not another identity server or a production UI. An operator creates the account in Keycloak; the tool reads authoritative identity and calls existing scoped IAM management APIs. Prove the provider directory-ID-to-OIDC-sub mapping. Use distinct least-privilege credentials, safe output, bounded batches, and a frozen idempotency/partial-failure policy. The tool never handles passwords or factors.

The first operator is initialized by the dedicated local Keycloak start/callback flow, not public registration or startup configuration grant. It requires the complete runtime configuration and exact approved subject; the current callback is not live-qualified. It persists the verified identity/operator binding, durable one-time completion marker, and required audit/outbox atomically. Completion does not reopen after revocation. No shared bootstrap secret or existing-operator prerequisite is introduced.

## Transaction design: mandatory early spike

Before implementing the remaining use cases, prove a transaction-scoped unit-of-work with the chosen Node.js SQLite driver:

```text
begin unit of work
  validate current versions and persisted state
  write business state
  append required audit entry
  append outbox entry
commit
only then return success / expose a new credential
```

Test that all repositories use the same connection/transaction, and define rollback, cancellation, commit-acknowledgement uncertainty, and error semantics. Keep transactions short; no IdP, NATS, or other network call may run while holding SQLite write locks. For a rejected command whose business transaction is rolled back, persist the denial audit in a separate transaction.

Required audit covers create/deny and the broader [security-mutation scope](06-audit-outbox.md#audit-boundary). Ordinary successful refresh has no separate audit event, but its required durable state writes (including the idle-deadline advance, ADR-104) must commit. An authorization decision writes nothing.

## Composition, configuration, and runtime lifecycle

The deployment routes SPA/IAM through one HTTPS origin behind a reverse proxy; Logto need not share it. Preserve Origin/CSRF checks, Secure/HttpOnly cookies, in-memory JWT storage, and protected Swagger API calls. Ops/Infra supplies production proxy certificates.

The root NestJS module selects exactly one authoritative IAM storage adapter and one cache adapter. Unsupported or invalid combinations fail startup; do not fall back silently to RAM or another database. V1 profile: SQLite, in-process bounded cache, and NATS JetStream.

Validate configuration at startup, including URLs, credentials, TLS, trusted issuers/audiences, signing keys, SQLite location/durability, cache capacity, NATS streams/subjects, Organization source mode, and degraded-audit policy. Production must not accept test identities or demo-provider bypasses. Global audit retention uses the one common `bc-audit` lookup for all event scopes; global NATS retention remains `P7D`.

During Keycloak outage, existing valid reliably verifiable local sessions and normal durable refresh remain usable within current RBAC, epochs, and deadlines. New login/reauthentication and stale-proof sensitive operations do not. Bounded authoritative human-account status reads target nominal five-minute blocking while healthy; add notifications only after Keycloak support and authenticity are qualified. Network I/O stays outside local transactions. Confirmed disabled identities stay blocked through later outage.

Use bounded admission, worker concurrency, request sizes, provider timeouts, tenant batches, and queues. Under overload, reject quickly with a temporary technical failure before authorization evaluation; never fabricate a decision or silently drop required healthy audit. Supervise workers and implement graceful shutdown so accepted transactions finish or roll back predictably.

Backup implementation belongs to Ops/Infra. Do not add IAM backup scripts, schedulers, exports, destination/storage configuration, APIs, or tools. RPO one hour, RTO four hours, and backups every thirty minutes are unmeasured Ops targets. IAM still documents persistent SQLite durability, graceful shutdown, and recovery safety; Compose/NATS configuration and audit-retention cleanup remain in scope.

## Engineering rules

- Pure domain tests require no NestJS application, database, or container.
- Keep transport/schema-to-domain conversion at the boundary and validate every untrusted runtime value with Zod v4.
- Use explicit typed application errors; never leak raw driver/provider errors or map infrastructure failures to authorization results.
- Do not hold database transactions across network calls; bound asynchronous work and supervise background workers.
- Redact credentials from logs, errors, traces, metrics labels, and serialized diagnostics.
- Use **CQS (Command-Query Separation)** at the API/application boundary: command handlers own state changes and their transactional audit/outbox requirements; query handlers are read-only. Keep the separation lightweight without requiring a duplicated read model, event sourcing, or a full CQRS deployment. A command may return a transport-level receipt/result, but it must not double as a query endpoint.
- Treat performance, revocation latency, capacity, and durability as unmeasured until qualified with the complete security/audit path.
