# Rust architecture and technical choices

Future repository path: `docs/02-rust-architecture.md`.
Scope: R01, R02, R13, R19, R20, R21, R22, R26, R27, R29, R32–R34, R36–R53.

## Dependency direction

`HTTP / gRPC / event consumers -> application -> domain`

`database / cache / OIDC / broker adapters -> application ports`

The composition root constructs concrete adapters. Domain code does not import Axum, Tonic, SQLx, Redis, SurrealDB, NATS, or generated transport DTOs.

Repository and transaction ports belong in the application layer because they express persistence needs of use cases. Domain objects enforce invariants without performing async I/O.

## Proposed repository structure

```text
Cargo.toml
crates/
  iam-domain/
  iam-application/
  iam-contracts/
  iam-adapters/
    src/inbound/{http,grpc,organization_events}/
    src/outbound/{sqlite,memory,oidc,nats,crypto,config,organization}/
  iam-server/
contracts/
  proto/iam/v1/
  events/organization/v1/
  events/audit/v1/
  fixtures/identifiers/
  fixtures/organization/
migrations/sqlite/
examples/typescript-client/
tools/provisioning/
tests/{integration,e2e,conformance}/
deploy/compose/
docs/
```

Start with these five crates, not a crate per repository or entity. Future adapters can become separate crates if compilation, ownership, or feature selection makes that useful.

- `iam-domain`: newtypes, entities, status transitions, pure authorization rules, domain errors.
- `iam-application`: use cases, ports, transaction orchestration, credential/session policy, audit construction.
- `iam-contracts`: generated protobuf and boundary DTO/event types; never domain entities.
- `iam-adapters`: inbound transports and outbound technology implementations.
- `iam-server`: configuration, composition root, lifecycle, health, scheduled workers.

V1 runs HTTP, gRPC, the integrated fake Organization adapter and outbox relay in one process. No separate Customer/Tenant service is required. The organization event consumer/snapshot simulator remains available for contract/integration testing and future real-source integration; an absent real Organization connection does not make the fake profile unready. Use supervised tasks, bounded channels, cancellation and graceful shutdown for enabled workers. A failed critical worker must affect readiness and be observable; it must not silently disappear after a detached task panics.

## Candidate components

### Linux-container development, build and tests

The approved workflow runs compilation and tests **inside a Linux container**, not a locally installed Windows Rust toolchain. Pin a compatible build image and Rust toolchain after implementation-time compatibility tests; no image/digest/version is selected here. An accessible Docker Linux engine is an execution prerequisite, not an application invariant or permanent environment limitation. No local Windows Rust installation, daemon startup or software installation is a deliverable of this documentation task; no application build/tests have run.

Versions are deliberately not pinned in this plan. Verify release compatibility, maintenance, security advisories, and the selected Rust toolchain at implementation time, then commit a lockfile.

| Concern | Candidate |
| --- | --- |
| Runtime | Tokio |
| HTTP | Axum / Tower |
| gRPC | Tonic / Prost |
| SQLite and PostgreSQL | SQLx without an ORM: explicit SQL and mappings, separate versioned migrations per engine |
| In-process cache | Moka, bounded capacity and TTL |
| NATS JetStream | async-nats |
| OIDC client | openidconnect, subject to provider/algorithm interoperability tests |
| Application JWT | A maintained JOSE/JWT library supporting selected algorithms, strict validation and key rotation |
| JSON and schemas | Serde, serde_json, schemars |
| OpenAPI / Swagger UI | utoipa or equivalent generated from boundary DTOs, with a compatible Swagger UI integration; both served publicly for V1 HTTP APIs |
| Configuration | A typed configuration loader with environment override support |
| Observability | tracing; OpenTelemetry integration where compatible |
| Test helpers | proptest, HTTP mock provider, container-based dependencies |
| Future SurrealDB | Official Rust SDK, after transaction/invariant proof |
| Future Redis/Valkey | One RESP adapter using redis or fred, tested against both products |

Rauthy's default signing algorithm must be supported by the chosen OIDC validator. Do not assume an arbitrary JWT crate interoperates without an actual login test.

The [v0.38.0 source evidence](03-authentication-security.md#known-rauthy-source-evidence-and-release-gate) is a critical proof gate: native `amr` account state and mutable code-grant `auth_time` are not direct fresh-ceremony evidence. v0.38.0 is a research candidate only, not a pin/runtime qualification. First spike standard passkey-only/user-verification/renewed-ceremony binding. Only if live qualification proves standard configuration insufficient is a minimal targeted Rauthy correction conditionally accepted to emit signed actual factor/UV/time proof bound to the ceremony; then propose tests/maintenance. No provider code/pin/fork is delivered now, no weaker fallback or IAM factor handling; blocker stays until qualified.

Only the Rauthy provider adapter is integrated and actually tested for V1, including passkey evidence and machine token/client binding. Preserve multiple approved connection records per customer behind the OIDC port. Entra/Google provider-specific adapters and real sandbox qualification are future work/reference architecture, not V1 implementation or release gates.

ORMs are excluded. SQLx is proposed as a SQL access and migration tool, not an ORM. Keep queries and persistence mappings in outbound adapters; do not generate database schemas from domain entities. See [schema creation and versioned migrations](04-storage-consistency.md#schema-creation-and-versioned-migrations) for the required lifecycle.

## Application ports

Use cohesive ports instead of an enormous `IamRepository`, but do not mechanically split every method into its own trait.

- User/external identity lookup and administration.
- Membership and role persistence.
- Versioned permission-manifest import and explicit per-customer catalog/scope approvals; V1 operator-controlled JSON boundary, not remote business-BC publication/API integration.
- Session/refresh lifecycle persistence.
- Organization projection persistence and Customer/Tenant directory/snapshot source, with an integrated fake in V1.
- Transaction/unit-of-work factory.
- Audit append and outbox access within a transaction.
- Session/authorization cache.
- Bounded BC authorization-cache validation contract while retaining an IAM call for every protected request and durable activity on every allow; exact trusted receipt/state/RPC mechanics remain to freeze.
- OIDC authentication/token validation.
- Bounded Rauthy human-account status read/verified supported notification port and supervised periodic detection worker; trusted issuer/sub mapping, least-privilege credentials and network calls outside local transactions.
- Customer-scoped configuration lookup, isolated from the external configuration BC's transport.
- Application token signing and clock/randomness.
- Message publication.

All ports use application/domain types and typed errors, not driver errors or SQLx transactions in their public contract.

Catalog imports validate business-BC namespace/allowed scopes without overwriting IAM's administrative namespace/role permissions or granting operator capabilities. Operator approval enables only the catalog/scope perimeter per customer, not User access. Import reference checks/commit are one transaction: reject the whole version if removed permissions remain role-referenced; no partial apply/disable/cascade. Freeze manifest/version/hash/retry/scope-change mechanics. Technical sensitive-permission-effect mapping requires recent verified proof and required mutation audit. Last-active-platform-operator checks also share mutation concurrency control, with no approved exception or bootstrap-recovery reopening.

For dynamically selected adapters, use object-safe async interfaces, for example `async_trait` or explicit boxed futures. Native async trait syntax does not automatically make a trait usable as `dyn Trait`. Avoid imposing dynamic dispatch on the pure domain.

### Integrated Customer/Tenant fake adapter

Define a cohesive application source port, for example `OrganizationDirectoryPort`, with typed Customer/Tenant lookup and numbered-page list operations, plus the initialization/snapshot data needed by the projection. Domain code sees typed references and statuses, not fixture JSON or HTTP clients. Exact Rust signatures remain a phase-0 contract.

V1 injects `FakeOrganizationAdapter`, which reads the approved predefined dataset in [storage and projections](04-storage-consistency.md#v1-integrated-fake-organization-source): Customer Alpha `1000000001` and Customer Beta `1000000002`. It provides Customer `id`/`label` and Tenant parent `customer_id`/`slug`/`label`, with lifecycle metadata, without network calls, an extra process or a live Organization BC. Every source list uses bounded `page`/`page_size` semantics; application-facing results still apply IAM eligibility and scope filtering before pagination.

Keep this adapter separate from `DefaultConfigAdapter`: one supplies actual fixture customer/tenant references, the other returns caller-supplied configuration defaults. Neither creates an artificial customer to avoid selection/configuration scope checks. Do not add Customer/Tenant management CRUD or a real Organization BC to IAM. A later real source adapter replaces the fake behind the same application boundary.

Initialize Alpha/Beta's verified phishing-resistant passkey requirement for ordinary humans through a separate controlled IAM authentication-policy configuration/seeding path. `ConfigFakeOrganization`/fake source data must not autoapprove connections or memberships, and the default-value configuration adapter does not own this authentication policy. Seeding must not silently restore revoked approvals/grants on restart. Other weaker future policy profiles are conceptual capabilities, not the initial V1 defaults.

Initialize the durable projection idempotently from a versioned fake snapshot; never clear IAM memberships/sessions or overwrite newer projection revisions/tombstones on every restart. Expose fake-source mode honestly in operational status: fixed data proves neither a live inter-BC synchronization path nor external revocation latency. Source event/snapshot ordering and outage behavior remain testable with controlled fixtures.

### HTTP documentation and numbered pagination

Generate OpenAPI from the same HTTP boundary DTOs/routes and serve both the document and Swagger UI publicly in V1. Use a compatible library, not a manually maintained duplicate schema. Route paths such as `/openapi.json` and `/swagger-ui` are proposed until the HTTP contract is frozen. Native gRPC continues to use versioned Protobuf; no HTTP gateway is added merely to show it in Swagger.

All resource-collection list use cases, including fake source-port methods, self queries, memberships, roles, directories and selection, follow [the approved list contract](05-contracts.md#numbered-page-list-contract). `page` is a positive integer with first/default `1`; `page_size` defaults to `25` and accepts integers `10`–`100` inclusive. Reject invalid values instead of clamping; the minimum applies to the requested size, not the returned item count. The exact logical result is `{items, pagination: {page, page_size, total_items, total_pages}}`. Positive out-of-range pages return HTTP `200` with empty items and actual totals; empty sets have both totals `0`.

Scope-filter before counting and slicing, use stable ordering with a canonical ID tie-breaker and check offset arithmetic. Items and totals must be coherent within each current-state request, without a cross-page snapshot; recheck permissions on every call, and allow creation/deletion to move elements between pages. Do not load an unrestricted directory into the browser and filter there. Pagination does not alter all-or-nothing permission-batch semantics; automatic single-customer confirmation counts the whole eligible set, not a one-item last page.

Public documentation is not a public management API: keep API authentication/RBAC, CSRF, trusted scopes and sensitive-operation freshness checks intact. Do not embed real accounts, directory contents, credentials or tokens in generated examples, and do not persist Swagger authorization credentials in browser storage. Public schema describes endpoints and safe examples, not current IAM state.

### Customer configuration port and V1 default adapter

The approved logical contract is (see the [implemented configuration/duration contract](13-configuration-duration-contract.md) for exact Rust types and key names):

```text
getConfig(customerId, namespace, key, defaultValue: string) -> Result<string, ConfigurationError>
```

Expose it as a cohesive application port, for example `CustomerConfigPort`, with typed configuration scope, namespace, key and errors. The configuration scope accepts either a concrete IAM `CustomerId` or the literal `"*"` for common defaults in the Config BC. Keep that distinction in a configuration-specific type rather than widening the domain `CustomerId`: `*` is not a customer, membership, tenant, RBAC scope or session context and grants no authority. The eventual Rust types/method naming/async signature remain contract details. Domain code must not query another BC or parse arbitrary configuration strings.

Configuration BC namespaces are **slugs**. IAM's approved default namespace for its own settings, including customer-bound session durations, is **`bc-iam`**. Audit retention uses **`bc-audit`** and explicit configuration scope **`"*"`**, with no customer override. The five exact key names below were approved during implementation. The local port uses closed enums for these known names; general namespace slug grammar/length limits still belong to the future Config BC contract, not the `TenantId` bound. These namespaces do not rename business permission catalogs.

Configuration BC key values always use **`UPPER_SNAKE_CASE`**, for example `DEF_MAX_TOTO`. Pass the approved key names unchanged; do not apply the lowercase business-ID normalizer. The rule concerns the value of `key`, not parameter names, DTO fields or duration strings; there is no mandatory `DEF_` prefix.

The **Config BC**, not IAM or its outbound adapter, owns the approved fallback:

1. Look up the requested `customerId`, namespace and key.
2. If absent, look up the same namespace/key with `customerId="*"`.
3. If still absent, return the `defaultValue` supplied by IAM.

IAM makes one Config BC call with the requested scope and supplied default; it does not issue a second wildcard lookup or reimplement this resolution. An explicit `"*"` request, as used for global audit retention, addresses the common value directly, then uses `defaultValue` if absent. `*` denotes stored common configuration, whereas `defaultValue` is the caller-supplied final fallback; neither grants IAM access. Global operator-duration and selection-ticket startup settings remain unchanged. All audit events now use the same global `bc-audit` policy, not a separate no-customer startup setting.

V1 injects `DefaultConfigAdapter`, which always returns the provided `defaultValue`, without consulting customer state, making a network call or requiring a configuration BC. Test the actual behavior across concrete/`"*"` scopes, namespaces and keys. The port provides a future override boundary for customer-specific settings such as session durations, but not for global audit retention; the defaults-only V1 adapter implements neither remote integration nor stored overrides.

A later external adapter can call the configuration BC while preserving this port. Neither that BC nor its remote adapter is a V1 deliverable. Keep timeout, authentication, transport DTOs and any configuration cache in outbound adapters. Read configuration before entering an IAM write transaction; network I/O must not hold SQLite locks.

The application independently resolves and validates each key using [the configuration/duration contract](13-configuration-duration-contract.md): ordered integer components including mixed weeks, sequential UTC year/month clamping, checked reference-based bounds and no fixed-year/month substitutions. Missing-value resolution is owned by the Config BC. Absence, malformed values and infrastructure errors are distinct; future remote outage/update behavior must be settled before enabling that adapter, not silently mapped to defaults.

Approved namespaces, exact key names and defaults:

| Namespace | Key | Default | Approved maximum | Scope |
| --- | --- | --- | --- | --- |
| `bc-iam` | `JWT_LIFETIME` | `PT1H` | `PT1H` | Customer-bound application JWT |
| `bc-iam` | `REFRESH_LIFETIME` | `PT1H` | `P7D` | Customer-bound refresh credential |
| `bc-iam` | `SESSION_IDLE_TIMEOUT` | `PT1H` | `PT24H` | Customer-bound session inactivity |
| `bc-iam` | `SESSION_ABSOLUTE_TIMEOUT` | `PT1H` | `P7D` | Customer-bound maximum session age |
| `bc-audit` | `AUDIT_RETENTION` | `P30D` | `P1Y` (UTC calendar) | Global infrastructure audit retention, `customerId="*"`, all BCs/customers, no customer override; minimum `P1D` |

`PT1H` is one hour; these are separate keys, not one shared timeout. Effective JWT/refresh expiry is bounded by session validity; absolute expiry is persisted at creation and cannot be extended by refresh/activity/restart. The preselection ticket uses global default `PT5M`, minimum `PT1S`, maximum `PT5M`. Global operator contexts use the same four independent `PT1H` defaults and respective caps as the customer profile, but global startup settings rather than the customer port or a fictitious customer.

Resolve audit retention through exactly one `getConfig("*", "bc-audit", "AUDIT_RETENTION", "P30D")` call for all IAM event scopes. The default-only adapter makes no network/customer lookup. Event metadata/data filters remain unchanged; `*` is not an audited business customer. This is technical maintenance input, not a management endpoint, permission or customer option. NATS deployment `P7D` remains independent. Future cleanup must protect unpublished/linked evidence; the delivered value/age planner deletes nothing. Real-adapter policy-change effects remain future integration contracts.

Customer-scoped duration settings cannot override mandatory phishing-resistant operator/admin authentication or other domain security invariants. Cache freshness/revocation targets are separate from credential lifetimes; a one-hour default must not become a one-hour authorization cache.

The separate freshness requirement is actual verified phishing-resistant authentication aged less than `PT5M` only for the [most sensitive API operation classes](03-authentication-security.md#recent-authentication-for-sensitive-administration). Apply it by effect across use cases, not to every write or by route name alone. Other management writes require valid strong session/RBAC without this extra check; reads also do not require it. It is not the selection-ticket lifetime despite the matching value, and it is not a fifth customer session-lifetime key. Do not substitute JWT issuance/refresh time for proof freshness. Exact provider evidence and the bound reauthentication/proof-update protocol remain to be frozen.

Persist activity for **every** authorized protected application call in a short local transaction, without coalescing. Validate current unexpired session/epoch first; concurrent updates remain monotonic and absolute-expiry safe. Refresh/deny/introspection/background probes/health do not count. Distinguish real request-bound checks through authenticated inbound contracts. During write failure, reliably verifiable valid access may continue under the existing exception, but the previous durable idle deadline remains authoritative: no RAM-only/non-durable extension. Timing/linearization and version-fencing mechanics remain to freeze.

Inbound gRPC requires V1 mTLS with verified per-BC certificate identity and an explicit method/action allowlist, independently of the forwarded User credential or customer machine OAuth token. Ops/Infra supplies production certificates/trust material; IAM does not implement a CA. Freeze trust binding/allowlist representation and qualify the actual TypeScript client.

### Semi-automatic provisioning tool boundary

Provide a controlled administration tool, not a production management UI. The operator first creates the local account in Rauthy's existing administration. The tool reads provider identity through the administrative API and calls IAM's existing scoped management API to provision the User and memberships. Prove the provider directory-ID-to-OIDC-subject mapping for the actual configured client before importing identities; do not guess it from an email address.

The tool is an external API consumer, not a domain repository or another identity server. Give it separate least-privilege credentials for read-only Rauthy identity access and authorized IAM management calls. Its IAM calls must use the approved operator context established through phishing-resistant authentication, not a static universal administrator secret that bypasses this requirement. It neither creates the Rauthy account nor receives passwords/OTP; Rauthy handles password setup and factor enrollment. Define bounded batches, safe output, idempotency and partial-failure retries in phase 0. IAM-owned creations still use IAM's normal local business/audit/outbox transaction.

### Explicit local first-operator bootstrap

Provide a separate local command for the first IAM operator, not a publicly reachable HTTP/gRPC endpoint or automatic startup configuration grant. After creating the Rauthy account and enrolling its passkey, verify authoritative issuer/sub mapping for the configured client. The controlled offline command persists the verified identity/operator binding, one-time completion marker and required audit/outbox in one local transaction; no already-existing operator context is required to resolve this initial trust step.

Make concurrent execution/retry idempotent: once completed, the command cannot add another first operator or restore revoked/demoted authority. A durable completion marker is not simply an `operator_count == 0` check. Never ship a shared/default bootstrap secret or let a restart regrant privileges. Exact command syntax/local access controls and mapping/proof evidence remain implementation contracts; normal operator login and subsequent administration retain the mandatory phishing-resistant floor. Recovery is separate from rerunning bootstrap.

## Transaction design: a mandatory early spike

The business repository, audit repository, and outbox repository must operate on the same underlying transaction. Injecting three independent connection pools does not achieve atomicity.

Prove a transaction-scoped unit-of-work design before building the rest of the application:

```text
begin unit of work
  validate current versions and persisted state
  write business state
  append required creation/security-mutation audit entry
  append corresponding outbox entry
commit
only then return creation/security-mutation success / expose new credential
```

The implementation may use a transaction-scoped facade over repositories. Define commit/rollback, cancellation, and error semantics explicitly and test them with SQLite before freezing the port.

The required audit scope is create/deny plus [security mutations](06-audit-outbox.md#audit-boundary), broader than the most-sensitive-operation freshness classes. Ordinary successful refresh rotation and activity updates do not need separate audit events, but still need their required durable state writes; write failure cannot be acknowledged as successful refresh.

For a rejected command whose attempted business transaction is rolled back, write the deny audit in a separate transaction. Otherwise rolling back the command also erases the audit evidence.

## Composition and configuration

The approved deployment routes SPA/IAM through **one HTTPS origin behind a reverse proxy**; it does not require the Rauthy issuer on the same origin. Exact hostname/routes are technical, synthetic examples only; Ops/Infra supplies production proxy certificates. Preserve Origin/CSRF, Secure/HttpOnly, in-memory JWT and protected Swagger-initiated calls.

Provider outage does not add a live Rauthy probe to every protected business call: valid reliably verifiable local sessions/normal durable IAM refresh remain usable within current RBAC/epoch/deadlines, but new login/reauthentication and stale-proof sensitive operations do not. Verified supported notifications plus bounded authoritative periodic human-account status reads target end-to-end blocking within five minutes in healthy nominal operation, separately from IAM's five-second budget. Confirmed disabled identities stay blocked through later outage; reenablement never restores revoked sessions. Freeze cadence/API/scopes/notification support/status revision and fencing; no machine-disablement protocol or measured guarantee is implied.

The composition root selects exactly one authoritative IAM storage adapter and one cache adapter at startup. Invalid or unsupported combinations fail startup, rather than quietly falling back to RAM or a different database.

V1 profile: `storage=sqlite`, `cache=memory`, `mq=nats`.

Future profiles must distinguish build-time availability of an adapter from runtime selection. Do not ship empty SurrealDB or Redis implementations and advertise them as supported.

Validate configuration, including:

- URLs, credentials, TLS, trusted issuers and audiences.
- JWT/refresh policy and key references.
- SQLite file location, durability options, and cache capacity.
- NATS stream/subject configuration and consumer names.
- Organization synchronization mode.
- Explicit degraded-audit policy.
- Global infrastructure audit retention via `getConfig("*", "bc-audit", key, "P30D")` for all IAM events, without customer overrides; independent global NATS audit-broker deployment retention `P7D`.
- No production acceptance of test identities or demo-provider bypasses.

Backup implementation belongs entirely to Ops/Infra. Do not add IAM backup scripts, schedulers, exports, destination/storage configuration, APIs or tools. RPO one hour, RTO four hours and backups every thirty minutes are Ops handoff targets, not application defaults. IAM still supplies graceful shutdown, persistent SQLite/durability behavior and recovery-safety documentation; Compose and NATS deployment configuration remain in scope. Audit-retention cleanup is application maintenance, not backup automation.

## Engineering rules

V1 admits bounded work with fast explicit temporary technical rejection before authorization evaluation under overload. Exact status/limit mapping is technical, not a waiting-queue requirement. Never fabricate allow/ordinary deny success or silently sample/drop required healthy audit. BC cache hits still depend on per-request mandatory mTLS IAM validation; a BC's `allowed=true` flag is not authority. Cache receipt/state binding is a proposal, with one shared end-to-end five-second budget for projection/IAM RAM/BC cache.

- Pure domain tests must not need a runtime, database, or container.
- Keep DTO-to-domain conversion at boundaries.
- Handle expected failures with `Result`; no `unwrap()`/`expect()` on untrusted runtime inputs.
- Avoid holding mutex guards or database transactions across network calls.
- Bound request sizes, tenant batches, provider timeouts, concurrency, and internal queues.
- Redact credentials from logs, errors, metrics labels, and `Debug` output.
- Use standard Rust ownership and explicit invariants rather than class hierarchies copied from TypeScript/C#.
- Apply CQRS only as a lightweight separation of command/query use cases; no event sourcing or duplicated write model is needed.
