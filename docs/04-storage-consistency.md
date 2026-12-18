# Storage, organization projections, and cache

Future repository path: `docs/04-storage-consistency.md`.
Scope: R05, R09, R13–R19, R21–R23, R26–R28, R30–R34, R36–R39, R41–R47, R49–R52.

## SQLite V1

SQLite is the source of truth for IAM state, sessions, refresh replay detection, audit records, inbox deduplication, and outbox entries.

Use a persistent local volume, not an ephemeral container filesystem or a shared network-mounted SQLite file used by multiple IAM instances.

**Initial transaction-spike status:** `better-sqlite3` is used by a standalone SQLite unit-of-work adapter configured with foreign keys, WAL, `synchronous=FULL`, and a 5-second busy timeout. A test-only schema proves that business, audit, and outbox writes commit together, that a required-write failure rolls them all back, and that a deny can then be committed and read after closing/reopening the file. This is a P0.3 atomicity prototype, not the complete IAM schema/migrations or application persistence; the HTTP process does not use this adapter yet.

**Migration-runner status:** a SQLite runner creates a version/checksum history table, validates ordered migration definitions and existing history, rejects unknown versions/gaps/checksum changes, and applies each pending set under `BEGIN IMMEDIATE` so DDL and history records roll back together. Production migrations now create core User/external identity, customer/tenant projection, membership, customer-session activity, audit/outbox tables, explicit platform audit scope, an immutable one-time initial platform-operator bootstrap marker, explicit customer-to-OIDC-connection approvals bound to exact issuer values, a closed WebAuthn-UV v1 assurance-policy record, separate global platform-operator session and digest-only refresh-family tables (migration 023; no customer, membership or selection dependency), and digest-only browser-bound selection contexts with one-way transactional consumption and separate UUIDv7 context IDs. The NestJS application applies bundled migrations before serving readiness and closes the persistent connection at shutdown. Transaction-scoped identity, membership, customer-session activity, initial operator binding, audit/outbox persistence, selection-context persistence, and a read-only eligible-customer query exist. The query requires an active User and exact external identity, active customer membership and projection, active exact-connection/issuer approval, and active matching assurance profile; it counts only filtered rows and applies stable ID ordering before pagination. No runtime rows are seeded and no application mutation API for approvals or policies exists. Connection endpoints/client credentials remain trusted runtime configuration and are not persisted in these approval tables. The leased outbox relay core and bounded calendar-aware deletion of published audit/outbox pairs also exist. Customer-bound machine principals and exact client bindings are persisted by migrations 014–015, with a transaction-scoped repository and audited internal create/add/retire use cases plus a read-only internal resolver for provider-verified identities. Migration 016 now persists exact resource-to-catalog-namespace mappings, catalog PermissionIds, customer catalog approvals, and their explicitly approved PermissionId subsets; a transaction-scoped reader supplies the issuance policy port and fails closed for unknown resources, inactive customers, and missing approvals. They remain empty after migration. Internal, non-HTTP import and per-customer approval use cases now populate the policy; no endpoint invokes them and no rows are seeded. Internal Keycloak credential validation, IAM machine-token signing/verification, and non-HTTP issuance/authentication orchestration also exist. This remains an initial physical-schema slice: end-to-end selection-flow orchestration, catalog/approval policy management, operator contexts/sessions, RBAC, inbox, public machine-token issuance/verification routes and end-to-end authorization, most other transaction-scoped business repositories/use cases, worker/cleanup scheduling, retention exporter/alerting, and complete migration compatibility remain outstanding.

Backups are owned and implemented by Ops/Infra, not by IAM. Persistent volumes, SQLite durability and graceful shutdown remain IAM/deployment requirements; no backup scripts, schedulers, exports, destination/storage configuration, APIs or tools are added. RPO one hour, RTO four hours and a thirty-minute backup interval are unmeasured Ops handoff targets. See [the recovery handoff](08-verification-operations.md#opsinfra-backup-and-recovery-handoff).

Explicitly configure and test foreign keys on every connection, WAL, a bounded busy timeout, and durability appropriate to committed audit evidence. Evaluate `synchronous=FULL` for the accepted durability requirement; a successful API response must not rely on an unflushed in-memory audit queue.

SQLite has one concurrent writer. Keep write transactions short and do not hold them while calling an IdP or publishing to NATS. Audit-heavy deny traffic is a major write-load risk and must be benchmarked separately from cache-hit authorization.

## Schema creation and versioned migrations

Database schema creation and evolution are explicit requirements, not manual deployment prerequisites. Do not use an ORM or automatic schema synchronization from application entities.

- Store ordered, versioned migration scripts in the repository. The initial migrations must create the complete IAM schema on an empty database; subsequent migrations upgrade existing databases while preserving required data and invariants.
- Record successfully applied versions and script checksums in a database migration history table. Do not modify an applied migration; introduce a new version for further changes and reject checksum mismatches.
- Keep migration scripts specific to each engine: SQL for SQLite/PostgreSQL and native schema statements for SurrealDB when its adapter is implemented. Use explicit queries and mappings for runtime persistence.
- Define an explicit migration execution step before the application becomes ready. Failed migrations or incompatible schema versions must block readiness, not trigger silent schema repair or fallback storage.
- Test initial creation, upgrades with representative existing data, rerunning already applied migrations, and migration failure/recovery. Use transactional execution where the engine and operations support it; document recovery for non-transactional changes.

Select and qualify a Node.js migration tool for SQLite/PostgreSQL; the requirement is versioned, traceable schema management without an ORM, not a mandatory migration library.

## Proposed logical tables

**Initial machine lifecycle delivered (migrations 014–015):** SQLite persists customer-bound `service_principals` and exact `machine_client_bindings`, with fixed audit metadata. A transaction-scoped repository and audited internal create/add/retire use cases exist, as does a read-only internal resolver for exact identities already verified upstream. No route, provider verification, or token flow writes these records.

| Group | Tables / purpose |
| --- | --- |
| Identities | users, external_identities, operator_bindings and durable one-time first-operator bootstrap completion |
| Authentication policies | approved OIDC connections, customer-to-connection approvals and customer assurance rules; Keycloak is selected under ADR-048 and has an isolated passkey-test realm/client, but IAM has no qualified ordinary-login integration |
| Organization projection | customer_refs and tenant_refs including identifiers/labels/parent/status; organization_sync_checkpoints, organization_sync_runs (ADR-097) |
| Memberships | customer_memberships, tenant_memberships |
| RBAC | roles, role_permissions, user_role_assignments, service_principal_role_assignments (migration 020; permission definitions come from imported catalogs, not a separate table) |
| Sessions | sessions, refresh_families, refresh_credentials |
| Login selection | customer_selection_contexts: non-secret UUIDv7 context ID, ticket and browser-binding digests, exact verified User identity/connection, security epoch, WebAuthn-UV proof, bounded expiry and one-way consumption state |
| Machines | service_principals, machine_client_bindings |
| Messaging | inbox_events, audit_events, outbox_events |

The final physical schema is a phase-1 deliverable, not prescribed by this logical table list. The initial SQLite migration chooses `TEXT` opaque internal IDs, integer UTC epoch-millisecond timestamps, explicit customer/tenant columns, composite membership keys, and foreign keys rather than a generic polymorphic scope column. Treat the current identity/organization/membership schema as an incremental implementation, not a complete IAM schema or a settled cross-engine physical model.

Required constraints include:

- Unique canonical customer ID and unique `(CustomerId, TenantId)` within customer. Tenant slugs follow the approved normalized ASCII grammar and 1–63-character limit; equal slugs in different customers are valid.
- Unique exact external issuer/sub identity.
- Selection tickets and browser bindings persist only high-entropy credential digests. Selection contexts are one-use, browser-bound, expire after 1–5 minutes, and become terminal by confirmation or cancellation; a surrounding transaction rollback restores pending state.
- Tenant membership requires the same customer's customer membership and tenant reference.
- Session tenant associations cannot reference another customer.
- A machine principal has a stable ID and immutable customer reference. Its exact `(issuer, client_identifier)` binding is globally unique, directly references one principal, supports terminal retirement (retiring the principal, ADR-096, sets `is_active` to 0 and retires its active bindings, and nothing reactivates it), and permits at most two active client identities per principal. Principal/binding rows cannot be physically deleted; a retired binding cannot be reactivated.
- Scoped role assignments cannot point at a role owned by a different customer/tenant. Migration 020 enforces this declaratively: every role stores a canonical `scope_key` (`platform`, `customer:<id>` or `tenant:<customerId>:<tenantId>`) and each assignment carries a composite foreign key `(role_id, scope_key)` to it. A role has one effect (`allow` or `deny`) per exact PermissionId. A service-principal assignment also carries the principal's customer and may only reference customer/tenant roles of that customer. Role rows are retained (`ON DELETE RESTRICT`): a role is deleted only through the audited use case, and only once it holds no allow/deny entry and no assignment. Migration 021 adds the closed nullable `permission_id`, `principal_kind` and `principal_id` columns to `audit_events` for the role-management event family; the per-action shape is enforced by the application audit catalog, not by triggers.
- Unique refresh digest and single-use state/version checks.
- Unique selection-ticket digest; confirmation consumes the context in the same transaction as session/refresh/audit/outbox creation. Stale User epochs and duplicate confirmations cannot create sessions.
- Unique source/event ID for inbox deduplication.
- Audit/outbox event IDs and linkage with consistent transaction semantics.
- One-time local first-operator bootstrap completion persists independently of the current operator count: retries/restarts or later revocation cannot reopen bootstrap and regrant authority.

Where concurrency invariants exceed declarative constraints, use version checks/transactions and engine-specific locking rather than relying on an application pre-check alone.

**Initial membership application slices:** internal customer and tenant provisioners check active Users and customer projections; tenant membership additionally requires an active customer membership and active tenant projection. Success membership writes and audit/outbox evidence share one transaction; typed denials are audited after rollback. These services are not exposed and do not authenticate or authorize their caller. Operator authorization, the final audit event catalog, and the remaining management lifecycle are outstanding.

**Initial User identity application slice:** an internal create-only provisioner creates an active User and binds one exact, upstream-verified `(issuer, subject)` in the same audited transaction. It rejects duplicate User IDs and identities rather than merging or treating retries as idempotent. It does not verify the provider evidence or authorize its caller; public administration, authoritative Keycloak mapping and import idempotency remain outstanding. Audit factories receive no issuer/subject fields until the event catalog and redaction rules are approved.

**Initial session creation application slice:** a non-HTTP service accepts pre-resolved idle/absolute deadlines, samples creation time inside the transaction, revalidates active User/customer membership through the repository and commits the session with audit/outbox. Expired pre-resolved deadlines and ineligible memberships are denied; audit failure rolls back the row. The service requires verifier-produced evidence, checks its strict proof shape and exact external identity mapping, and stores the proof plus provider timestamp resolution. It does not independently verify the provider signature, validate OIDC state/nonce, authenticate/authorize its caller, select a customer or issue an access token. Refresh-family rotation and session-revocation idempotency remain separate use cases; generic revocation and authenticated single-session logout both close the session's refresh family in the same transaction as their respective audit/outbox event.

Persist session creation time, absolute expiry, idle/activity state, refresh expiries and the authentication connection/proof metadata needed for subsequent policy checks. Application-resolved customer duration values become typed deadlines; a restart must not recompute them from defaults and extend an existing session. Credential lifetimes are not authorization-cache TTLs. Automatic single-customer confirmation uses the same selection/session constraints as manual confirmation, including single consumption and version checks. **Initial persistence slice:** migration 003 and a transaction-scoped repository persist customer-bound sessions, captured User security epoch, resolved idle timeout/deadlines, revocation state and version. Migration 006 adds an optional one-to-one session authentication-evidence record with strict v1 proof fields and source timestamp precision; the internal session-creation service checks the exact verified issuer/subject mapping and writes this evidence atomically with the session. Creation still requires active User/customer/membership, and session creation/revocation must be audited in the same transaction; active refresh families now close with their session. A non-HTTP application service samples time inside the transaction and commits activity, but does not perform full membership/RBAC/proof-freshness/resource authorization. The composed ordinary non-HTTP callback/context/confirmation flow carries verified evidence into session creation and signs a customer JWT before the write transaction, returning credentials only after commit. A separate internal verifier checks the fixed RS256 contract and the application use case recross-checks current session/User/customer/membership state without recording activity; neither is wired to an HTTP guard. Controlled local signer/keyring rotation is available through a trusted manifest and explicit SIGHUP without changing persistent IAM state; public key publication and protected-request integration remain unimplemented.

Every authorized protected application call writes activity durably in a short local transaction, without coalescing. Automatic refresh, deny, introspection, unrelated probes and health/readiness do not count. Validate the current unexpired session and epoch before activity; concurrent updates are monotonic and cannot revive expired/revoked sessions or extend absolute expiry. The approved SQLite contract re-reads the session and current User epoch inside the write transaction; commit order defines whether activity or revocation/switch wins. `last_activity = max(previous, now)` and `idle_expiry = min(absolute_expiry, now + resolved_idle_timeout)`; one version-fenced write is attempted per authorized call. During write failure, reliably verifiable valid access may continue under the accepted exception, but the previous durable idle deadline remains authoritative: no RAM-only/non-durable extension. End-to-end authorization integration and measured race/load qualification remain outstanding; benchmarks must include one activity transaction per allowed protected call.

Refresh consumption/successor creation is atomic. Replay revokes only the affected refresh family and session, not all sessions of the User; authenticated logout revokes only the caller session/family; internal customer switching increments the User epoch and revokes all prior sessions/families while creating a new customer-bound session in the same transaction. Browser tabs coordinate one rotation in flight; this remains unimplemented. Lost refresh responses may require new OIDC login, without retry-idempotency/grace. Lost confirmation/switch responses recover through normal refresh only with a usable new cookie if received; otherwise new OIDC login, never old-ticket reconsumption or old-session revival. Logout, switch and refresh remain internal with no cookie transport or endpoint integration.

Persist trusted qualifying authentication metadata for the separate less-than-`PT5M` freshness requirement on the approved most-sensitive API classes: role/role-permission/assignment changes, admin removal including effective suspension/demotion, approved authentication connection/policy configuration and machine credential/client-binding registration/rotation/retirement. Enforce by effect across all endpoints; ordinary management mutations and reads do not gain this extra check. Updating JWT/refresh timestamps cannot update proof time. An isolated proof-persistence record now exists, but callback binding, reauthentication transactions, effect-time freshness enforcement and cache fencing remain outstanding.

Persist authoritative Keycloak human-account disablement observations and their session/epoch revocations with required status-mutation audit/outbox in one local transaction. Confirmed disabled identities remain blocked through provider outage; reenabled accounts cannot resurrect revoked sessions. Exact status/revision/cache/stale-result fencing and trusted issuer/sub mapping remain technical contracts, not guessed provider semantics. Periodic reads scan registered/active IAM human identities with limited status-read credentials; verified notifications are used only if Keycloak supports them and their authenticity is qualified. All provider network calls occur outside write transactions. Qualify the nominal five-minute provider-disablement-to-blocked-session budget end to end, including detection/persistence/cache delay; no outage or machine-client-disablement guarantee is implied. Implemented by `SynchronizeProviderAccountStatusService` (ADR-063): reads happen outside transactions, the suspension transaction re-checks that the User is still active at the read epoch and still bound to the same issuer/subject, and a failed fence writes nothing.

Permission rows reference BC-owned definitions, except IAM's own administrative definitions. V1 imports versioned JSON manifests through authorized platform operators, validating BC namespace/allowed scopes without IAM namespace/predefined-admin-permission overwrite or operator-capability grants. No remote publication/API integration or automatic roles/assignments. Persist explicit available-catalog/scope approval per customer; Customer IAM Admin delegates autonomously inside that own-customer perimeter, not from mere catalog existence. Initialize only approved operator/customer-admin roles, no implicit business templates.

Import reference validation and catalog/audit/outbox commit share a concurrency-safe local transaction. If removed permissions remain referenced by any role, reject the entire version, preserving existing state; no partial apply, silent disable or cascade. Operator removes affected references first through authorized/audited flow. The internal manifest shape, canonical JSON/SHA-256 fingerprint, monotonic version and exact-retry rules are frozen in [the contract](05-contracts.md#business-permission-manifest-import-and-customer-approval), with non-mutating preparation implemented. V1 trusts the authenticated/authorized IAM platform operator, not a signature or source claim; the four catalog audit actions and fixed revision/customer-scope metadata are approved and wired. Import and approval run as internal, non-HTTP use cases: an active platform operator with strictly fresh proof (re-checked at the effect point), atomic audit/outbox, recorded operator provenance and an approver distinct from the importer. An import that would remove a PermissionId still referenced by a customer scope approval, or move a catalog/resource binding, is rejected whole as `invalid-command`; role-reference fencing will reuse that check once roles are persisted. Per-customer catalog revocation is an internal, non-HTTP use case with the same operator/proof gate and atomic audit/outbox: it deletes the customer's availability approval together with its scope approvals, leaves the imported catalog and other customers untouched, and is refused whole (`role-references-remain`, no cascade) while any customer- or tenant-owned role of that customer still allows or denies one of the catalog's PermissionIds. Global catalog retirement remains open. Technical permission-effect mapping requires less-than-`PT5M` verified proof and required mutation audit for import/approval changes.

Last-active-platform-operator API removal/suspension/demotion checks and mutations share transactional concurrency control, including indirect User/binding/role effects. No approved exception; this protects IAM state, not usable Keycloak factors. IdP disablement may still lock out. Bootstrap completion never reopens for recovery; no local break-glass feature is approved. Last-customer-admin authorized-operator override remains unchanged.

Persist explicit operator-approved available catalogs/scopes per customer so Customer IAM Admin can delegate autonomously within that perimeter even when they do not personally hold the business permissions. Approval/delegation never implies User access; explicit self-assignment uses normal authorized/audited flow. Platform/other-customer delegation is forbidden. Versioned JSON import is approved, not open publication strategy; its internal schema/fingerprint/revision mechanics, full-set scope replacement, operator trust anchor, and catalog audit fields are frozen, while authorization/evidence wiring and catalog-revocation details remain open.

V1's `DefaultConfigAdapter` has no remote store and always returns the supplied default; IAM must not become the owner of the external configuration BC's data. Customer JWT/refresh/idle/absolute defaults are each `PT1H`, with existing per-key maxima `PT1H`/`P7D`/`PT24H`/`P7D` and an overall `PT720H` ceiling; the stricter per-key maximum applies. Session settings use elapsed-time units, not calendar years/months. Global operator contexts use the same profile/caps without a customer-port lookup. Preselection uses global default `PT5M`, minimum `PT1S`, maximum `PT5M`. Global audit retention separately retains [integer calendar units and UTC arithmetic](03-authentication-security.md#duration-units-calendar-arithmetic-and-bounds). Persist resolved absolute expiry at creation, never rebase it on refresh/activity/restart. A future configuration cache, outage policy or live update propagation is a separate adapter contract, not the organization outage policy.

Configuration namespaces are slugs, with IAM's own settings defaulting to `bc-iam`, and keys are `UPPER_SNAKE_CASE`. The Config BC owns generic customer-specific lookup, then common `customerId="*"` on absence, then the supplied `defaultValue` if absent again. Global infrastructure audit retention uses explicit `"*"` scope in `bc-audit`, not customer-specific lookup. IAM's future outbound adapter makes one call, not a duplicate fallback algorithm or local common-value store. `*` is accepted only at the configuration boundary: do not insert it as a customer projection, membership, role assignment or session customer, or relax domain CustomerId validation.

Audit retention is a single global infrastructure parameter shared by all BCs/customers, consumed through `getConfig("*", "bc-audit", "AUDIT_RETENTION", "P30D")`, with unchanged default `P30D`, minimum `P1D`, maximum `P1Y` and UTC calendar arithmetic. IAM applies it to customer, platform, unauthenticated and no-customer events without customer overrides or a separate no-customer startup policy. This supersedes the earlier per-customer retention model; event customer metadata and authorization filters remain unchanged. NATS audit-broker retention is independently global deployment `P7D`. Controlled technical cleanup preserves unpublished outbox and linked audit evidence beyond retention until required publication succeeds. Application append-only is selected, not WORM or protection from privileged SQLite file administrators. Future global-policy effects on existing events are not V1 integrations; see [audit retention](06-audit-outbox.md#retention-and-observability).

## V1 integrated fake Organization source

The Customer/Tenant BC is replaced in V1 by `FakeOrganizationAdapter` behind an application source port. No separate fake service, external Organization API or real BC is required to start IAM. The adapter supplies a deterministic predefined dataset; it is not a public Customer/Tenant administration API and does not make IAM the long-term owner of Organization data.

Approved initial values:

| CustomerId | Customer label | TenantId / slug | Tenant label | Status of customer and tenant |
| --- | --- | --- | --- | --- |
| `1000000001` | Customer Alpha | `paris` | Paris | `active` |
| `1000000001` | Customer Alpha | `lyon` | Lyon | `active` |
| `1000000002` | Customer Beta | `paris` | Paris | `active` |
| `1000000002` | Customer Beta | `marseille` | Marseille | `active` |

Separate controlled IAM authentication-policy configuration/seeding sets **verified phishing-resistant passkey required** for ordinary humans in both Alpha and Beta. This is not an Organization field or an automatic grant from `ConfigFakeOrganization`/directory existence. Connections and memberships still require explicit approval/provisioning; password/email OTP alone is insufficient for these defaults. Do not let restart seeding restore revoked approvals/grants. Other future policy profiles remain conceptual possibilities, not default V1 eligibility.

Customer source information contains `id` and `label`; Tenant information contains parent `customer_id`, `slug` (the canonical TenantId) and `label`. Keep statuses, source revision/epoch and consistency metadata even when display responses expose only IDs/labels. Apply [the approved identifier normalization](01-domain.md#identifier-normalization): raw 128 UTF-8 bytes before six-character ASCII frontier trim and ASCII lowercase. Labels preserve case, contain 1–255 Unicode code points (not bytes/UTF-16 units/graphemes), reject blank/whitespace-only values and controls, and render as text; exact Unicode whitespace/control sets remain technical. No broad label normalization, unique-key or authority semantics are approved.

Numeric ten-digit CustomerIds starting with `0` are reserved for system customers. Do not use them for the normal fake defaults or ordinary demo flows. UUIDs are not classified by that prefix. Preserve numeric leading zeros when parsing system references; the reservation is not permission to silently rewrite IDs, treat system customers as operators or invent a global selection/configuration customer.

All directory list operations, including fake source-port lists, honor [the approved pagination contract](05-contracts.md#numbered-page-list-contract): positive integer `page`, first/default `1`; integer `pageSize`, default `25`, accepted `10`–`100` inclusive, with invalid values rejected rather than clamped. Return `{items, pagination: {page, pageSize, totalItems, totalPages}}`. The two-customer default dataset fits in one page of requested size `25`; fewer than `10` returned items is valid. Positive out-of-range pages keep the requested page and actual totals with empty items (HTTP `200` at the API boundary); empty sets have both totals `0`.

Application queries filter by current IAM membership/authorization before counts and page selection. Use stable ordering with canonical ID tie-breakers and checked offset arithmetic. Read items and totals from one coherent current-state view per request, not independently changing reads; this does not create a snapshot shared across pages. Recheck permissions on every call; creation/deletion and permission changes may shift subsequent pages. Existence in the fake does not create a membership or approve an IdP connection.

Bootstrap the persisted projection from a versioned fake snapshot idempotently (**implemented, opt-in via `IAM_ORGANIZATION_FAKE_BOOTSTRAP=true`, ADR-076, now a watermark-checked resync, ADR-097**). A restart must not delete IAM state, recreate revoked grants, overwrite newer revisions/tombstones or reset valid sessions. Define fixture revision/import behavior in phase 0 and test it across restarts. No automatic User, membership, role assignment or provider approval is implied by these default records.

The event/snapshot simulator below remains a development/test harness for future integration semantics. The default fake profile has no live remote source, so it must not claim real Organization synchronization health or propagation latency. Use explicit fake-source status; qualify lifecycle/outage behavior with controlled test data, not an undocumented production mutation endpoint.

## Organization event ingestion

The real organization BC does not exist yet and is not a V1 dependency. Retain the event consumer/snapshot contract and simulator for qualification and future integration behind the source boundary; do not create the production BC inside this IAM task. The following ordering/reconciliation requirements apply to that integration path, not a demand for a live remote service in the default fake profile.

Required lifecycle information: customer created/status/label changed/deleted; tenant created/status/label changed/deleted; parent customer association; canonical ID and label; monotonically increasing source revision; event ID and source identity. A label update never renames the identifier or changes authorization by itself.

The canonical Customer/Tenant statuses are `active`, `suspended`, `deleted`. Only `active` can authorize after IAM checks, and a suspended/deleted parent customer blocks all child tenants. Validate event/snapshot status values; unknown values must not be interpreted as active. A deletion tombstone and entity/source revision still govern replay safety; deliberate recreation or identifier reuse is a separate unresolved source contract.

Source-side transactional outbox is an integration requirement for the future BC, not code to implement in IAM. Versioned events describe committed organization state.

Consumer processing:

1. Validate envelope, source authorization, schema, IDs, and revision.
2. Begin transaction; detect already processed event IDs.
3. Apply only revisions newer than the stored entity revision.
4. Preserve deletion tombstones so late events cannot resurrect old access.
5. Update projection/checkpoint and inbox atomically; any applied security-affecting status transition also commits required IAM mutation audit/outbox in this same local transaction. Display-label-only updates do not become audited security mutations by this decision.
6. Commit, invalidate dependent cache entries, then acknowledge the NATS message.

Cache correctness must not depend solely on a successful post-commit `delete`. Version fencing and bounded entry age handle crashes, failed invalidation, and late cache fills.

Unknown parent references are retried/quarantined or represented as unusable pending projections; they must never become an authorization grant. **Implemented (ADR-075):** a tenant event with an unprojected customer is held in a persisted quarantine (newest revision per tenant) and applied atomically when the customer is created. A stale event is acknowledged as an idempotent no-op, not applied over newer state. **The quarantine is bounded (ADR-097):** 1 000 held tenants per customer and 10 000 in total; a new tenant over a bound is rejected with the audited reason `quarantine-full`, a held tenant can still advance, and nothing is evicted. **Snapshot resync (ADR-097):** a complete snapshot carries the source's watermark and is applied as ordinary events; the per-source checkpoint (`organization_sync_checkpoints`) advances only after the last page, an older snapshot is refused, an unreadable source leaves the projection serving, and an entity absent from a snapshot is counted but never removed.

Tenant moves and slug renames are unsupported in V1: TenantId and parent attachment are immutable. The consumer/snapshot contract must reject or quarantine an attempted identity mutation instead of reparenting existing memberships/sessions. Do not interpret an unexpected rename/transfer as a safe delete-and-create migration. Future support would require a new approved contract across Organization, IAM and business BCs.

## Initial synchronization and reconciliation

An event consumer alone cannot initialize an IAM database safely.

V1 uses the versioned fake snapshot described above. The full watermark/replay procedure below is qualified with the simulator and must be frozen against the eventual real source before that integration is enabled.

Define a consistent source snapshot with a source epoch and replay watermarks/cursors. The snapshot must describe the exact coverage it represents. For partitioned streams, one timestamp is not a sufficient watermark.

Bootstrap/resync sequence:

1. Establish event replay coverage and obtain the source snapshot/watermark.
2. Import into staging or a controlled synchronization run.
3. Apply events newer than the snapshot without overwriting newer entity revisions.
4. Validate parent/child coverage and tombstones.
5. Atomically activate the reconciled projection or complete a version-safe incremental merge.
6. Record health/checkpoints and perform periodic reconciliation.

An empty projection is not authorization-ready. On an existing deployment, a failed resync must not replace a valid projection with an incomplete snapshot.

Use message versions/revisions for ordering, not `occurred_at` timestamps. Detect missing revision coverage and schema incompatibility; emit health/lag signals.

## RAM cache

This section describes the IAM process-local cache, separate from the optional BC authorization cache under R51. Use a bounded in-process TypeScript cache as an accelerator for persisted session/authorization material. The specific library remains to be selected. All entries have explicit TTL, dependency versions, and a maximum accepted age.

Cache keys include customer, tenant key, principal/session identity, action, and relevant version. Do not cache cross-customer answers using only UserId or a raw token key.

- Do not store/log raw JWTs as cache keys; use a digest when token identity is needed.
- Fence cache population with the version observed during loading so a late fill cannot restore a revoked epoch or removed role.
- Expiry, membership removal, tenant/customer suspension, role change, global switch, and machine binding retirement affect decision freshness.
- Restart clears RAM; recover state from SQLite rather than automatically losing all sessions or granting access without state.
- A local bounded authorization cache is optional per BC/use case, not a universal V1 requirement. Every BC API locally verifies the JWT; an invalid JWT is rejected without an IAM call, while a valid JWT proceeds to IAM for the role/right check. IAM validates current context/session expiry/revocation/epoch before activity. An optional authorization cache cannot bypass a required IAM rights check or authorize offline.

If a BC authorization cache is used, select TTL only after qualification of the shared end-to-end budget: Organization/projection, IAM RAM and that BC cache's age together must meet the nominal five-second objective, not five seconds per layer. A cache cannot trust BC-declared `allowed=true`; deny/unknown scope/current permission-version mismatch invalidates an entry. Cached negatives must recheck/report through IAM for required audit, without sampling processed denials. A proposed IAM-issued receipt/correlated trusted state bound to BC/principal credential/session/customer/action/exact target set/versions remains to freeze, not an approved protocol. Every allow still commits activity locally without coalescing; write-failure exception preserves old durable idle deadline, no RAM-only extension.

## Failure modes

| Failure | Behavior |
| --- | --- |
| NATS audit export unavailable | Continue local transactions while durable outbox capacity remains; retry and alert. |
| Organization source/consumer unavailable | Continue existing known projection by availability policy; unknown entities still deny; show stale/degraded synchronization state. |
| Keycloak unavailable/status synchronization failed | Continue existing valid reliably verifiable local sessions and normal committed IAM refresh within current RBAC/epochs/deadlines; no new login/reauthentication or proof extension, stale proof blocks sensitive effects. Confirmed disabled identities stay blocked. No per-business-call provider availability probe or five-minute outage guarantee. |
| Audit write fails but authoritative reads work | Block creations and required security mutations; roll back business changes if required audit/outbox cannot commit. Valid read-only authorization can continue; deny stays denied even when its audit cannot be persisted. |
| Authoritative reads fail | Never trust JWT signature alone. Only use a previously validated bounded-age cache entry if the approved policy permits it; otherwise return unavailable. |
| Cache unavailable/empty | Read authoritative storage; do not change permissions. |
| Disk near capacity | Alert before failure, preserve unpublished evidence, throttle where necessary; never silently delete pending audit/outbox rows. |

The audit-write exception does not authorize unlimited use of unknown or indefinitely stale IAM state. A storage-write failure prevents refresh, new sessions, global switch and other required durable mutations from reporting success. Ordinary successful refresh needs no separate audit event, but its state-changing rotation still requires a committed write. Allowed requests and activity updates are not separate required audit events.

Overload uses fast temporary technical rejection at bounded admission before authorization evaluation, not a fake allow or ordinary `allowed=false` decision. No silently sampled/dropped required healthy creation/security-mutation/processed-denial audit. Pre-evaluation capacity rejection is technical, not authorization denial; numeric limits/status mapping remain to qualify, with no V1 waiting-queue policy required.

## Future backend and cache support

SQLite is the only supported database in V1. After V1, PostgreSQL and SurrealDB remain future storage targets. Redis and Valkey remain future cache-engine support targets under R19; their use by any particular BC is optional and case-specific. Qualify PostgreSQL first, implement and qualify the future Redis/Valkey adapters, and qualify SurrealDB separately. No future engine is supported until it passes the applicable conformance suite.

Every storage adapter must pass the same invariant/transaction conformance suite, including audit atomicity, deny-after-rollback persistence, single-use refresh, last-admin concurrency, event revision handling, and global switch.

Every cache adapter must pass TTL, invalidation, version fencing, isolation, capacity, and outage tests. Distributed deployments also require durable invalidation/version rules; replacing RAM with Redis is not sufficient by itself.

Separate migrations and engine-specific SQL/locking are expected. Do not weaken invariants to fit a generic SQL abstraction. Validate SurrealDB SDK/server transactions and conditional writes in a proof before claiming compliance.

Migrating SQLite data to another engine needs canonical ID preservation, sessions/revocation state, audit/outbox/inbox handling, consistency checks, cutover and rollback, with backup/restore coordinated by Ops/Infra rather than implemented in IAM. Runtime configuration selection is not an automatic data migration.

Use one authoritative database at a time. Hybrid PostgreSQL/SurrealDB dual writing is out of scope.
