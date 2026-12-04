# Delivery roadmap and executable backlog

Future repository path: `docs/07-roadmap.md`.

## Planning rules

Deliver vertical slices with acceptance tests. Do not implement all storage adapters before proving one complete SQLite flow.

No reliable calendar estimate exists yet: team allocation, NestJS experience, operational targets, and provider sandbox access are unknown. Size tasks after the early transaction/OIDC spikes rather than copying the PDF's performance estimates into a schedule.

Implementation has not started in this repository; it currently contains documentation and root setup/legal files only. See [implementation status](12-implementation-status.md). The backlog below is the delivery baseline; no application slice, pnpm workspace, or transaction spike is delivered.

## Phase 0 — Contracts and risk reduction

Implementation update: [the configuration/duration contract](13-configuration-duration-contract.md) now fixes the exact five keys, local typed port/default adapter and ordered integer UTC duration behavior. Historical “freeze keys/grammar” tasks below are partially satisfied, not grounds to declare Phase 0 complete; session timing/fencing and real Config BC general namespace/transport remain open.

- P0.1: approve the ADRs and failure policies in the decision register.
- P0.2: encode approved raw 128-UTF-8-byte limits before trim, six ASCII frontier whitespace characters and ASCII lowercase in shared fixtures, applying exactly-ten-digit/UUID CustomerId and unchanged customer-scoped ASCII TenantId grammar/1–63 limit. Reject unexpected Unicode whitespace through the valid grammar. TenantId/parent attachment remain immutable; states are `active`, `suspended`, `deleted` with parent blocking.
- P0.3: prototype SQLite unit-of-work atomicity for business + audit + outbox, including a rolled-back command followed by durable deny.
- P0.4: validate Rauthy OIDC login, application JWT algorithm support, client_credentials, and dual-credential or dual-client rotation.
- P0.5: preserve the multi-approved-connection model and document Entra/Google as future provider adapters/reference architecture. Their real integration and sandbox qualification do not gate V1; only Rauthy is integrated and actually tested.
- P0.6: freeze minimal HTTP/gRPC/event contracts and the versioned fake source initialization boundary; qualify organization snapshot/revision semantics with fixtures. The eventual real-source transport contract is not a live V1 dependency.
- P0.7: encode [approved integer duration units, UTC calendar arithmetic and bounds](03-authentication-security.md#duration-units-calendar-arithmetic-and-bounds), including same customer/global-operator four-key `PT1H` profile/caps and global audit infrastructure parameter `P30D`/`P1D`–`P1Y`. Freeze mixed-week grammar/order/lexical bounds/reference comparison/overflow without fixed 365/30-day substitutions. Every authorized protected call commits activity in a short local transaction without coalescing; freeze timing/linearization/version fencing and test no RAM-only idle extension during write failure. All IAM audit uses the same global `bc-audit` infrastructure policy, including no-customer events; NATS deployment retention `P7D` remains independent. Append-only is selected, not WORM. Define workload/resources. Ops RPO one hour/RTO four hours/thirty-minute backups are unmeasured handoff targets, not IAM backup implementation. Prove Rauthy evidence/recovery for fixed administrative floor/recent-proof classes; bootstrap remains local.
- P0.8: freeze approved provider/directory routing and selection-cookie transport for global default `PT5M`, minimum `PT1S`, maximum `PT5M`, with atomic single-consumption and automatic one-customer confirmation. Lost confirmation/switch responses use normal refresh only if a usable new cookie was received, otherwise new OIDC login; no old-ticket reconsumption, revoked-epoch reuse or recovery credential. Browser refresh coordination is strict one rotation in flight; implement the browser mechanism and server family/session-only replay revocation, without retry-idempotency/grace.
- P0.9: resolve the critical [v0.38.0 source proof gate](03-authentication-security.md#known-rauthy-source-evidence-and-release-gate): native account-derived `amr` and mutable `auth_time` are not direct fresh-ceremony proof. v0.38.0 is a research candidate, not a pin/runtime qualification. Qualify standard passkey-only/UV/renewed-ceremony/context binding live first. Only if insufficient, prepare the conditionally accepted minimal targeted Rauthy correction emitting signed actual factor/UV/time proof, with targeted tests/maintenance plan; no provider change delivered now or weak/static/JWT/callback-time fallback. Factors remain in Rauthy; preserve all assurance/freshness floors and freeze skew/proof/recovery contracts.
- P0.10: freeze the existing configuration port types and exact key names for session durations and the audit-retention infrastructure parameter (default `P30D`). Approved namespaces are `bc-iam` for IAM-specific settings/customer session durations and `bc-audit` for audit retention. Audit retention is one global infrastructure/technical value shared by all BCs and all customers, without any customer-specific override, explicitly confirmed by the user in response to a clarification question. It is not a business/functional requirement or customer management feature; do not add an IAM management API, permission, role or customer UI for it. IAM resolves all its SQLite audit retention through `getConfig("*", "bc-audit", key, "P30D")` for existing technical maintenance. `RETENTION` is an illustrative `UPPER_SNAKE_CASE` key, not an approved exact name. Namespaces are slugs; freeze their general grammar/length against the Config BC contract, not the already approved namespaces. Do not change DTO fields or apply business-ID lowercasing to keys.
  Configuration scope accepts a concrete CustomerId or common-value `"*"`, without widening domain CustomerId/session/RBAC or inventing a customer. Config BC owns requested-customer → `*` → supplied `defaultValue` resolution on absence; explicit `*` directly reads the common value or supplied default. IAM makes one call, no duplicate fallback. V1 always returns the supplied default, including for `*`, without real BC/network/common-value store. Prior customer-specific audit retention and separate no-customer startup retention are **superseded**. Global operator duration/ticket startup settings remain unchanged; NATS retention stays independent global deployment `P7D`. Leave the real configuration BC/adapter and its error/cache/update or global policy-change effects on existing events outside V1; those future details are not V1 blockers. Customer-specific audit overrides are not planned.
- P0.11: prove the Rauthy administrative-ID-to-OIDC-subject mapping and define the semi-automatic provisioning tool's least-privilege credentials, IAM API calls, import idempotency and partial-failure retry behavior. Account creation/password setup stay in Rauthy administration.
- P0.12: encode operator-imported versioned JSON business catalogs, BC namespace/allowed-scope validation and explicit available-catalog/scope approval per customer. Freeze manifest DTO/version/hash/import retry/names/scope-change policy, not approved import/approval strategy. Reject entire import if removed permissions remain role-referenced; authorized/audited reference removal first, no partial apply/disable/cascade/auto-grants or remote publication/API integration. Protect IAM namespace/predefined administrative permissions/operator powers. Customer IAM Admin autonomously delegates inside approved own-customer perimeter, including permissions not personally held. Map import/approval changes technically to sensitive permission effects with recent verified proof and mutation audit, not all writes. Preserve existing sensitive classes and only operator/customer-admin predefined roles.
- P0.13: freeze Customer/Tenant DTO mapping and encode approved 1–255-Unicode-code-point labels with preserved display case, blank/whitespace-only/control rejection and no broad normalization; freeze exact Unicode sets, not already-approved bounds. Preserve fake dataset/system-prefix decisions; define fake snapshot versions/import and idempotent initialization.
- P0.14: encode the approved list contract in shared DTOs/fixtures: positive integer `page` (first/default `1`), integer `page_size` (default `25`, accepted `10`–`100` inclusive; reject invalid values, never clamp), exact `{items, pagination: {page, page_size, total_items, total_pages}}` envelope, short-page acceptance, HTTP `200`/empty items/actual totals for positive out-of-range pages and both totals `0` for empty sets. Define per-collection stable ordering with ID tie-breakers and checked offsets, coherent current-state items/totals without a cross-page snapshot, permission rechecks on every call and whole-set eligibility counts. Freeze the still-open public OpenAPI/Swagger routes, schema version and safe examples.
- P0.15: freeze local bootstrap command/access controls, authoritative Rauthy issuer/sub/passkey evidence and durable one-time completion/retry contract; no public bootstrap API, shared/default secret or startup/rerun regrant. Specify separate controlled initial passkey-policy configuration/seeding for Alpha/Beta without directory-derived approvals/memberships. Freeze required security-mutation audit action/metadata contracts alongside create/deny; ordinary allow/activity/successful refresh are not separately audited.
- P0.16: freeze mandatory V1 inter-BC gRPC mTLS certificate-to-BC trust binding and explicit method/action allowlist representation. Ops/Infra supplies production certificates/trust material; no IAM CA automation. Forwarded User credentials and customer business-machine client_credentials remain distinct. Qualify the TypeScript client, untrusted/missing/wrong-BC certificates and unauthorized methods/actions.
- P0.17: freeze transaction/concurrency checks rejecting API removal/suspension/demotion of the last active platform operator, including indirect effects, with no approved exception. Separate active IAM binding from usable Rauthy factor evidence; provider lockout/recovery remains unresolved, bootstrap never reopens and no break-glass feature is approved. Preserve last-customer-admin operator override.
- P0.18: freeze local bounded BC cache TTL/trusted hit binding/receipt/schema/RPC mechanics while retaining IAM mTLS calls for every protected request, current-context validation and every-allow durable activity. BC-declared allow/offline bypass is forbidden; negative hits must retain processed-denial audit. Qualify the single end-to-end five-second projection/IAM RAM/BC cache budget. Freeze fast pre-evaluation temporary technical admission rejection/status mapping; numeric limits need benchmarks, not a V1 waiting queue.
- P0.19: freeze and qualify Rauthy human-account authoritative status API/scopes, verified actually supported notifications, bounded registered/active identity scans/cadence and trusted issuer/sub/status-revision/fencing. Nominal end-to-end blocking target is five minutes while IAM/provider are healthy, distinct from IAM five seconds; no outage/machine-disablement guarantee. Provider outage keeps valid verifiable local sessions/normal durable refresh within current RBAC/epochs/deadlines, not new login/reauthentication or proof extension. Confirmed disablement remains blocked and reenablement never revives old sessions. Same HTTPS origin for SPA/IAM behind reverse proxy is approved; freeze routes/synthetic examples without requiring same-origin Rauthy.

Exit: no unresolved critical identity/transaction/rotation contract, shared ID fixtures exist, and requirements have a measurable test definition.

The approved V1 sizing targets are up to 1,000 provisioned IAM Users across all customers, 50 simultaneously active human users, 10 customers and 50 tenants per customer. User concurrency is not concurrent request count or request throughput. Request rates, activity distribution and deployment CPU/RAM/storage remain unspecified; these targets do not establish measured performance or validate SQLite capacity. They are qualification targets, not automatically enforced provisioning quotas.

## Phase 1 — TypeScript/NestJS foundation, domain, and SQLite

Depends on phase 0.

- P1.1: initialize the pnpm workspace and TypeScript/NestJS application with strict compiler configuration; use Vite for the application build, Vitest for tests, and a separate TypeScript type-check in CI. Qualify Node/server output, runtime dependencies, and NestJS decorator/`emitDecoratorMetadata` handling in both build and test transforms. Verify the initial Node.js `26`/pnpm `12` pins in `mise.toml` for support and compatibility; change them if qualification requires it. Establish the reproducible Linux-container workflow, then select and pin compatible NestJS, Vite, Vitest, Zod v4, and build-image versions.
- P1.2: implement approved composite tenant identity/ASCII grammar/length and organization states, membership rules, independent scoped RBAC and multi-tenant all-or-nothing rules. Preserve immutable tenant identity/parent attachment.
- P1.3: implement initial SQLite schema creation and versioned upgrades, migration history/checksum validation, and transaction-scoped persistence using explicit SQL and mappings without an ORM.
- P1.4: implement minimal account/membership/session use cases with test-only identity fixtures.
- P1.5: implement the in-process cache with capacity/age/version rules.
- P1.6: add domain property tests, schema creation/upgrade/failure-recovery tests, and storage constraint/concurrency tests.
- P1.7: add `CustomerConfigPort` with configuration-specific concrete/`"*"` scope, slug namespaces (`bc-iam` for IAM-specific settings/customer session durations; `bc-audit` for the global audit-retention infrastructure parameter) and uppercase key types, and `DefaultConfigAdapter`, always returning the supplied string default, including for `*`, without overrides/common-value store/remote BC or duplicated Config BC fallback; implement typed integer ISO 8601/calendar validation and approved caps for the four customer `PT1H` keys. Keep `*` out of domain CustomerId/session/RBAC. Add the same global operator profile/caps and global `PT5M` ticket with `PT1S`–`PT5M` bounds from global startup settings, without customer lookup. Persist absolute deadlines at creation.

Exit: domain tests need no infrastructure; versioned migrations create an empty database and upgrade existing data; schema incompatibility or migration failure blocks readiness; SQLite rejects cross-customer relationships; test fixtures cannot authenticate in production configuration.

## Phase 2 — Audit/outbox vertical slice

Depends on phase 1.

- P2.1: implement create/deny/security-mutation event types and redaction: role/membership changes/deletes, status changes, revocations/logout/switch, machine bindings, authentication configuration and operator interventions.
- P2.2: persist creation and every required security-mutation audit/outbox in the same local business transaction; failures block success. Do not add separate audit for every allow/activity update/ordinary successful refresh; refresh rotation still requires durable writes.
- P2.3: implement deny persistence after command rollback.
- P2.4: implement leased batch relay, JetStream publication acknowledgement, retries, quarantine, and restart recovery.
- P2.5: expose audit/export/degraded-state metrics and test the accepted audit-write outage behavior.
- P2.6: consume the typed audit-retention infrastructure parameter through the existing logical configuration port using one `getConfig("*", "bc-audit", key, "P30D")` call for all IAM SQLite audit: customer-scoped, platform, unauthenticated and no-customer events. Apply the single value shared by all BCs/all customers with no customer override; keep default `P30D`, inclusive minimum `P1D`, maximum `P1Y` and UTC calendar arithmetic as technical validation rules, not customer functional choices. Audit event customer scopes/data filters remain unchanged. Cleanup only eligible published evidence; preserve unpublished outbox/linked audit/quarantined evidence until publication, past retention and under disk pressure. Test calendar/reference/overflow boundaries, always-default adapter behavior including `*`, and identical global lookup routing for every event scope without real configuration integration. This is existing IAM technical audit maintenance, not a management feature, backup automation or a transfer of cleanup ownership to Ops.

Exit: no creation or required security-mutation success without committed audit/outbox; broker outage preserves pending evidence; crash-after-publication produces safe duplicates; a failed audit never turns deny into allow. Valid read-only authorization may continue under the accepted audit-outage exception; normal refresh remains blocked by storage-write failure despite having no separate audit event.

Infrastructure retention qualification confirms the single global `bc-audit` lookup/default `P30D` for every IAM audit scope, unchanged customer data filters, controlled cleanup and unpublished-evidence preservation. Application append-only controls do not promise protection from a privileged SQLite file administrator.

## Phase 3 — Integrated fake and Organization projection

Depends on phases 1–2 and the source contract from phase 0.

- P3.1: implement the application Customer/Tenant source port and integrated `FakeOrganizationAdapter` with the approved `1000000001` / Customer Alpha (Paris, Lyon) and `1000000002` / Customer Beta (Paris, Marseille) dataset, identifiers/labels/statuses and numbered-page directory methods. No separate service or implicit IAM grants.
- P3.2: implement consumer/inbox/projection transactions and explicit acknowledgements.
- P3.3: implement stale-revision rejection, tombstones, missing-parent handling, replay and schema rejection; reject/quarantine tenant rename/transfer attempts under the V1 immutability contract.
- P3.4: implement consistent snapshot/bootstrap and reconciliation.
- P3.5: integrate `active`/`suspended`/`deleted` with authorization cache dependencies and synchronization health; blocked customers block all child tenants.
- P3.6: retain a development/test event/snapshot simulator for revision/order/outage qualification; distinguish this harness from the integrated fake used at V1 runtime. Test idempotent fake initialization without overwriting newer state or tombstones.

Exit: V1 starts with the approved fake dataset without a real Organization connection; identifiers/labels and numbered pages are correct; default records grant no memberships or permissions. Simulator tests cover bootstrap/event races, duplicates/out-of-order events, lifecycle and outage behavior; unknown entities deny and coverage is explicitly labeled simulated.

The real organization BC, its source outbox and its remote snapshot API are future external integration dependencies, not V1 deliverables or required runtime services. The application port/fake/projection boundary remains replaceable without domain changes.

## Phase 4 — Human authentication and session lifecycle

Depends on phases 1–3.

- P4.1: implement multiple approved Rauthy connections per customer, connection selection and secure callback state/PKCE/nonce handling, distinct from working-customer selection. Keep Entra/Google adapters deferred.
- P4.2: resolve administratively provisioned issuer/sub identities; reject unknown/unapproved identities without account fusion.
- P4.3: issue opaque post-OIDC selection tickets, list compatible customers with numbered paging and identifiers/labels, and automatically confirm only when exactly one is eligible across the entire filtered set, not one page; use the same protected atomic consumption/session/audit/outbox use case as manual selection. Resolve validated customer duration settings before the transaction and emit JWT/refresh only afterward.
- P4.4: implement rotating refresh cookie, strict one-in-flight browser cross-tab coordination, server single-consumption and replay revocation of only the affected family/session. Test lost-response/new-OIDC-login behavior; no retry-idempotency/grace window. Implement logout.
- P4.5: implement global customer switch with atomic User epoch/version, revoking all prior User contexts. For lost confirmation/switch responses, use normal refresh only with a usable new cookie if received, otherwise new OIDC login; never reconsume old tickets or reuse revoked sessions/epochs.
- P4.6: implement the explicit local one-time, idempotent first-operator command after Rauthy account/passkey creation and authoritative issuer/sub verification, with atomic binding/completion/audit/outbox and no existing-operator prerequisite, public bootstrap API, shared/default secret or startup/rerun regrant. Implement normal operator context and mandatory phishing-resistant operator/customer-admin authentication and safe recovery separately, without weakening customer-bound user-session invariants.
- P4.7: test selection expiry/cancellation, replay/concurrent confirmation, access removal after listing, wrong provider policy and rejection of the selection ticket by all business/management APIs.
- P4.8: configure Rauthy local accounts and separately seed/configure verified phishing-resistant passkey requirements for ordinary humans in both Alpha/Beta; test passkey eligibility and rejection of password-only/email-OTP/ambiguous or weaker SSO proof. Directory data never autoapproves connections/memberships. Document IdP account/password/factor lifecycle separately from IAM; other future policies remain conceptual and email OTP capability is not removed. Do not handle passwords/OTP in IAM.
- P4.9: persist request-bound activity on every authorized protected call in a short local transaction, without coalescing. Exclude refresh/deny/introspection/probes/health; validate current unexpired session/epoch first, update monotonically and preserve absolute expiry. During write failure, reliably verifiable valid access may continue but old durable idle deadlines remain authoritative, with no RAM-only extension. Test the frozen timing/linearization/version-fencing contract and restart behavior.
- P4.10: implement less-than-`PT5M` proof freshness only for the approved most-sensitive API classes, by effect across endpoints; implement bound Rauthy reauthentication/proof updates and authorization rechecks. Test stale/missing/ambiguous evidence, boundary age and indirect admin/role/connection/binding mutations; reject JWT/refresh timestamps as proof substitutes. Other management writes need valid strong session/RBAC without this extra check, and reads do not need it.
- P4.11: implement the qualified human-account disablement detection worker/verified supported notifications with least-privilege provider reads outside transactions. Atomically persist confirmed status/session-epoch revocation/audit/outbox; fence stale observations, keep disabled identities blocked through outage and never revive revoked sessions on reenablement. Test valid-session/normal-refresh availability under provider outage within all deadlines/RBAC/epochs, no live provider availability probe per business call and unavailable login/reauthentication/stale-proof sensitive effects. Qualify the unmeasured five-minute nominal end-to-end target separately from IAM five seconds; no machine-client protocol is added.

Exit: real Rauthy passkey login works for ordinary humans under both initial customers' defaults; password/email OTP alone cannot qualify; operators/admins cannot authenticate administratively without phishing-resistant proof. Local first-operator bootstrap is one-time/idempotent, audited and never restored from startup configuration. Incompatible policy cannot be bypassed by selection, switch or refresh; wrong issuer/audience/nonce/replayed callback fails; multiple Rauthy connections do not fuse identities; a single eligible customer is confirmed automatically using the same protected atomic flow; selection is single-consumption and grants no business access; deadlines survive rotation/restart; global switch invalidates prior sessions; neither selection nor refresh revives an old epoch. Real Entra/Google integration is not a V1 gate.

## Phase 5 — Scoped administration and authorization APIs

Depends on phase 4.

- P5.1: implement operator provisioning of multiple approved Rauthy customer connections, explicit Alpha/Beta ordinary-human passkey policies and first administrator, without weakening the mandatory administrative floor or granting from directory existence. Authentication connection/policy configuration uses recent proof and required atomic mutation audit.
- P5.2: implement customer-scoped identity/membership and tenant-membership management.
- P5.3: implement authorized-operator versioned JSON manifest import and explicit per-customer catalog/scope approvals, validated namespace/scopes and IAM-namespace/operator-power protection. No automatic remote integration/roles/assignments/grants. Reject whole import if removed permissions remain role-referenced; authorized/audited reference removal first. Use recent proof/transactional mutation audit under technical permission-effect mapping. Implement scoped roles/assignments and autonomous admin delegation of permissions not personally held only within approved own-customer perimeter; initialize only reviewed operator/customer-admin roles, explicit audited self-assignment without implicit business access.
- P5.4: enforce last-customer-admin concurrency protection and unchanged authorized-operator override. Also reject removal/suspension/demotion of the last active platform operator transactionally, including indirect effects, with no approved exception. Do not implement break-glass or reopen bootstrap for recovery.
- P5.5: expose safe self queries and required management endpoints, applying the approved pagination envelope/defaults/bounds to every resource collection, including memberships and roles; provide authorized identifier/label display and idempotency for mutations. Counts/order are scope-filtered and coherent with items per request; recheck permissions on every call without a cross-page snapshot. No unrestricted directory is returned.
- P5.6: implement mandatory per-BC mTLS gRPC introspection/check/check-batch and the frozen BC-cache-validation contract, with current-context validation on every protected call including hits and every-allow durable activity. No BC-declared-allow/offline bypass, negative-hit audit bypass or independent five-second TTL per layer. Enforce certificate identity/method-action allowlists, deadlines and fast temporary pre-evaluation overload rejection without fake authorization outcomes. Production certs belong to Ops/Infra, not an IAM CA.
- P5.7: deliver the controlled semi-automatic provisioning tool: read authoritative identity from Rauthy after manual account creation and call existing IAM scoped management APIs; test import retries, partial failure and credential separation. Do not automate Rauthy account creation or handle passwords/OTP.
- P5.8: generate and serve public OpenAPI plus Swagger UI for the HTTP APIs; document paging/security/errors, use synthetic examples and verify that interactive calls retain API authentication/RBAC/CSRF and sensitive-operation freshness checks. Do not add a gRPC HTTP gateway or production management UI.

Exit: each customer supports its own Customer IAM Admin role and multiple admins; admins may delegate authorized own-customer business permissions not personally held, but cannot enumerate global Users, grant platform/other-customer rights or gain implicit tenant-business access. Explicit self-assignment uses the normal checked/audited flow. Every target in a multi-tenant check is enforced; approved most-sensitive classes require verified phishing-resistant proof aged less than `PT5M`, including indirect effects, while ordinary writes/reads do not require that extra check. Required security mutations commit audit/outbox atomically. All resource lists are paginated/authorized before counts; public Swagger/OpenAPI exposes no live state or security bypass.

## Phase 6 — Machines and TypeScript interoperability

Depends on phases 4–5 and the machine rotation spike.

- P6.1: implement customer-bound service principals and approved machine issuer/client bindings.
- P6.2: validate Rauthy client_credentials tokens without pretending client IDs are end-user subjects; other real provider adapters remain future work.
- P6.3: support exactly two active rotation bindings and safe retirement, with recent qualifying proof for registration/rotation/retirement and required binding mutation audit/outbox in the local transaction.
- P6.4: generate TypeScript gRPC clients, OpenAPI artifacts from Zod v4 schemas, event validators, and shared ID tests.
- P6.5: build a small TypeScript business client with mandatory per-BC mTLS, local bounded BC authorization cache and IAM calls on every protected request including hits, method/action allowlist tests, trusted scope derivation and resource filtering. Receipt/TTL/RPC implementation follows the frozen technical contract, not an invented protocol.
- P6.6: add contract regeneration and breaking-change checks in CI.

Exit: both rotation credentials work during overlap, the retired binding stops working, no machine changes customer through request data, and the TypeScript client interoperates with the selected NestJS gRPC transport.

## Phase 7 — V1 release qualification

Depends on phases 0–6.

- P7.1: produce production-like Linux Compose configuration with persistent volumes, separated credentials, global NATS audit retention `P7D` and approved one-HTTPS-origin SPA/IAM reverse-proxy routing. Rauthy need not share that origin; no actual hostname was supplied, use synthetic examples and Ops/Infra production proxy certificates. Preserve Origin/CSRF/cookies/token-memory/Swagger security. No backup implementation/destination/storage configuration is included.
- P7.2: deliver lifecycle/readiness/graceful-shutdown, key/certificate rotation and recovery-safety runbooks, including an Ops/Infra handoff for RPO one hour, RTO four hours and thirty-minute backups. Backups are implemented entirely by Ops/Infra; do not deliver backup scripts, schedulers, exports, storage configuration, APIs or tools. Document safe restore coordination and session/revocation reconciliation; end-to-end qualification uses actual Ops backup/restore tests, not an IAM backup feature.
- P7.3: run the isolation, transaction, race, and outage matrix.
- P7.4: measure gRPC allowed/denied paths, JWT/refresh/login, projection lag, and audit/outbox throughput with recorded hardware.
- P7.5: verify nominal commit-to-last-allow revocation objective and disclose outage exceptions.
- P7.6: review security/privacy, unresolved operational choices and actual Rauthy test coverage; label Entra/Google as future unimplemented adapters, not missing V1 integration gates.
- P7.7: qualify the default fake profile without an Organization service, public Swagger/OpenAPI accessibility and the approved pagination contract across default/boundary/rejected-size/short/empty/out-of-range/overflow cases. Test coherent items/totals under current-state changes, permission rechecks and whole-set selection using injected multi-page fixtures; preserve the Alpha/Beta defaults. Disclose that live Organization integration has not been measured.
- P7.8: qualify the single global `bc-audit` infrastructure policy/default `P30D` through IAM's explicit `*` lookup for all audit scopes, no customer overrides or separate no-customer startup policy, independent NATS audit `P7D` deployment settings and technical retention cleanup/pending-evidence protection. Coordinate with Ops/Infra for actual backup/restore qualification and record measured RPO/RTO separately from the approved targets. No backup automation is implemented in IAM, and future global retention-policy effects on existing events do not gate V1.

Exit: critical IAM tests pass, resource limits are based on measurements and accepted degraded policies are visible to operators. Production recovery qualification additionally requires actual Ops/Infra backup/restore evidence and safe IAM-state reconciliation; do not claim the approved RPO/RTO targets have been achieved without it. Backup destination/backup retention remain Ops decisions, not missing application implementation requirements or blockers to starting IAM development.

## Phase 8 — Mandatory future storage/cache profiles

After a stable V1:

1. P8.1: PostgreSQL persistence, engine-specific migrations/locking, full storage conformance suite.
2. P8.2: shared RESP cache adapter tested separately on Redis and Valkey.
3. P8.3: multi-instance epoch/invalidation, workers, service security, and failure qualification.
4. P8.4: SurrealDB transaction/conditional-write spike, adapter, migrations, full conformance suite; report blockers rather than weakening guarantees.
5. P8.5: SQLite-to-target migration/cutover/rollback procedure and test execution.

Exit: every advertised engine meets the same domain and audit invariants. Configuration options alone do not count as implemented support.

## Phase 9 — Contract repository extraction

After contract/package boundaries have stabilized:

- Move Protobuf, Zod v4 schemas, generated artifacts, fixtures, and compatibility CI to a dedicated repository.
- Publish immutable contract/client versions.
- Update TypeScript consumers to pin released versions.
- Verify the extraction does not introduce a transport breaking change or shared domain dependency.

## Definition of done for each slice

- Requirements and acceptance cases are identified.
- Domain/application are not coupled to transport or driver types.
- Error, denial audit, retry, transaction, concurrency, and cancellation behavior are tested.
- Secrets are absent from logs/fixtures and contracts are regenerated.
- Configuration and operator documentation match the implemented behavior.
- No unsupported backend or untested security guarantee is advertised.
