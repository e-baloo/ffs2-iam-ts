# Audit and transactional outbox

Future repository path: `docs/06-audit-outbox.md`.
Scope: R14, R15, R32, R34, R36, R37, R40–R47, R49–R52, R54.

## Audit boundary

Audit every IAM-observed application/security creation, denial and required security mutation without sampling or aggregation while storage is healthy.

Included examples: internal User, membership, role, customer-selection context, session, or machine-principal creation; failed authentication observed by IAM; permission denial; wrong customer/tenant scope; refresh replay; inactive/revoked session.

IAM-observed denial of a sensitive administrative operation for missing/stale phishing-resistant proof is also a denial under this policy. A recent JWT or refresh is not new qualifying authentication. Successful allowed application requests are not separate audit events: every protected call IAM authorizes instead commits activity in a short local transaction, without coalescing, under the separate inactivity policy.

Excluded from this guarantee: identities/password failures handled entirely by external IdPs, business-only denials in other BCs, and traffic rejected before it reaches IAM, such as TLS/proxy drops. Those components need their own audit if an end-to-end audit requirement is added later.

This also applies to local accounts hosted by Logto: account creation, password/factor failures and recovery handled entirely there are not automatically exported by IAM's outbox. IAM still audits its observed callback/assurance denials and its User/membership/selection/session creations. No new IdP audit ingestion is implied by the local-account profile.

Semi-automatic provisioning calls existing IAM management APIs, so successful IAM User/membership creations require the same committed audit/outbox evidence as manual administration. Failed/partial imports must not be reported as fully provisioned. Automatically confirming the only eligible customer also preserves selection/session creation audit and single transactional ticket consumption; removing the selection screen does not remove audit or assurance checks.

V1 also requires security-mutation audit for:

- Role, role-permission and assignment changes/deletes, including grants, revocations, explicit self-assignment, and creation/modification/deletion of explicit `Deny` rules.
- Customer/tenant membership changes/deletes and security-affecting status changes, including User/admin suspension or demotion and applied Organization status transitions.
- Session/refresh-family revocations, logout and global customer switch.
- Authoritatively observed Keycloak human-account disablement and resulting durable IAM session/epoch revocation; observation/revocation/audit/outbox share one local transaction. Reenablement never revives revoked sessions, and later provider outage never unblocks a confirmed disabled identity.
- Machine credential/client-binding registration, rotation, retirement and other binding changes.
- Approved authentication connection and authentication-policy configuration.
- Operator-imported permission catalog changes and explicit per-customer available-catalog/scope approval changes; technical sensitive-permission-effect classification also applies recent verified proof, not a blanket all-writes rule.
- Operator interventions, including first-operator local bootstrap and controlled administration/recovery.

This scope is broader than the less-than-`PT5M` proof requirement, which applies only to the [approved most-sensitive API classes](03-authentication-security.md#recent-authentication-for-sensitive-administration). Changes to role-attached `Deny` rules require this proof as role-permission changes. A membership/status change can require mutation audit without requiring recent proof unless it actually removes/demotes/suspends an admin or otherwise enters those classes. Record IAM-observed local changes, not external IdP operations that IAM never observes.

**Machine-principal lifecycle detail (approved 2026-12-15):** initial principal and first binding creation commit together with `machine.principal.created` and `machine.binding.created`; a distinct overlap binding emits `machine.binding.created`; terminal retirement emits `machine.binding.retired`. The binding events include only a fixed `machinePrincipalId` link, never issuer/client-identifier values or credentials. Repeated retirement is an unaudited no-op. The internal use cases do not authenticate or authorize their caller and do not imply a provider integration or route.

Provider disablement detection is bounded to IAM human identities through periodic authoritative status reads and verified notifications only if Keycloak supports them, with network I/O outside transactions. The five-minute nominal detection/blocking target is unmeasured and suspended during provider/synchronization outage, not a lossless notification or five-second IdP promise. Do not claim every Keycloak administrative disable emits back-channel logout or silently extend human policy to machine clients. Ordinary valid local sessions/normal committed refresh remain available in provider outage within existing authorization/deadlines; outage does not generate qualifying proof.

Catalog import rejects the entire transaction if a removed permission remains role-referenced; no partial apply/disable/cascade or successful mutation receipt. Operator removes references first through normal authorized/audited flow. Per-customer catalog/scope approvals grant no User permissions automatically; manifest import cannot overwrite IAM administrative definitions or grant operator powers. Last-active-platform-operator API protection rejects removal/suspension/demotion with no approved exception, preserving normal denial audit; bootstrap does not reopen for recovery.

Do **not** audit any authorization decision, allow or deny, nor ordinary successful refresh, by this decision. IAM writes audit only for its own mutations (ADR-104): the calling BC owns the audit of the decisions it asks IAM for, and IAM's own administrative decisions are audited through the mutation they gate. Ordinary refresh rotation is not a separate audited creation/mutation here, but its durable state (including the idle-deadline advance) still must commit; refresh replay denial/resulting revocation and session creation remain audited. Display-label-only projection changes also do not become security-mutation audit events.

The integrated Customer/Tenant fake supplies source references and labels, not IAM User/membership grants; source fixture initialization does not replace normal creation audit for IAM-owned state. Public OpenAPI/Swagger access is documentation retrieval, not an automatic IAM security denial or business creation. A denied API request made through Swagger is still audited under the normal policy. Keep canonical identifiers in audit context; a mutable display label must not become the actor/resource identity.

Separate controlled IAM configuration/seeding establishes the initial Alpha/Beta ordinary-human passkey policies; `ConfigFakeOrganization` does not approve connections or memberships. Required IAM creation/policy-mutation and local first-operator bootstrap audit/outbox are persisted with the affected local state, not sent fire-and-forget. The bootstrap exception concerns initial authorization without an existing operator, not audit durability.

No unlimited-throughput promise is possible. The approved V1 overload policy is **fast explicit temporary technical rejection at bounded admission before authorization evaluation**, never fabricated allow or ordinary `allowed=false` success. Numeric limits/HTTP-gRPC status mapping require qualification; no waiting-queue policy is required. Pre-evaluation capacity rejection is a technical outcome, not an invented authorization deny. Once IAM processes a creation/security mutation/denial, do not silently drop/sample its required audit while healthy; a limiter is not audit durability.

BC-local bounded authorization caches are optional per BC/use case, not a universal V1 obligation. Each BC API verifies the JWT locally and rejects invalid tokens without an IAM call; valid protected requests proceed to IAM over gRPC for the rights check. An optional cache cannot bypass a required IAM check; cached negatives must recheck/report through IAM, with no sampling of processed denials. Every authorized protected call still persists activity without coalescing, distinct from audit. Trusted hit/receipt/RPC details remain technical proposals; no BC-declared `allowed=true` authority or autonomous offline access.

## Audit event fields

- Stable globally unique event ID and schema version.
- Timestamp, action, reason code, origin (`http`, `grpc`, organization adapter where applicable).
- Authenticated actor kind/ID when available; subject/resource type/ID.
- Customer and relevant tenant context, without exposing unrelated memberships.
- Request/correlation/trace metadata and trustworthy source service identity.

Treat unauthenticated inputs as untrusted. Cap metadata length/cardinality, avoid arbitrary headers, and omit or appropriately protect attempted identifiers and IP addresses under the agreed privacy policy.

Never persist raw passwords, OTPs, recovery codes, tokens, refresh credentials, client secrets, or secret-bearing callback parameters in audit payloads, logs, or outbox messages.

## Successful creation and required security mutation

Business changes, audit row, and outbox row share one local database transaction:

```text
validate -> write business state -> append audit -> append outbox -> commit -> respond
```

If any required write fails, roll back everything and do not return success. No in-memory fire-and-forget audit writer substitutes for this transaction.

Apply the same rule to changes/deletes, revocations/logout/switch, machine bindings, authentication policies/connections and operator interventions, not only creates. An applied security-affecting Organization status transition commits projection/inbox changes and its required audit/outbox together. Do not acknowledge the source message or API mutation as successful before commit. Idempotent retries must not duplicate business changes or recreate grants.

## Denial persistence

For a pure authorization denial, persist audit/outbox in a short transaction before reporting a durable audit receipt.

For a command that fails after beginning a business transaction, roll back the attempted changes, then persist the deny audit/outbox separately. Include the command correlation ID but never expose partially committed state.

The denial remains a denial if its audit write fails. An audit failure must never convert a denied request into an allowed request.

## Explicit outage exception

The user accepted continued valid accesses during audit-storage failure.

- Block creations (including selection contexts and customer-bound sessions), required security mutations, refresh, switches and other operations requiring durable state changes. Ordinary refresh has no separate required audit event, but is still state-changing and cannot succeed during write failure.
- Continue only authorization whose state can still be reliably verified; do not authorize unknown sessions solely from valid signatures.
- Return the actual deny for rejected accesses, without claiming a durable audit receipt if persistence failed.
- Raise high-severity out-of-band operational alerts and an audit-loss counter/state. Monitoring itself may fail; do not promise forensic reconstruction from it.
- Never silently discard or mark failed events as published.
- Do not claim that a RAM backlog survives crash or disk failure. Adding a second independent durable emergency spool would be a separate design decision.

This is an acknowledged exception to lossless audit, not an implementation of lossless audit during disk failure.

No protected call persists activity (ADR-104): the idle deadline moves only in the refresh rotation, bounded by the unchanged absolute deadline, inside the rotation's own version-fenced transaction. A failed rotation write leaves the previous durable deadline; there is no RAM-only/non-durable idle extension. Timing/linearization/version-fencing mechanics remain technical contracts, not an unverified concurrency guarantee.

## Outbox relay

Proposed row fields: event ID, payload/schema, created time, state, retry count, next attempt time, lease owner/expiry, published time, last safe error summary.

Production processing loop once the real destination adapter is approved:

1. Claim a bounded batch under a short database transaction.
2. Commit the claim; release database locks.
3. Publish each event to a persistent JetStream subject and await broker acknowledgement.
4. Mark published only after acknowledgement, with lease/version fencing.
5. Retry failed or expired leases with bounded backoff and jitter.

### MQ adapter and Anti-Corruption Layer

Audit-producing use cases append the internal, fixed-shape IAM `AuditEvent` and its outbox row; they do not depend on MQ clients, subjects, or transport DTOs. `OutboxRelayService` delivers a leased internal outbox record through `OutboxPublisherPort`. The future outbound MQ adapter implements that port and owns an explicit Anti-Corruption Layer (ACL): validate the stored internal event version, map only approved fields/actions into the separately versioned MQ audit message, select only approved subjects, publish, and translate a durable broker acknowledgement into the relay receipt.

Do not treat the SQLite `payloadJson` as the final MQ wire contract or pass it through blindly. The current `LocalLoggingOutboxPublisherAdapter` is only a development fake and logs the internal payload verbatim; it is not the ACL or a real MQ publisher. Do not put an MQ envelope, subject, SDK type, or transport-specific field in an application use case or domain entity. Preserve `eventId` for consumer idempotency and preserve approved correlation fields. A future `sourceBc` value may be mapped only when it was derived from a verified peer identity; the adapter must not trust a payload/header value as proof of the publisher's identity.

The Anti-Corruption Layer is separate from the broker's access-control list (also abbreviated ACL). The MQ ACL must independently restrict the publisher credential to the approved audit publish subject(s); neither a catalog approval nor the mapper implementation alone grants that broker permission. Freeze the internal event families, MQ envelope/version, field mapping, subject naming, publish permissions, acknowledgement semantics, and failure behavior before implementing or enabling the real publisher. Test the mapping and rejection of unsupported versions/actions using synthetic fixtures; do not connect to a real broker as part of this proposal.

A crash after broker acceptance but before the local published mark causes replay. Delivery is at-least-once, not exactly-once. Use the stable event ID for broker deduplication where available and durable consumer-side idempotence; broker deduplication windows alone are not a permanent exactly-once guarantee.

**Current local-only mode:** `LocalLoggingOutboxPublisherAdapter` logs the event payload for development and returns a `local-only` receipt. The relay deliberately does not mark the outbox row as published for that receipt; the lease expires and the durable SQLite evidence remains available for a later real publisher. The fake logs the current payload verbatim, so use synthetic data only. Do not bind it in production or treat process logs as durable export.

The relay must not hold a SQLite write transaction while waiting for NATS. Expired leases recover after process restart. Poison payloads enter an observable retained quarantine with an operator replay procedure, not a deletion path.

## NATS setup

NATS/JetStream is not part of the current IAM feature-development loop. First, every in-scope BC must define and produce its own versioned events through its local transactional outbox. IAM's internal audit envelope is not a substitute for the business-event contracts of the other BCs. Only after those BC event contracts and producers are complete should cross-BC NATS transport, subject mapping, broker ACLs, acknowledgement/retry behavior, and live qualification begin as a separate integration phase. Do not invent production subjects, payload schemas, or ACL rules. The NATS service remains available only through the optional `nats-integration` Compose profile; IAM does not connect to it, and the default local IAM path uses the logging fake.

- Durable streams and explicit publish acknowledgements.
- Separate organization input and audit output subjects/permissions.
- Global audit-broker retention `P7D` (seven days) in NATS deployment configuration, separate from SQLite audit retention; storage/capacity limits still need qualification. Do not resolve broker retention through a customer configuration port or invent a customer.
- Consumer acknowledgement only after committed application processing.
- No secrets in message subject names, headers, or payloads.

A single-node Compose broker is a small-deployment profile, not a high-availability guarantee. Broker acknowledgement plus local outbox cannot by itself guarantee survival of complete loss of all disks/backups.

## Retention and observability

Audit retention is **global infrastructure configuration**, not a functional customer policy. Its approved default remains distinct from broker deployment retention:

| Data | Retention default | Configuration boundary |
| --- | --- | --- |
| All IAM audit in SQLite, including customer, platform, unauthenticated and no-customer events | `P30D` — thirty days | Shared infrastructure value: `getConfig("*", "bc-audit", "AUDIT_RETENTION", "P30D")`, all BCs/customers, no customer override |
| NATS audit-broker data | `P7D` — seven days | Global broker deployment configuration, not customer configuration |

There is **one audit-retention value for all BCs and all customers**, without a customer override. The approved namespace is **`bc-audit`** and lookup scope is explicitly **`customerId="*"`**; `RETENTION` remains an illustrative `UPPER_SNAKE_CASE` key name. This supersedes the earlier customer-specific retention and separate no-customer startup policy. IAM's own settings continue to default to `bc-iam`, but audit retention does not. With a future real adapter, the Config BC reads the common value under `*`, or returns the supplied `defaultValue` if absent; IAM makes one call, without business-customer lookup or duplicated fallback. V1's `DefaultConfigAdapter` **always returns the supplied default**, without real configuration BC/network/common-value store. This is an infrastructure parameter consumed by technical maintenance, not an IAM business API, permission, role or customer-admin option. The configuration-only `*` marker is not an audited business customer: event customer metadata and authorization filters remain unchanged.

The global infrastructure parameter retains approved technical minimum **`P1D`** and maximum **`P1Y`**, with default **`P30D`**. Use [positive integer ISO 8601 units and UTC calendar arithmetic](03-authentication-security.md#duration-units-calendar-arithmetic-and-bounds), never fractions/subseconds or fixed 365-day years/30-day months. Years/months are calculated from a UTC reference instant with target-month last-day clamping. Reject malformed, zero, negative or out-of-bounds values rather than silently weakening retention. Exact mixed grammar, lexical bounds, reference-based comparison/overflow and cleanup age/transaction arithmetic remain technical contracts; approved units/calendar behavior/bounds are no longer open. Future global-policy-change effects on existing events must be decided before the real adapter is enabled, not as a V1 blocker or guessed retroactive purge.

Keep audit payload rows separate from transient publication status. IAM's existing controlled cleanup is technical storage maintenance consuming this infrastructure parameter, **not a customer business capability or backup implementation**. An event's age does not authorize deleting an unpublished outbox entry or its linked audit evidence: preserve both past retention until required publication succeeds, including retries/quarantine. Once publication is confirmed, cleanup must also satisfy the applicable retention window; it is not immediate deletion on acknowledgement. The current cleanup core resolves the one global `bc-audit` value once per invocation, applies UTC calendar elapsed-age comparison with millisecond preservation, selects only published rows, and deletes each published outbox/audit pair atomically in bounded batches. The service is DI-wired but no scheduler/cadence is selected, and the default adapter still returns `P30D` without a real Config BC.

Never delete unpublished events to solve disk pressure. Monitor pending count/bytes, oldest pending age, retry rate, quarantine count, write latency, disk usage, publication lag, and audit-loss state. **Initial local metrics implementation:** SQLite provides a payload-free snapshot of pending count/bytes, oldest pending age, retained retry-attempt count, quarantine count, published count, and average publication lag. A process-local audit-write metrics adapter tracks audited-transaction commits/rollbacks, latency and consecutive-failure degraded state. These values are available through internal typed ports only; they are not yet exported to a monitoring backend or high-severity out-of-band alert transport. Volatile counters reset on restart, the retry value is not a rate, and disk usage is not yet measured. This does not promise durable or forensic recovery of an accepted audit outage.

### Controlled append-only model

The selected model is **controlled append-only application audit storage**. Normal application paths append evidence rather than editing its payload; authorized retention maintenance may delete only eligible published evidence. This is explicitly **not WORM or independently tamper-proof storage**: an administrator with privileged SQLite file access can alter the data. Do not advertise independent tamper resistance, forensic completeness during accepted audit outages or regulatory compliance from this model. Privacy, anonymization, audit access controls and external regulatory constraints still need review; the choice between application append-only and WORM is no longer open.

### Ops/Infra handoff, not backup implementation

Approved operational targets are RPO **one hour**, RTO **four hours**, with backups **every thirty minutes**. They are unmeasured Ops/Infra objectives, not application-code defaults or a guarantee implied by the interval. Ops/Infra owns backup implementation, destination, backup retention and actual backup/restore tests. IAM delivers no backup scripts, schedulers, exports, destination/storage configuration, APIs or tools. Persistent SQLite, durability/graceful shutdown and recovery-safety documentation remain in scope, as do Compose/NATS deployment configuration and audit-retention cleanup. See [the recovery handoff](08-verification-operations.md#opsinfra-backup-and-recovery-handoff).
