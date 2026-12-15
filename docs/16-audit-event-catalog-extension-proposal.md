# IAM audit catalog extension proposal

**Status: mixed.** `session.refresh.replay_detected`, the two `iam.bootstrap.*` actions, `session.customer.logout` / `session.customer.logout_denied`, and `session.customer.switched` / `session.customer.switch_denied` are approved and have internal, non-HTTP implementation slices. The `authentication.customer_selection.*` family below was approved on 2026-12-14 after review of actor/origin, context correlation, empty eligibility and stale auto-confirmation behavior, and is registered in the runtime catalog with a redacted factory. Internal context-creation, list, cancellation and confirmation services now emit their approved events, including the initial empty-login denial. The customer-switch contract was approved on 2026-12-15 with a new-session/epoch model, fixed old/new customer fields, no per-session revoke events, and no-op behavior for the active customer. The logout contract was approved on 2026-12-15 for the current authenticated session only, with the dedicated event pair and no token/session identifiers. These implementations do not compose or expose an HTTP login/logout flow. Every other family in this document remains an unapproved proposal. Approval does not authorize public API exposure or real NATS publication; review every other family independently before coding it.

## Shared constraints

- Keep the event envelope closed. The fields below are candidates for explicit, typed additions; do not add arbitrary metadata or raw request/configuration objects.
- A successful mutation event is written atomically with the state transition. A typed denial is written only after the attempted business transaction rolls back. An idempotent no-op emits no duplicate success event.
- Candidate success events use `reasonCode: completed` unless a row explicitly identifies a security-detection outcome. Denial reasons are finite machine codes, never diagnostic text.
- Derive `actor` from verified authentication/authorization context. Do not accept actor, origin, role, or source-BC identity from request bodies. Use `sourceBc` only after a trusted peer identity has been verified and mapped to the approved BC slug.
- Prefer the narrowest concrete subject and customer/tenant scope. Omit attempted identifiers when the target was not resolved, unless a separate privacy decision approves them.
- Never record credentials, tokens, token hashes, passkeys, recovery/OTP values, client secrets, private keys, certificate contents/fingerprints, raw configuration values, full request bodies, labels as authority evidence, IP addresses, or user-agent strings.
- Exact state-transition rules, identifier formats, maximum lengths, privacy/access controls, retention, and any extra typed fields must be approved per family. A candidate field is not part of the current event schema.
- Event-family approval is separate from MQ transport approval. Use cases write the internal audit envelope/outbox; a future outbound MQ adapter must contain an Anti-Corruption Layer that maps validated internal events to an independently versioned MQ contract. Do not publish the internal `payloadJson` blindly, put MQ details in application/domain code, or enable a real publisher before subject and broker access-control rules are frozen.

## Candidate families

### 1. User and membership lifecycle

The initial catalog already covers User/identity provisioning and customer/tenant membership creation. These candidates cover later status and removal transitions only.

| Candidate action(s) | Candidate reasons | Subject and scope | Candidate explicit fields / redaction |
| --- | --- | --- | --- |
| `user.status_changed` / `user.status_change_denied` | Success: `completed`; denial: `user-not-found`, `invalid-status-transition`, `invalid-command` | `user` / User ID; no customer scope | Proposed `resultingStatus: active \| suspended \| deleted`; no provider identity or reason text. |
| `membership.customer.status_changed` / `membership.customer.status_change_denied` | Success: `completed`; denial: `membership-not-found`, `user-unavailable`, `customer-unavailable`, `invalid-status-transition`, `invalid-command` | `customer-membership` / User ID; customer scope | Proposed `resultingStatus: active \| suspended`; do not include labels or attempted values. |
| `membership.tenant.status_changed` / `membership.tenant.status_change_denied` | Success: `completed`; denial: `membership-not-found`, `user-unavailable`, `customer-unavailable`, `tenant-unavailable`, `invalid-status-transition`, `invalid-command` | `tenant-membership` / User ID; tenant scope | Proposed `resultingStatus: active \| suspended`; preserve the composite customer/tenant scope. |
| `membership.customer.deleted` / `membership.customer.deletion_denied`; `membership.tenant.deleted` / `membership.tenant.deletion_denied` | Success: `completed`; denial: `membership-not-found`, `invalid-command` | Corresponding membership subject / User ID; concrete scope only | Soft-delete versus hard-delete semantics and whether deletion is reversible must be settled first; never emit a second deletion event for an already-deleted no-op. |

Open decision: whether status suspension and deletion are separate state machines, and whether reactivation is permitted after suspension or deletion. Do not infer this from the event names.

### 2. Roles, assignments, and role-attached Deny rules

| Candidate action | Candidate reasons | Subject and scope | Candidate explicit fields / redaction |
| --- | --- | --- | --- |
| `authorization.role.created` / `authorization.role.creation_denied`; `authorization.role.deleted` / `authorization.role.deletion_denied` | Success: `completed`; denial: `role-already-exists`, `role-not-found`, `owner-scope-unavailable`, `invalid-command` | `role` / role ID; platform, customer, or tenant owner scope | No role label/description unless separately approved. Role ownership must be concrete and immutable in the event. |
| `authorization.role.permission_added` / `authorization.role.permission_removed`; `authorization.role.permission_change_denied` | Success: `completed`; denial: `role-not-found`, `permission-not-found`, `permission-already-assigned`, `permission-not-assigned`, `invalid-command` | `role-permission` / role ID; role-owner scope | Proposed required `permissionId`. The permission selector and wildcard semantics are explicitly outside this proposal and must follow the separate authorization decision. |
| `authorization.role.assignment_created` / `authorization.role.assignment_creation_denied`; `authorization.role.assignment_deleted` / `authorization.role.assignment_deletion_denied` | Success: `completed`; denial: `role-not-found`, `principal-unavailable`, `scope-unavailable`, `assignment-already-exists`, `assignment-not-found`, `invalid-command` | `role-assignment` / stable assignment ID; role-owner scope | Proposed required `roleId`, `principalKind: user \| machine-principal`, and `principalId`; no credential or machine secret. Whether assignment IDs exist is open. |
| `authorization.role.deny_created` / `authorization.role.deny_creation_denied`; `authorization.role.deny_deleted` / `authorization.role.deny_deletion_denied` | Success: `completed`; denial: `role-not-found`, `permission-not-found`, `deny-already-exists`, `deny-not-found`, `invalid-command` | `role-deny-rule` / stable rule ID; exact owning role scope | Proposed required `roleId` and `permissionId`. Do not encode wildcard behavior here or introduce it as a side effect of this audit proposal. |

Open decisions: whether to expose distinct create/update/delete actions for role metadata; whether assignments and Deny rules have durable identifiers; and which scopes and principal types are valid. A generic `authorization.role.changed` event is rejected as too ambiguous unless its fixed change-kind field is approved.

### 3. Customer-session lifecycle and refresh replay

| Candidate action | Candidate reasons | Subject and scope | Candidate explicit fields / redaction |
| --- | --- | --- | --- |
| **Approved:** `session.customer.logout` / `session.customer.logout_denied` | Success: `completed`; denial: `session-not-found`, `session-not-active`, `invalid-command` | `customer-session` / User ID; customer scope when known | Applies only to the authenticated current session and its refresh family. Use the User actor/subject and customer scope only when authentication resolved them; otherwise omit actor/subject/scope. No session ID or credential. A repeated logout that makes no new transition emits no duplicate success event. |
| **Approved:** `session.customer.switched` / `session.customer.switch_denied` | Success: `completed`; denial: `session-not-found`, `target-customer-unavailable`, `membership-unavailable`, `invalid-command` | `customer-session` / User ID; success scope is the target customer | Success carries fixed `previousCustomerId` and `targetCustomerId`; no session ID, refresh credential, or list of revoked sessions. Denials omit the unresolved/attempted target. A switch creates a new session, advances the User epoch and invalidates all prior User sessions/families atomically. Switching to the current customer is a no-op with no event; one switch event covers global invalidation, without per-session `session.customer.revoked` events. |
| **Approved:** `session.refresh.replay_detected` | Detection: `refresh-credential-reuse` | `user` / User ID and concrete customer scope when the stored digest resolves | Fixed system actor `{kind: system, id: iam}`. Do not include refresh token, digest, cookie, session ID, refresh-family ID, IP address, or user-agent. No separate successful-refresh event or additional `rotation_denied` action is approved. |

The already-approved `session.customer.revoked` event remains for the existing internal revocation service; the newly approved user-initiated logout uses its separate `session.customer.logout` event pair. Operator action, status change, or epoch invalidation would still alter the revocation contract and remain unapproved. Replay uses its separately approved detection action; it does not silently change either event contract or overload their `reasonCode` values.

Ordinary successful refresh is not proposed as a separate audit event. Refresh rotation still requires durable transactional state; the replay response, redaction, and audit-failure behavior are approved above.

**Approved refresh-replay contract:** emit `session.refresh.replay_detected` with `reasonCode: refresh-credential-reuse` on every recognized attempt to reuse a consumed credential. The fixed actor is `{kind: system, id: iam}`; use the affected User as subject and concrete customer scope only when the stored digest safely resolves. Never include the refresh value/digest, cookie, session ID, family ID, IP address, or user-agent. Revoke only the affected family and session, never other sessions of that User. Persist the event/outbox and revocation in one local transaction. If any required write fails, roll back, deny the attempt, do not accept or issue a refresh credential, and do not claim that revocation persisted. A best-effort console trace may contain only the event ID and finite codes; it is not durable audit evidence. Internal refresh now signs a replacement access token before consumption, but this approved replay event has no HTTP route, browser coordination, or complete lifecycle integration.

### 4. Machine-principal bindings

| Candidate action | Candidate reasons | Subject and scope | Candidate explicit fields / redaction |
| --- | --- | --- | --- |
| `machine.binding.created` / `machine.binding.creation_denied`; `machine.binding.deleted` / `machine.binding.deletion_denied` | Success: `completed`; denial: `machine-principal-unavailable`, `scope-unavailable`, `binding-already-exists`, `binding-not-found`, `invalid-command` | `machine-binding` / stable binding ID; concrete customer/tenant scope | Proposed required `machinePrincipalId`; define supported binding targets and deletion semantics first. Never include secret material, bearer credentials, private keys, or certificate contents/fingerprints. |

The initial SQLite schema models each ServicePrincipal as customer-bound and maps an exact issuer/client-identifier binding directly to one principal. It represents retirement as a terminal state; this does not approve an audit action or hard-delete behavior. Remaining audit decisions include whether principal creation needs a separate event from binding creation and how rotation/retirement maps to required mutation events. This candidate family remains unapproved.

### 5. Authentication configuration

| Candidate action | Candidate reasons | Subject and scope | Candidate explicit fields / redaction |
| --- | --- | --- | --- |
| `authentication.configuration_changed` / `authentication.configuration_change_denied` | Success: `completed`; denial: `configuration-not-found`, `configuration-unavailable`, `invalid-transition`, `invalid-command` | `authentication-configuration` / stable configuration ID; concrete owner scope | Proposed required `configurationKind` from a reviewed finite enum. Do not include old/new values, issuer URLs, discovery documents, client IDs/secrets, redirect URIs, passkey policy payloads, or arbitrary attribute names until each is explicitly reviewed. |

Open decisions: enumerate the configuration kinds, define safe stable identifiers, and decide whether changes to authentication policy require a second-person approval event. No generic `configuration.changed` event is approved.

### 6. Permission-catalog import and approval

| Candidate action | Candidate reasons | Subject and scope | Candidate explicit fields / redaction |
| --- | --- | --- | --- |
| `authorization.catalog.imported` / `authorization.catalog.import_denied` | Success: `completed`; denial: `revision-stale`, `schema-rejected`, `source-untrusted`, `invalid-command` | `permission-catalog` / stable catalog ID; platform or BC owner scope | Proposed `catalogRevision` with a separately frozen bounded format. Do not include the full imported document or infer trust from a payload `sourceBc`. |
| `authorization.catalog.approved` / `authorization.catalog.approval_denied` | Success: `completed`; denial: `catalog-not-found`, `revision-not-imported`, `approver-not-authorized`, `invalid-command` | `permission-catalog` / stable catalog ID; platform or BC owner scope | Proposed `catalogRevision` and, only if approved, a distinct authenticated approver actor. Importer and approver must not be conflated. |

Open decisions: authoritative source and signature/trust model, revision ordering, approval quorum, rollback, and whether importing and approving are separate transactions. This proposal does not authorize an Organization event consumer or real NATS integration.

### 7. Organization status application

| Candidate action | Candidate reasons | Subject and scope | Candidate explicit fields / redaction |
| --- | --- | --- | --- |
| `organization.customer.status_applied` / `organization.customer.status_application_rejected`; `organization.tenant.status_applied` / `organization.tenant.status_application_rejected` | Success: `completed`; rejection candidates: `revision-stale`, `parent-unavailable`, `relationship-invalid`, `schema-rejected` | `customer` or `tenant` / canonical ID; tenant events retain concrete customer scope | Proposed `resultingStatus: active \| suspended \| deleted` and non-negative `sourceRevision`. No labels or display data. |

This family must distinguish a received source event from an actually committed projection transition. Duplicate/idempotent delivery and stale revisions must not produce duplicate transition events. Derive source identity from the authenticated/trusted transport, never from event-body `sourceBc`. Freeze the Organization event schema, replay, tombstone, and source trust contracts first; this does not approve NATS or projection implementation.

### 8. Bootstrap and operator interventions

| Candidate action | Candidate reasons | Subject and scope | Candidate explicit fields / redaction |
| --- | --- | --- | --- |
| **Approved:** `iam.bootstrap.operator_created` / `iam.bootstrap.operator_creation_denied` | Success: `completed`; denial: `bootstrap-already-completed`, `bootstrap-prerequisite-unavailable`, `invalid-command` | `user` / User ID when resolved; platform scope | Fixed actor `{kind: system, id: iam-bootstrap}` and `origin: local-bootstrap`. Do not include bootstrap token, secret, identity-provider issuer/subject, or raw command. |
| **Approved:** `iam.bootstrap.operator_role_assigned` / `iam.bootstrap.operator_role_assignment_denied` | Success: `completed`; denial: `operator-not-found`, `role-not-found`, `assignment-already-exists`, `invalid-command` | `user` / User ID when resolved; platform scope | Same fixed bootstrap actor/origin. The approved bootstrap binding is represented by the User subject; do not include provider identifiers or credential material. |

**Approved bootstrap contract (2026-12-06):** the two events represent one atomic initial platform-operator binding. The immutable completion marker prevents replay from assigning the role again, including after the binding is revoked. Resolve the User only from verified provider evidence; require a fresh, user-verified WebAuthn proof for this privileged bootstrap. Success state and both success events commit together; typed denials are persisted only after rollback. Never audit the OIDC issuer/subject, password, passkey material, or other secrets. The implementation is internal and non-HTTP; this approval does not provide an OIDC callback, a bootstrap CLI, public API exposure, or NATS publication. For subsequent operator work, prefer the existing concrete business action with an authenticated `platform-operator` actor rather than a catch-all `operator.action`. Review each additional intervention separately.

### 9. Approved customer-selection authentication lifecycle

The contract requires an existing active User, a short-lived browser-bound selection context, current eligibility checks, and one atomic confirmation/session transition. The selection ticket and browser binding are bearer credentials: audit records must never contain either raw value or its digest.

| Approved action(s) | Approved reasons | Subject and scope | Approved fields / redaction |
| --- | --- | --- | --- |
| `authentication.customer_selection.context_created` / `authentication.customer_selection.context_creation_denied` | Success: `completed`; denial: `user-unavailable`, `security-epoch-changed`, `invalid-command` | Success: `customer-selection-context` / non-secret context ID; no customer scope. Denials omit the subject when no context exists. | A resolved User is the actor (`kind: user`, IAM User ID); if no User can be resolved, use fixed system actor `{kind: system, id: iam}` and omit the subject. Generate a separate UUIDv7 context ID; never use the ticket or browser-binding digest as an ID. |
| `authentication.customer_selection.list_denied` | `selection-context-unavailable` | No subject or customer scope; fixed system actor `{kind: system, id: iam}` | Collapse missing, expired, consumed, wrong-browser-binding and stale-epoch cases to one reason; do not log either supplied credential, its digest, or an attempted User/customer ID. A successful list, including a later empty list, remains an unaudited read. |
| `authentication.customer_selection.login_denied` | `no-eligible-customer` | `user` / resolved IAM User ID; no customer scope | Emit once when the initial post-OIDC login decision finds no eligible customer and creates no selection context/session. Do not emit it repeatedly for later empty-list reads. Omit counts, labels, connection ID, issuer and subject. |
| `authentication.customer_selection.context_cancelled` / `authentication.customer_selection.context_cancellation_denied` | Success: `completed`; denial: `selection-context-unavailable`, `invalid-command` | Success: `customer-selection-context` / context ID; no customer scope. Denials omit unavailable context IDs. | A resolved User is the actor; an unresolvable context uses the fixed system actor and no subject. Cancellation is a terminal context mutation. Do not include ticket/browser values or digests, proof data, or provider identity. |
| `authentication.customer_selection.confirmed` / `authentication.customer_selection.confirmation_denied` | Success: `completed`; denial: `selection-context-unavailable`, `customer-not-eligible`, `invalid-command` | Success: `customer-selection-context` / context ID and concrete customer scope. Denials omit unavailable/attempted customer IDs and unavailable context IDs. | A resolved User is the actor; an unresolvable context uses the fixed system actor and no subject. On success, emit this event together with the existing `session.customer.created` event in the same transaction, distinguishing one-use context consumption from session creation. A persistence/session-creation failure uses the existing `session.customer.creation_denied` contract rather than duplicating the failure here. |

**Approved actor/origin rule (2026-12-14):** use the exact resolved IAM User as actor after the verified OIDC identity has been linked to an active User, even before an IAM session exists. If no User can be resolved, use fixed system actor `{kind: system, id: iam}` and omit the subject. Derive `origin` from the trusted ingress, never from browser input: `http` for the HTTP callback and `internal` only for a trusted internal caller.

**Approved context correlation rule (2026-12-14):** persist a separate server-generated UUIDv7 `context_id` and use it as the audit subject for successful context creation, cancellation and confirmation. It is a non-secret identifier, not a credential. The ticket and browser-binding values remain independently random bearer credentials; persist only their digests and never put either value or digest in audit. Migration 011 adds the context ID; contexts created before that migration remain inaccessible and expire, requiring a fresh login.

**Approved empty-eligibility and in-progress selection rules (2026-12-14):** an initially empty eligible-customer set produces one `login_denied` event with `no-eligible-customer`, no customer scope, and no context/session. A later valid list read returning an empty page is not separately audited. If another customer becomes eligible after the current flow starts, do not interrupt the flow or return a refreshed choice list solely for that count change; continue only if the chosen customer's eligibility and security state still pass revalidation. The newly eligible customer can be offered next time. The count change itself creates no denial event; `selection-required` is not an audit reason.

**Approved transaction and failure rules:** context creation plus `context_created` and its outbox row commit together; return/set the opaque ticket only after commit. A creation denial is recorded after rolling back the attempted state change. Cancellation plus `context_cancelled` commit together. Confirmation plus terminal ticket consumption, customer session, refresh family, both success events and outbox rows commit together; credentials are returned only after commit. Confirmation denials are recorded after rollback. Required audit/outbox failure blocks the corresponding success and must not be hidden as a successful login. No selection event authorizes a public route or NATS publication.

## Approval checklist

Approve or reject each family separately. Approval must freeze:

1. Exact action names and success/denial/detection semantics.
2. Exact finite `reasonCode` sets and the state transitions that produce them.
3. Actor derivation, subject type/identifier, concrete scope, and any action-specific typed fields.
4. Redaction, privacy classification, retention/access requirements, and behavior when a target is unresolved.
5. Transaction boundary, idempotency, audit-write failure behavior, and whether denial is persisted after rollback.
6. Required migration/versioning and tests. The outbound MQ adapter/Anti-Corruption Layer mapping, MQ envelope version, subject selection, broker access-control list, acknowledgement/retry behavior, and source-identity contract require separate approval; approving an event family does not authorize real MQ/NATS publication.

The runtime catalog includes the approved customer-selection family alongside the initial approved actions documented in [the initial catalog proposal](15-audit-event-catalog-proposal.md), `session.refresh.replay_detected`, and the bootstrap actions above. The internal non-HTTP context-creation/list/cancellation/confirmation services use the relevant registered events. This does not authorize public routes or a NATS publisher.
