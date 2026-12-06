# IAM audit catalog extension proposal

**Status: unapproved proposal.** This document proposes candidate contracts for security-event families outside the approved initial User/identity, membership creation, and customer-session slices. Nothing in this document authorizes implementation, database migration, API exposure, or publication to real NATS. Review and approve each family independently before coding it.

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
| `session.customer.logout` / `session.customer.logout_denied` | Success: `completed`; denial: `session-not-found`, `session-not-active`, `invalid-command` | `customer-session` / User ID; customer scope when known | No session ID or credential. A repeated logout that makes no new transition emits no duplicate success event. |
| `session.customer.switched` / `session.customer.switch_denied` | Success: `completed`; denial: `session-not-found`, `target-customer-unavailable`, `membership-unavailable`, `invalid-command` | `customer-session` / User ID; target customer scope only after resolution | Proposed fixed `previousCustomerId` and `targetCustomerId`; no session ID or attempted target when unavailable. Confirm whether switching mutates a session or creates a new one. |
| `session.refresh.replay_detected`; optional `session.refresh.rotation_denied` | Detection: `refresh-credential-reuse`; denial candidates: `refresh-family-revoked`, `refresh-state-invalid`, `invalid-command` | `user` / User ID and customer scope only when safely resolved; otherwise omit subject/scope | No refresh token, token hash, cookie, refresh-family identifier, or submitted credential. Define which response is returned without creating an account/session enumeration oracle. |

The already-approved `session.customer.revoked` event covers the first transition in the existing internal service. Candidate causes such as user logout, operator action, status change, epoch invalidation, or replay response would alter that contract. Decide whether to add one fixed enumerated `revocationCause` field or to define separately named actions; do not silently change the approved event or overload `reasonCode` before review.

Ordinary successful refresh is not proposed as a separate audit event. Refresh rotation still requires durable transactional state, and replay detection requires its own approved response, redaction, and audit-failure behavior.

**Recommended first family for review — refresh replay (not approved):** emit `session.refresh.replay_detected` with `reasonCode: refresh-credential-reuse` when a previously consumed credential is presented again. If the stored digest resolves safely, use the affected User as subject and its concrete customer as scope; otherwise omit unresolved context. Do not include the refresh value, its digest, cookie, session ID, refresh-family ID, IP address, or user-agent. The proposed state effect is revocation of only the affected refresh family and its session, never every session of the User. The detection event and that state change should share one local transaction and outbox write; a failed write must never mint/accept a refresh credential. **Approval is still needed on the audit-outage edge:** atomic rollback also leaves the family/session unrevoked. The request remains denied, but the system cannot claim that the replay-driven revocation committed; define the degraded-mode effect on the existing session and subsequent protected calls before implementation. Also confirm the safe system-actor representation, whether each replay attempt is separately recorded, and the denial response that avoids credential/account enumeration.

### 4. Machine-principal bindings

| Candidate action | Candidate reasons | Subject and scope | Candidate explicit fields / redaction |
| --- | --- | --- | --- |
| `machine.binding.created` / `machine.binding.creation_denied`; `machine.binding.deleted` / `machine.binding.deletion_denied` | Success: `completed`; denial: `machine-principal-unavailable`, `scope-unavailable`, `binding-already-exists`, `binding-not-found`, `invalid-command` | `machine-binding` / stable binding ID; concrete customer/tenant scope | Proposed required `machinePrincipalId`; define supported binding targets and deletion semantics first. Never include secret material, bearer credentials, private keys, or certificate contents/fingerprints. |

Open decisions: whether machine principals can be platform-scoped, whether bindings are direct or inherited, and how credential rotation relates to a binding mutation.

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
| `iam.bootstrap.operator_created` / `iam.bootstrap.operator_creation_denied` | Success: `completed`; denial: `bootstrap-already-completed`, `bootstrap-prerequisite-unavailable`, `invalid-command` | `user` / created User ID; platform scope | Actor is the trusted bootstrap system identity, not a caller-supplied operator. Do not include bootstrap token, secret, identity-provider subject, or raw command. |
| `iam.bootstrap.operator_role_assigned` / `iam.bootstrap.operator_role_assignment_denied` | Success: `completed`; denial: `operator-not-found`, `role-not-found`, `assignment-already-exists`, `invalid-command` | `role-assignment` / stable assignment ID; platform scope | Proposed required `operatorUserId` and `roleId`; only a narrowly pre-approved platform role may be assignable. Never synthesize the actor or claim that bootstrap is authenticated user activity. |

For subsequent operator work, prefer the existing concrete business action with an authenticated `platform-operator` actor rather than a catch-all `operator.action`. Enumerate any intervention that cannot be represented by a specific domain action before proposing an additional event. Define bootstrap one-time semantics, operator identity proof, rollback/recovery, and audit-outage behavior before implementation.

## Approval checklist

Approve or reject each family separately. Approval must freeze:

1. Exact action names and success/denial/detection semantics.
2. Exact finite `reasonCode` sets and the state transitions that produce them.
3. Actor derivation, subject type/identifier, concrete scope, and any action-specific typed fields.
4. Redaction, privacy classification, retention/access requirements, and behavior when a target is unresolved.
5. Transaction boundary, idempotency, audit-write failure behavior, and whether denial is persisted after rollback.
6. Required migration/versioning and tests. The outbound MQ adapter/Anti-Corruption Layer mapping, MQ envelope version, subject selection, broker access-control list, acknowledgement/retry behavior, and source-identity contract require separate approval; approving an event family does not authorize real MQ/NATS publication.

Until these decisions are approved, the production catalog remains limited to the existing approved actions documented in [the initial catalog proposal](15-audit-event-catalog-proposal.md).
