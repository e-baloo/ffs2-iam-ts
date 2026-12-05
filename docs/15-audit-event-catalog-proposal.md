# Minimal IAM audit event catalog proposal

**Status: proposal only — not approved for production use.** Action names, reason codes, origin values, the inter-BC traceability tag, and the redaction rules below require review before application factories, public mutations, or the real NATS publisher use them.

## Scope

This proposal establishes a small, fixed-shape catalog for the internal User, membership, and customer-session slices already present in the application. It does not claim to freeze every V1 security event, the NATS wire format, subject ACLs, privacy review, or retention behavior.

Required security-mutation events outside these slices remain to be added before their implementations are enabled: roles and assignments (including role-attached `Deny` rules), membership/status changes, refresh replay, logout/switch/revocation variants, machine bindings, authentication configuration, catalog import/approval, Organization status application, and operator/bootstrap interventions.

## Proposed event envelope

Keep a closed, schema-validated event shape rather than adding arbitrary metadata. The proposed `coordinationId` below is a new fixed field for the future catalog; this proposal does not change the current TypeScript event interface or SQLite schema.

| Field | Proposed rule |
| --- | --- |
| `eventId` | Opaque globally unique string; exact generator/encoding remains a technical choice. |
| `schemaVersion` | Integer `1` for this catalog version. |
| `occurredAtMs` | Non-negative integer UTC Unix milliseconds. |
| `action` | Required exact value from the table below; no free-form action. |
| `reasonCode` | Required exact value from the table below; no human-readable or free-form text. Successes use `completed`. |
| `origin` | Proposed closed set: `http`, `grpc`, `local-bootstrap`, `organization-consumer`, `internal`. Set from the actual trusted entry point, not from caller-controlled origin metadata. |
| `actor` | Omit when IAM has no authenticated actor. Otherwise include only a typed actor kind and its canonical IAM identifier; never synthesize an operator actor. |
| `subject` | Include only the affected IAM entity type and canonical identifier needed to identify the mutation. |
| `scope` | Include only the relevant concrete `customerId` and, when applicable, concrete `tenantId`; omit unrelated scope. |
| `correlationId` | Optional bounded opaque request/correlation identifier; never a token or arbitrary header value. |
| `coordinationId` | **New requirement:** UUIDv7 shared by events belonging to one operation coordinated across BCs. An API controller validates and forwards the supplied value to its Handler unchanged. At an inbound or outbound gRPC boundary, forward an existing value unchanged; if absent, generate one UUIDv7 there and propagate it through the Handler/call. Reuse it for all events and downstream calls in the same operation. It is correlation metadata only, never identity or authorization evidence. Omit when a local-only operation has no coordination ID. The API source/requiredness and gRPC carrier (metadata or request field) remain technical contract items. |

`coordinationId` is proposed as distinct from `correlationId` (request-level correlation), OpenTelemetry `traceId`/trace context (telemetry), and event `causationId` (event-chain causality). `origin: grpc` identifies a transport, not the calling BC. The existing audit requirements also call for trustworthy source-service identity; its fixed field and binding to the verified mTLS identity still need an explicit contract and are not introduced by this tag alone.

The audit row and outbox row remain in the same transaction as the successful creation/security mutation. A denial is appended after the attempted business transaction rolls back. Audit failure never changes a denial into an allow or a failed mutation into success. An idempotent retry that makes no state transition emits no duplicate success-mutation event.

## Proposed initial actions and reasons

Action values use lowercase dot-separated identifiers. Reason values are finite machine codes, not diagnostic messages.

| Action | Result | Proposed `reasonCode` values | Proposed subject/scope |
| --- | --- | --- | --- |
| `user.identity.provisioned` | Successful create-only User and external-identity binding | `completed` | `user` / User ID; no issuer or subject |
| `user.identity.provision_denied` | Rejected User/identity provisioning | `user-id-already-exists`, `external-identity-already-bound`, `invalid-command` | `user` / attempted User ID only if approved for audit; otherwise omit |
| `membership.customer.created` | Customer membership created | `completed` | `customer-membership` / User ID + Customer ID; customer scope |
| `membership.customer.creation_denied` | Customer membership creation rejected | `user-unavailable`, `customer-unavailable`, `membership-already-exists`, `invalid-command` | `customer-membership` / relevant User ID + Customer ID; customer scope |
| `membership.tenant.created` | Tenant membership created | `completed` | `tenant-membership` / User ID + Customer ID + Tenant ID; tenant scope |
| `membership.tenant.creation_denied` | Tenant membership creation rejected | `user-unavailable`, `customer-unavailable`, `customer-membership-unavailable`, `tenant-unavailable`, `tenant-membership-already-exists`, `invalid-command` | `tenant-membership` / relevant identifiers only; tenant scope only when concrete |
| `session.customer.created` | Customer-bound session created from pre-resolved deadlines | `completed` | `customer-session` / User ID; customer scope; no session credential |
| `session.customer.creation_denied` | Customer-bound session creation rejected | `resolved-session-deadline-expired`, `customer-session-creation-unavailable`, `invalid-command` | `customer-session` / User ID; customer scope; no session credential |
| `session.customer.revoked` | Active customer session transitioned to revoked | `completed` | `customer-session` / User ID; customer scope; do not include token or refresh material |
| `session.customer.revocation_denied` | Revocation request rejected, such as a missing session | `session-not-found`, `invalid-command` | Include only identifiers the privacy policy approves; no duplicate event for `already-revoked` idempotent no-op |

The `invalid-command` reason is proposed only for typed validation rejection after the command reaches IAM; it must not contain validation text or raw inputs. Pre-evaluation transport/admission failures are not fabricated authorization-denial events.

## Redaction and privacy proposal

Never include passwords, passkeys, OTPs, recovery codes, OIDC tokens, refresh credentials, client secrets, callback parameters, raw request bodies, authorization headers, or arbitrary metadata. For User/identity provisioning, never include the external `issuer` or `subject` in this initial catalog. Do not include labels as authority evidence. Do not include IP addresses or user-agent strings until a separate privacy decision explicitly approves their purpose, retention, access controls, and redaction.

Do not silently convert an omitted field to an empty string or copy untrusted attempted values into actor/resource context. Each event factory must construct only the fields allowed for that exact action.

## Decisions required before adoption

1. Approve or revise the action and reason-code strings, including whether the proposed `invalid-command` reason is acceptable.
2. Approve the proposed `origin` values and canonical actor/subject identifier handling.
3. Freeze where an API obtains the UUIDv7 `coordinationId` and whether it is mandatory there, the gRPC carrier, and which authenticated cross-BC operations require it; separately define how source-service identity is recorded from trusted mTLS identity. Generation at a gRPC boundary when no ID exists and unchanged propagation once present are the proposed rules above.
4. Decide whether attempted User IDs and missing-session request identifiers may appear in denial audit, or whether those fields must be omitted.
5. Approve this initial-slice catalog as a deliberately incomplete foundation, with each remaining security-mutation family added and reviewed before its application use case is enabled.

Until these points are approved, the existing test-only synthetic event factories remain test fixtures and are not the production catalog.
