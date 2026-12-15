# Minimal IAM audit event catalog proposal

**Status: approved for the listed internal User/identity, membership, customer-session creation/revocation/logout/refresh-replay, and customer-switch slices only.** User logout has a dedicated event pair for revoking the current authenticated session, separate from generic internal revocation. The customer-switch extension adds fixed previous/target customer fields to its event. This does not approve the remaining V1 security-event catalog, public management APIs, a real NATS publisher, or NATS wire/ACL contracts.

## Scope

This proposal establishes a small, fixed-shape catalog for the internal User, membership, and customer-session slices already present in the application. It does not claim to freeze every V1 security event, the NATS wire format, subject ACLs, privacy review, or retention behavior.

Required security-mutation events outside these slices remain to be added before their implementations are enabled: roles and assignments (including role-attached `Deny` rules), membership/status changes, machine bindings, authentication configuration, catalog import/approval, Organization status application, and operator interventions.

## Initial event envelope

Keep a closed event shape rather than adding arbitrary metadata. The TypeScript event interface and SQLite audit row now support optional `coordinationId`, with a versioned migration; `sourceBc` remains a catalog-level requirement for a future authenticated gRPC boundary and is not accepted in application payloads.

| Field | Proposed rule |
| --- | --- |
| `eventId` | Opaque globally unique string; exact generator/encoding remains a technical choice. |
| `schemaVersion` | Integer `1` for this catalog version. |
| `occurredAtMs` | Non-negative integer UTC Unix milliseconds. |
| `action` | Required exact value from the table below; no free-form action. |
| `reasonCode` | Required exact value from the table below; no human-readable or free-form text. Successes use `completed`. |
| `origin` | Approved closed set for this catalog: `http`, `grpc`, `local-bootstrap`, `organization-consumer`, `internal`. Set from the actual trusted entry point, not from caller-controlled origin metadata. |
| `actor` | Omit when IAM has no authenticated actor. Otherwise include only a typed actor kind and its canonical IAM identifier; never synthesize an operator actor. |
| `subject` | Include only the affected IAM entity type and canonical identifier needed to identify the mutation. |
| `scope` | Include only the relevant concrete `customerId` and, when applicable, concrete `tenantId`; omit unrelated scope. |
| `correlationId` | Optional bounded opaque request/correlation identifier; never a token or arbitrary header value. |
| `coordinationId` | UUIDv7 shared by events belonging to one operation. An API controller reads the optional dedicated request header, validates and forwards the value to its Handler unchanged; if absent, it generates one through the UUIDv7 application port. At an inbound or outbound gRPC boundary, use gRPC metadata: forward an existing value unchanged; if absent, generate one through the port and propagate it through the Handler/call. Reuse it for all events and downstream calls in the same operation. It is correlation metadata only, never identity or authorization evidence. Local-only internal operations with no API/gRPC boundary may omit it. |
| `previousCustomerId`, `targetCustomerId` | Present only on `session.customer.switched`; both are required, distinct customer IDs. The target is also the event's customer scope. No session identifiers, credentials, or arbitrary metadata are allowed. |
| `sourceBc` | Optional authenticated source-BC identity for inter-BC calls, derived from the verified mTLS peer identity; never accept it from the caller's payload or header. Omit when no BC caller exists. |

`coordinationId` is distinct from `correlationId` (request-level correlation), OpenTelemetry `traceId`/trace context (telemetry), and event `causationId` (event-chain causality). `origin: grpc` identifies a transport, not the calling BC. The canonical `sourceBc` representation is the approved lowercase kebab-case BC slug resolved through the trusted certificate-to-BC mapping, and only after mTLS peer verification.

The audit row and outbox row remain in the same transaction as the successful creation/security mutation. A denial is appended after the attempted business transaction rolls back. Audit failure never changes a denial into an allow or a failed mutation into success. An idempotent retry that makes no state transition emits no duplicate success-mutation event.

## Initial approved actions and reasons

Action values use lowercase dot-separated identifiers. Reason values are finite machine codes, not diagnostic messages.

| Action | Result | Approved `reasonCode` values | Approved subject/scope |
| --- | --- | --- | --- |
| `user.identity.provisioned` | Successful create-only User and external-identity binding | `completed` | `user` / User ID; no issuer or subject |
| `user.identity.provision_denied` | Rejected User/identity provisioning | `user-id-already-exists`, `external-identity-already-bound`, `invalid-command` | Omit attempted User ID and external identity |
| `membership.customer.created` | Customer membership created | `completed` | `customer-membership` / User ID + Customer ID; customer scope |
| `membership.customer.creation_denied` | Customer membership creation rejected | `user-unavailable`, `customer-unavailable`, `membership-already-exists`, `invalid-command` | `customer-membership` / relevant User ID + Customer ID; customer scope |
| `membership.tenant.created` | Tenant membership created | `completed` | `tenant-membership` / User ID + Customer ID + Tenant ID; tenant scope |
| `membership.tenant.creation_denied` | Tenant membership creation rejected | `user-unavailable`, `customer-unavailable`, `customer-membership-unavailable`, `tenant-unavailable`, `tenant-membership-already-exists`, `invalid-command` | `tenant-membership` / relevant identifiers only; tenant scope only when concrete |
| `session.customer.created` | Customer-bound session created from pre-resolved deadlines | `completed` | `customer-session` / User ID; customer scope; no session credential |
| `session.customer.creation_denied` | Customer-bound session creation rejected | `resolved-session-deadline-expired`, `customer-session-creation-unavailable`, `invalid-command` | `customer-session` / User ID; customer scope; no session credential |
| `session.customer.revoked` | Active customer session transitioned to revoked | `completed` | `customer-session` / User ID; customer scope; do not include token or refresh material |
| `session.customer.revocation_denied` | Revocation request rejected, such as a missing session | `session-not-found`, `invalid-command` | Omit attempted session identifier and scope when unavailable; no duplicate event for `already-revoked` idempotent no-op |

The `invalid-command` reason is only for typed validation rejection after the command reaches IAM; it must not contain validation text or raw inputs. Pre-evaluation transport/admission failures are not fabricated authorization-denial events.

## Approved initial redaction rules

Never include passwords, passkeys, OTPs, recovery codes, OIDC tokens, refresh credentials, client secrets, callback parameters, raw request bodies, authorization headers, or arbitrary metadata. For User/identity provisioning, never include the external `issuer` or `subject` in this initial catalog. Do not include labels as authority evidence. Do not include IP addresses or user-agent strings until a separate privacy decision explicitly approves their purpose, retention, access controls, and redaction.

Do not silently convert an omitted field to an empty string or copy untrusted attempted values into actor/resource context. Each event factory must construct only the fields allowed for that exact action.

## Decisions required before adoption

1. The action/reason values, origin set, and redaction rules in the table are approved for the listed internal slices; do not extend that approval to other event families.
2. **Resolved:** the optional HTTP header and gRPC metadata key is `x-ffs2-coordination-id`; accept a single UUIDv7 value, preserve its spelling unchanged, reject malformed or duplicate values, and generate via the UUIDv7 port only when absent. The canonical `sourceBc` representation is the approved BC slug (`SlugSchema`) from a trusted certificate-to-BC mapping after mTLS verification; the mapping source and live mTLS configuration remain deployment/integration work, and caller-supplied values are never trusted.
3. Keep attempted User IDs, external identities, and missing-session identifiers out of denial audit unless a separate privacy decision approves them.
4. Add and review each remaining required security-mutation event family before enabling its application use case.

Production factories now map internal User/identity provisioning, customer/tenant membership, customer-session creation/revocation/logout, switch and refresh-replay outcomes to the approved action/reason/redaction rules. The authenticated logout service revokes only the caller's current session and family; the generic internal revocation service audits only its first transition and emits a redacted not-found denial; repeat generic revocations produce no duplicate event. Internal HTTP-header and gRPC-metadata helpers now resolve/propagate `coordinationId`; they are not yet wired to an HTTP business controller or a gRPC server, and do not authenticate or authorize callers. The audit rows remain local-only; NATS publication and its wire/ACL contracts remain blocked.
