# Machine provider and token-boundary decisions

Status: **Accepted.** Decision updates confirmed 2026-12-16.

This document is the canonical local record for ADR-048, ADR-049, and ADR-051. The [decision register](../09-decisions-open-questions.md#accepted-architecture-decisions) indexes these ADRs; [AGENTS.md](../../AGENTS.md) points coding agents here before changing machine authentication or token behavior.

## ADR-048

**Keycloak as the initial provider behind IAM-owned contracts.**

### Decision

- Keycloak is the initial provider for human OIDC and the initial upstream authenticator for machine-client credentials.
- IAM owns its application contracts. Human OIDC remains redirect-based: the browser may visit the selected provider, IAM validates provider evidence, and IAM issues its application tokens. A provider change that changes `(issuer, sub)` requires an explicit identity migration; email-based linking is not implied.
- Machine clients call only the IAM token boundary. Keycloak is an upstream implementation behind a replaceable provider adapter, not the Batch-facing token issuer.
- IAM remains authoritative for internal identities/bindings, customer memberships, machine principals, sessions, authorization, scoped RBAC, and business permissions.

### Consequences and gates

Keycloak-specific human proof mapping and the machine credential-validation adapter must be qualified independently. The isolated Keycloak POC is not production evidence. Normal human login and the end-to-end machine token flow remain implementation/release gates; internal machine-token components do not qualify provider integration or public routes. Provider replacement must not change the Batch-facing machine-token contract, but safe provider configuration and identity/binding migration are still required; no zero-downtime or automatic identity-linking guarantee is made. See the [Keycloak adoption record](../19-keycloak-provider-adoption.md) for provider-specific evidence and current qualification status.

## ADR-049

**Exact audience and PermissionId scope ceiling.**

### Decision

- Each machine access token is for exactly one consuming business BC, identified by that BC's exact resource audience. No wildcard, shared multi-BC audience, or generic IAM audience is used.
- Token scopes are exact, approved PermissionIds for that receiving BC and act only as an upper bound on operations; they never grant authorization independently.
- A protected operation must satisfy both the verified token-scope ceiling and the principal's current IAM RBAC decision for the requested customer/tenant target. IAM remains authoritative for active state, catalog approval, roles, explicit Deny, and target scope; missing, unknown, or insufficient scope fails closed.
- IAM derives the expected resource during authorization from the consuming BC identity authenticated by mandatory gRPC mTLS. It does not trust an audience/resource supplied in a forwarded request body.

### Consequences and gates

The exact resource identifier format and IAM token request binding remain technical contracts. Keycloak's upstream identity claim, any upstream audience/scope evidence, and the credential-validation mechanism belong to the provider adapter and require qualification. They do not change the provider-independent IAM issuer, audience, or scope semantics.

## ADR-051

**IAM-owned machine token boundary and issuer.**

### Decision

- IAM owns the narrow OAuth2 `client_credentials` boundary for machine clients and is the sole issuer of the machine access JWTs presented to Batch clients and consuming APIs.
- The Batch authenticates to IAM; an IAM-owned provider adapter validates the credentials with the selected upstream provider (Keycloak initially) and maps verified provider identity plus active customer/principal/binding state to the exact IAM machine principal.
- IAM signs the token with a stable IAM issuer and an IAM machine-principal subject (`ServicePrincipalId`). Upstream provider tokens and provider-specific identity claims are internal to IAM and are never returned to the Batch or forwarded to consuming APIs.
- Batch clients and consuming APIs depend only on the IAM token/JWKS contract, the exact BC audience, and the PermissionId scope ceiling. Consuming APIs validate the IAM JWT locally, then use their authenticated BC identity when requesting the current IAM RBAC decision.
- Raw client credentials must not be persisted, logged, echoed, or included in audit. Any transient forwarding or provider-specific verification is subject to explicit design and qualification.

### Approved logical flow

```text
Batch / machine client
    -- client_credentials + requested resource/scopes --> IAM token endpoint
IAM token endpoint
    -- provider-specific authentication via adapter --> Keycloak (initial provider)
    <-- validated authentication result / provider evidence --
IAM
    -- IAM-signed access JWT --> Batch / machine client
Batch / machine client
    -- Bearer IAM JWT --> consuming BC API
Consuming BC API
    -- valid token + BC mTLS identity --> IAM authorization/RBAC check
```

The provider-independent boundary is accepted. Its first IAM request/token profile was approved on 2026-12-16 as recorded below. Provider qualification, catalog import/customer-approval workflows, policy provisioning, HTTP error mapping, public JWKS publication/distribution, key-rotation operations, provider disablement behavior, and end-to-end qualification remain open gates. No machine token endpoint or route is delivered.

## Approved initial IAM machine-token profile (2026-12-16)

- Request profile: OAuth2 `client_credentials` at `POST /oauth2/token`, `application/x-www-form-urlencoded`, HTTP Basic client authentication, exactly one opaque `resource`, and a non-empty `scope` containing exact PermissionIds separated by single ASCII spaces. The response is a Bearer access token with `expires_in`; no refresh token is issued.
- Resource: one exact receiving-BC resource is carried as the sole `aud` value. The identifier remains opaque and has no BC-specific URI grammar; the initial validator bounds it to 1–256 non-whitespace characters and rejects wildcard values. Migration 016 and a transaction-scoped reader now persist and resolve the exact resource-to-catalog-namespace mapping, current PermissionIds, and per-customer catalog/scope approvals. No importer, approval mutation workflow, or policy records are provisioned yet.
- Catalog provisioning preparation: the exact internal manifest shape is `{ catalogNamespace, catalogVersion, resourceIdentifier, permissionIds }`; the namespace must be a business slug other than reserved `bc-iam`, version a positive safe integer, resource an exact valid identifier, and PermissionIds unique, valid and in-namespace. Canonical JSON uses that property order and sorted PermissionIds; SHA-256 is lowercase hex over its UTF-8 bytes. Per namespace, lower versions are stale, same version+hash is an idempotent no-op, same version with a different hash conflicts, and only a higher version advances. Preparation and decision logic are reused by an internal, non-HTTP import use case; there is still no endpoint or automated policy provisioning.
- Customer scope approval changes use an explicitly supplied complete PermissionId set and replace that set atomically, without cascade or auto-approval. An empty set approves no PermissionIds but does not revoke the separate catalog-availability approval. Already-issued tokens retain the scope ceiling until their maximum five-minute expiry, subject to current RBAC. A pure planner validates a replacement against one catalog snapshot and calculates no-op/add/remove sets; it does not persist or authorize. The V1 source trust anchor is the authenticated/authorized IAM platform operator (no BC signature or remote import). The four catalog audit actions, version+SHA-256 revision metadata, platform scope for import and customer scope for approval are approved and have internal factory/storage support. Operator authorization/recent-proof wiring is implemented for the internal import/approval use cases. Per-customer catalog revocation (2026-12-16) deletes that customer's availability and scope approvals atomically and is refused while its roles still reference the catalog; already-issued machine tokens keep their scope ceiling until their maximum five-minute expiry, subject to current RBAC. Global catalog retirement is not defined.
- JWT: RS256, protected `typ=at+jwt`, trusted `kid`; exact payload claims are `iss`, `sub`, `aud`, `bid`, `scope`, `jti`, `iat`, `nbf`, and `exp`. `sub` is the IAM `ServicePrincipalId`; `bid` is the IAM `MachineClientBindingId` that authenticated the request, enabling IAM to reject tokens from a retired binding. Neither provider client identifiers nor customer IDs, human sessions, or human proof claims are included. `scope` is the canonical space-delimited set of unique exact PermissionIds and remains only an authorization ceiling.
- Lifetime and validation: 300 seconds, `nbf=iat`, and 30 seconds of verifier clock tolerance. `jti` is a UUIDv7. Human and machine tokens use distinct protected token types and exact claim allowlists; the machine verifier also requires one exact audience and the active current binding/principal/customer state before returning an authenticated machine principal.
- Error behavior: the internal application flow classifies invalid client credentials, invalid resource/scope requests, and generic temporary provider/policy/signing failures. The public status/body mapping is wired at `POST /oauth2/token` by ADR-091 (RFC 6749 §5.2 codes, `no-store`, `Basic` challenge, `503 temporarily_unavailable` with `Retry-After`); provider details and credentials are never exposed.

The implementation currently includes an internal RS256 signer/verifier sharing the trusted local IAM issuer/keyring runtime, a non-HTTP issuance service, an internal current-binding authenticator, an internal non-HTTP machine decision service (exact audience, owning catalog, current customer approval, token scope ceiling, then current scoped roles; read-only), SQLite tables plus a transaction-scoped policy reader, and non-mutating catalog-manifest validation/fingerprinting/revision-decision helpers. The four approved catalog audit actions and normalized version+hash retention are also wired internally. The schema is empty on migration. Import and approval run as internal, non-HTTP use cases: an active platform operator with strictly fresh proof (re-checked at the effect point), atomic audit/outbox, recorded operator provenance and an approver distinct from the importer. An import that would remove a PermissionId still referenced by a customer scope approval, or move a catalog/resource binding, is rejected whole as `invalid-command`; role-reference fencing will reuse that check once roles are persisted. Catalog revocation remains open. Consequently normal deployments have no usable machine scope policy. The provider adapter is not invoked by an endpoint, no public JWKS is published, and no live machine IAM-token flow has been qualified.
