# Machine provider and token-boundary decisions

Status: **Accepted.** Decision updates confirmed 2026-12-15.

This document is the canonical local record for ADR-048, ADR-049, and ADR-051. The [decision register](../09-decisions-open-questions.md#accepted-architecture-decisions) indexes these ADRs; [AGENTS.md](../../AGENTS.md) points coding agents here before changing machine authentication or token behavior.

## ADR-048

**Keycloak as the initial provider behind IAM-owned contracts.**

### Decision

- Keycloak is the initial provider for human OIDC and the initial upstream authenticator for machine-client credentials.
- IAM owns its application contracts. Human OIDC remains redirect-based: the browser may visit the selected provider, IAM validates provider evidence, and IAM issues its application tokens. A provider change that changes `(issuer, sub)` requires an explicit identity migration; email-based linking is not implied.
- Machine clients call only the IAM token boundary. Keycloak is an upstream implementation behind a replaceable provider adapter, not the Batch-facing token issuer.
- IAM remains authoritative for internal identities/bindings, customer memberships, machine principals, sessions, authorization, scoped RBAC, and business permissions.

### Consequences and gates

Keycloak-specific human proof mapping and the machine credential-validation adapter must be qualified independently. The isolated Keycloak POC is not production evidence. Normal human login and the machine token flow remain implementation/release gates. Provider replacement must not change the Batch-facing machine-token contract, but safe provider configuration and identity/binding migration are still required; no zero-downtime or automatic identity-linking guarantee is made. See the [Keycloak adoption record](../19-keycloak-provider-adoption.md) for provider-specific evidence and current qualification status.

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

This approves the boundary, not a particular proxy or token-exchange protocol. The exact endpoint and credential-validation mechanism, error/outage behavior, token claim schema and purpose separation, signing-key publication/rotation, provider disablement behavior, and end-to-end qualification remain open implementation gates. No machine token endpoint, provider integration, or route is delivered by this decision.
