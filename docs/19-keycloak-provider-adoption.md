# Keycloak provider decision and IAM integration boundary

Date: 2026-12-06.

Status: **Keycloak is the selected authentication authority for human OIDC and machine `client_credentials`. An isolated Keycloak 26.8.2 test project now imports a dedicated passkey-test realm, public PKCE client, required-WebAuthn flow and AMR mapper. Import/discovery/configuration were checked, but no test user, passkey ceremony, ID token, IAM callback, ordinary login or machine-token integration has been qualified.** This decision supersedes the earlier Logto provider decision in [ADR-047](09-decisions-open-questions.md#accepted-architecture-decisions).

## Decision and ownership

Use Keycloak as the external identity and OAuth authority for human users and machine clients. Keycloak verifies credentials and issues OIDC/OAuth tokens. IAM remains authoritative for internal User identity bindings, customer memberships, machine-principal bindings, application sessions, authorization, scoped RBAC, and business permissions. A valid Keycloak token alone never grants IAM access.

Do not run Keycloak from the main Compose stack. Its isolated development POC lives under [`poc/keycloak`](../poc/keycloak/README.md), pinned to Keycloak `26.8.2`, loopback-only, in development mode with an embedded database. Rauthy has been removed from the checked-in main Compose service list. Its already-existing containers were stopped and its data volumes are intentionally retained; historical Rauthy research documents remain historical evidence only.

The machine authority decision does not mean the `client_credentials` flow is implemented. Before enabling it, define and test service-client registration, audience/resource binding, least-privilege scope/role mapping, customer-to-IAM-principal binding, issuer/key trust, credential handling and two-credential or dual-client rotation. Machine client IDs are never treated as human `(issuer, sub)` identities. No new authorization semantics are delegated to Keycloak.

## Evidence available today

The original isolated Keycloak `26.8.2` POC remains at `http://127.0.0.1:18080`; its `master` realm and retained volume were not changed. A second project `ffs2-keycloak-passkey-test` uses an independent volume and loopback port `18081`. Its imported `iam-passkey-test` discovery reports:

- issuer `http://localhost:18081/realms/iam-passkey-test`;
- `authorization_response_iss_parameter_supported: true`;
- PKCE methods include `S256`;
- JWKS contains an RSA signing key advertising `RS256`.

Read-only Admin REST inspection confirmed the imported realm's RP ID `localhost`, passwordless passkeys enabled, discoverable credentials set to `Yes`, and user verification set to `required`. It also confirmed that the `ffs2-iam-passkey-test` client is public, uses standard code flow with PKCE S256, has implicit/direct grants disabled, and is bound to the `iam-passkey-required` flow. That flow contains only required username and WebAuthn Passwordless executions. The native AMR mapper is enabled for ID/access tokens; its WebAuthn execution is configured with the private marker and explicit `default.reference.maxAge=300` seconds.

These are import, discovery, and configuration observations—not evidence that a browser ceremony succeeds or that the marker proves UV in an issued token. The new realm has no test user or credential yet. The initial `master` realm discovery reported:

- issuer `http://localhost:18080/realms/master`;
- `authorization_response_iss_parameter_supported: true`;
- `S256` in the advertised PKCE methods;
- an active RSA signing key advertising `RS256` in JWKS.

The master-realm observations and the test-realm metadata are endpoint/configuration evidence only. No human user, service client, signed application ID token or IAM callback run exists. Do not copy the master-realm issuer into application configuration or treat discovery/configuration as a successful login or passkey qualification. `RS256` is currently the IAM verifier's explicit algorithm allowlist; changing that allowlist requires separate review and tests.

## Human OIDC bootstrap slice

The code currently contains a Keycloak-specific Authorization Code callback for the initial platform-operator bootstrap only. It creates a one-time state/nonce/PKCE transaction bound to a browser cookie, uses the fixed callback `https://localhost:8443/auth/oidc/callback`, checks the authorization-response `iss`, exchanges the code at a preconfigured token endpoint, validates the signed ID token, and requires an exact runtime-configured subject before calling the existing audited one-time bootstrap use case. Runtime configuration is all-or-nothing, the callback is forbidden in production, and insecure HTTP is opt-in for loopback development only. The flow creates no IAM session, IAM application token, or business authorization.

This is not ordinary customer login, a complete account-provisioning process, or an approval to expose business routes. The callback has unit/HTTP-boundary tests but has **not** been run against the live Keycloak POC. Its current HTTP-boundary bootstrap shape must not be mistaken for a newly approved public registration or recovery API.

Runtime variable names are `IAM_KEYCLOAK_CONNECTION_ID`, `IAM_KEYCLOAK_ISSUER`, `IAM_KEYCLOAK_CLIENT_ID`, `IAM_KEYCLOAK_CLIENT_SECRET`, `IAM_KEYCLOAK_BOOTSTRAP_SUBJECT`, `IAM_KEYCLOAK_AUTHORIZATION_ENDPOINT`, `IAM_KEYCLOAK_TOKEN_ENDPOINT`, `IAM_KEYCLOAK_JWKS_URI`, `IAM_KEYCLOAK_REDIRECT_URI`, `IAM_KEYCLOAK_CLOCK_UNCERTAINTY_MS`, and optional `IAM_KEYCLOAK_ALLOW_INSECURE_LOCALHOST`. The client secret must come from an approved runtime secret source; never commit, print, or include it in reports. The issuer, endpoints, client, redirect and exact expected subject must be independently verified before the one-time bootstrap is attempted.

## Passkey evidence: intentionally unqualified

The IAM adapter currently verifies ID-token signature, exact issuer, client audience, expiry, issued-at age, nonce and authorized-party rules; it pins `RS256`, requires a positive integer `auth_time` in Unix seconds, and rejects tokens without the configured AMR marker `urn:ffs2:iam:amr:webauthn-uv`. It then maps that marker and `auth_time` to the existing IAM-owned proof shape `{version: 1, method: "webauthn", uv: true, authenticated_at_ms}`. The timestamp is second-resolution; the conversion to milliseconds does not add precision. The adapter does not authorize requests or sign an IAM token.

**The custom AMR marker is not cryptographic proof of user verification by itself.** It may only be trusted after a controlled Keycloak realm is configured so that the marker is emitted exclusively by the required WebAuthn Passwordless execution, that execution enforces user verification, and weaker executions cannot reach the qualifying flow or inherit the reference. The AMR mapper's exact reference-matching and age behavior must be checked against Keycloak `26.8.2`; in particular, set and test any authenticator-reference maximum age explicitly rather than relying on a default. See [Keycloak issue #54497](https://github.com/keycloak/keycloak/issues/54497) as a qualification warning, not as evidence that the desired configuration is already achieved.

No `acr_values` request is sent: the earlier Logto ACR value was provider-specific and has been removed. The current request includes `prompt=login` and `max_age=0`; neither substitutes for testing the actual WebAuthn ceremony or proves what Keycloak does across existing SSO, refresh, reauthentication, or recovery paths. The current marker mapping is a code contract pending a qualified realm policy, not an enabled security guarantee.

## Release gates

1. Use the imported non-master `iam-passkey-test` realm and public PKCE client only for local ceremony qualification. Before IAM bootstrap, create a separate confidential client with a runtime-only secret; create the machine client separately after its audience/binding/scope contract is approved. Keep both POCs outside the main Compose stack and use synthetic accounts only.
2. Record the realm issuer and discovery endpoints; verify the token's actual signing algorithm and JWKS behavior. Validate issuer, audience, `azp`, nonce, PKCE S256, state, response `iss`, callback replay, error paths and key rotation end to end.
3. The test realm now configures a required passwordless WebAuthn flow with UV required and the dedicated AMR reference; its explicit 300-second max age is a mitigation for the default behavior discussed in issue #54497, not proof of correct end-to-end semantics. Validate that the reference cannot qualify password, OTP, recovery, remembered-device or weaker SSO paths.
4. With supported real browser/authenticator combinations, test successful passkey+UV, password-only, password+OTP, WebAuthn UV failure, mixed/ambiguous flows, account recovery, existing SSO, `prompt=login`, `max_age=0`, provider refresh and the `auth_time` freshness boundary. Assert both positive claims and negative non-issuance; do not infer success from UI/flow settings alone.
5. Run the exact-subject-bound bootstrap against a disposable IAM database and disposable Keycloak realm; test cookie/state/nonce/PKCE/replay/provider errors and audit/outbox atomicity. Do not use a production or valuable local database for the first qualification.
6. Separately implement and qualify normal human login into IAM session creation, IAM-owned token issuance, effect-time proof freshness and authorization. Keep ordinary login/business routes unavailable until these gates pass.
7. Separately implement and qualify Keycloak `client_credentials`: verify service-token issuer/audience/client identity, exact IAM machine binding, audience/scope restrictions, rotation overlap and retirement. Do not treat human passkey evidence as machine proof or machine tokens as human sessions.
8. Qualify account disablement/status synchronization, provider outage behavior, operational TLS/domain/RP-ID choices, key rotation and backups before production deployment. The local development POC is not a production deployment profile.

No weaker/static proof, JWT `iat`, callback time, password/OTP, SSO session, or token refresh may replace actual verified passkey evidence and its original `auth_time`. No production Keycloak image/deployment pin, production realm export, or machine-client policy is approved by the local POC.
