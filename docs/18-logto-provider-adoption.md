# Historical: Logto provider decision and IAM proof bridge

Date: 2026-12-06.
Status: **Superseded by [the Keycloak provider decision](19-keycloak-provider-adoption.md) and ADR-048.** This file records the earlier Logto choice and its POC only; its provider-specific claims, code references, and proposed release gates do not describe the current Keycloak integration.

## Historical decision (superseded)

Use direct Logto OIDC for the target V1 human authentication provider. Do not fork or patch Rauthy as part of this path. Preserve the existing IAM proof claim shape, but make IAM—not Logto—the signer of the IAM-owned proof: after validating the Logto ID token and its authentication context, IAM maps the approved Logto evidence to `urn:ffs2:iam:authn-proof` version 1 for its own signed application-token/session context.

This decision does not authorize exposing an ordinary login or business route, changing the existing Compose stack, enabling a real MQ/NATS publisher, or deploying/pinning Logto in production. The checked-in local Compose file still contains the legacy isolated Rauthy development service and is intentionally unchanged. The prior Rauthy correction proposal is superseded; no Rauthy source change, fork or release pin is part of this decision.

## Approved claim mapping

The mapping is deliberately narrower than Logto's generic MFA assurance:

1. Verify the Logto ID-token signature using the configured issuer's trusted JWKS and the qualified `ES384` algorithm. Validate exact issuer, client audience, expiry, issued-at age, expected nonce, and authorized-party rules. The surrounding authorization-code flow must also validate one-time `state` and PKCE S256 before calling this adapter.
2. Require `acr === "urn:logto:acr:mfa"`.
3. Require `amr` to contain all of `pop`, `user`, and `mfa`. Additional values such as `pwd` are allowed because the initial POC flow used password plus passkey. `acr=mfa` alone is not sufficient: Logto also uses that ACR for some non-WebAuthn multi-factor interactions, such as password plus OTP.
4. Require a positive integer `auth_time` in Unix seconds. Map it to the frozen v1 field as `authenticated_at_ms = auth_time * 1000`; this preserves the provider timestamp but does **not** create millisecond source precision. The trusted evidence records a 1,000 ms source resolution. Freshness must be checked at the sensitive-effect decision point, strictly `< 300,000 ms`, with configured provider/IAM clock uncertainty and the source resolution accounted for conservatively.
5. Only then derive the exact v1 payload `{ version: 1, method: "webauthn", uv: true, authenticated_at_ms }`. The `uv=true` mapping relies on Logto's documented semantics for the exact ACR/AMR combination, not on a user-controlled request, account passkey-registration metadata, `iat`, or a generic `mfa` value.

Missing, malformed, mismatched, stale, unsupported or weaker evidence fails closed. Password+OTP (`amr` containing `otp` without the required WebAuthn markers), federation alone, `acr=1fa`, and client-supplied claims never produce the proof. A successful provider login alone never grants IAM membership or authorization.

## Qualification evidence

The isolated Logto OSS 1.46.0 POC used synthetic identities and a Chrome virtual CTAP2 authenticator. The signed ES384 ID tokens passed local signature, issuer, audience, state, nonce and PKCE S256 checks. A passkey ceremony with UV enabled produced `acr=urn:logto:acr:mfa` and `amr` containing `pop`, `user`, and `mfa`; the attempt with UV disabled failed before the authorization callback. The silent SSO and refresh tests advanced `iat` while retaining `auth_time`.

This supports the selected mapping but does not replace release qualification. The POC did not exercise a physical authenticator, every supported browser, Logto's password+OTP AMR negative path, production domain/RP-ID migration, real user provisioning, client-credential rotation, provider disablement synchronization, or the complete IAM OIDC/session/authorization flow. Passkey migration requires explicit treatment of the RP ID/domain; no production Rauthy users or credentials were part of the POC.

Relevant Logto documentation:

- [Step-up authentication and authentication-context claims](https://docs.logto.io/end-user-flows/step-up-authentication)
- [Passkeys (WebAuthn)](https://docs.logto.io/end-user-flows/mfa/webauthn)
- [OIDC authentication parameters](https://docs.logto.io/end-user-flows/authentication-parameters)

The sanitized local POC record is at `/tmp/opencode/logto-oss-poc-20261206/POC-RESULT.md`; it is not a repository artifact and contains no token or secret.

## Code delivered in this slice

- `LogtoAuthenticationEvidenceAdapter` verifies the signed ID token with `jose`, the configured issuer/client/JWKS, ES384, nonce and required standard claims, then applies the exact ACR/AMR mapping above.
- `AuthenticationProofV1Schema` preserves the frozen claim shape; `isAuthenticationProofFreshAt` applies a strict five-minute test and requires explicit clock and timestamp-resolution uncertainty inputs.
- Tests cover signature/issuer/audience/authorized-party/nonce/algorithm failures, weak or missing ACR/AMR, timestamp validation, whole-second mapping, freshness boundaries, and fail-closed errors.

The first-operator bootstrap path is now bound in NestJS through `GET /auth/oidc/start` and `GET /auth/oidc/callback`. It uses in-memory single-use state/nonce/PKCE/browser-binding transactions, a fixed localhost callback, the Logto `iss` authorization-response parameter, a confidential-client code exchange, and the evidence adapter above. It accepts an explicit loopback-only HTTP opt-in for the isolated local provider, disabled by default. Before this path can create an operator, runtime configuration must pin the exact expected OIDC `sub`; a valid passkey login by any other account is denied. Successful verified evidence feeds only the atomic audited one-time bootstrap: it creates no session, IAM JWT, or business authorization. Ordinary customer login still has no callback orchestration into the session proof-persistence slice, and no IAM application JWT or protected business route exists.

Runtime configuration is all-or-nothing: `IAM_LOGTO_CONNECTION_ID`, `IAM_LOGTO_ISSUER`, `IAM_LOGTO_CLIENT_ID`, `IAM_LOGTO_CLIENT_SECRET`, `IAM_LOGTO_BOOTSTRAP_SUBJECT`, `IAM_LOGTO_AUTHORIZATION_ENDPOINT`, `IAM_LOGTO_TOKEN_ENDPOINT`, `IAM_LOGTO_JWKS_URI`, `IAM_LOGTO_REDIRECT_URI`, and `IAM_LOGTO_CLOCK_UNCERTAINTY_MS`. The redirect URI must exactly equal `https://localhost:8443/auth/oidc/callback`. The flow is forbidden in `NODE_ENV=production`. `IAM_LOGTO_ALLOW_INSECURE_LOCALHOST=true` is accepted only outside production for the isolated loopback POC; it is never allowed for non-loopback hosts. The client secret is read only from runtime configuration and must not be checked in or logged. The flow has unit and HTTP-boundary tests but has not yet been run against the live Logto POC, configured for the intended `marc` subject, or used to grant the first operator.

## Remaining release gates

1. Freeze production Logto issuer/client configuration and the supported release/image digest; validate discovery and JWKS rotation without accepting arbitrary destinations.
2. Verify the subject-bound local bootstrap callback against the running Logto POC, with state/cookie/replay and provider error cases; keep a disposable database for this qualification. Then separately implement the ordinary login transaction and bind verified identity/proof to session creation.
3. Feed verified evidence through the one-use login transaction into IAM-owned session state (the isolated proof persistence slice exists), sign the IAM application token, and recheck strict freshness at every approved sensitive effect; OIDC SSO and provider refresh must not renew `auth_time`.
4. Qualify positive and negative WebAuthn/UV/OTP/recovery/trusted-device/SSO cases on supported real browsers and authenticators, including the 300-second boundary and clock uncertainty.
5. Complete identity provisioning and disablement/status synchronization with least-privilege Logto management access; prove `(issuer, sub)` mapping and keep email out of identity linking.
6. Only after these gates, consider the separately approved login/route slice. Keep the protected-client allowlist empty by default, do not expose business routes before authentication and authorization, and keep real MQ/NATS publication disabled until its contracts, subjects and ACLs are frozen.
