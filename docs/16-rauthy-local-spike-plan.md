# Rauthy local passkey qualification spike plan

> **Historical record — do not execute:** This isolated Rauthy spike predates both the Logto decision and its supersession by Keycloak under ADR-048. It remains evidence only; it does not authorize starting another Rauthy instance, a Rauthy patch, pin, deployment, or IAM integration. Preserve all retained Rauthy data. See [the current Keycloak decision](19-keycloak-provider-adoption.md).

**Status: isolated spike completed on 2026-12-06 — NOT QUALIFIED.** The isolated service and volume remain available for review. The existing Compose configuration and volumes were not changed.

## Purpose and current boundary

Determine whether an isolated local Rauthy deployment can enforce the V1 passkey-only, user-verification, and renewed-ceremony profile, and whether the signed OIDC evidence can prove the actual factor and ceremony time to IAM. This is evidence gathering, not qualification by itself and not authorization to change Rauthy source, pin a production release, integrate authentication into IAM, or relax the proof gate.

At the time this historical spike plan was written, the Compose file used `ghcr.io/sebadob/rauthy:0.38.0`, `LOCAL_TEST=true`, a persistent named `rauthy-data` volume, and loopback port `8444` by default. That service has since been removed from the main Compose file. Existing data volumes are retained; never reuse or delete them as part of this archived plan.

The known source review remains a warning for the experiment: in v0.38.0, native `amr` reflects account WebAuthn enablement and code-grant `auth_time` uses mutable last-login state at token exchange. A live test must therefore verify the signed claims and ceremony binding; a successful login or a passkey configured on the account is not proof of the required claim semantics.

## Approval and isolation prerequisites

Before any execution, obtain explicit approval to create a disposable local Rauthy instance and synthetic test account/passkey. Then:

1. Confirm with read-only checks that the proposed Compose project name and loopback port are unused. Do not inspect, mount, migrate, or reuse the existing `rauthy-data` volume for the experiment.
2. Use a distinct Compose project name so its named volume is separate, and choose a free loopback HTTPS port other than the default. Start only the Rauthy service; do not recreate or restart the existing application stack.
3. Keep `LOCAL_TEST=true` and synthetic-only data. Do not use production, customer, personal, or reused credentials; do not enable public registration or configure real email delivery/SMTP.
4. Configure one temporary OIDC test client and one synthetic human account through the isolated instance. Enroll a test passkey with user verification. Keep client secrets, private keys, cookies, authorization codes and raw tokens out of source control, chat, shell history, screenshots and normal logs.
5. Use a local HTTPS origin/RP ID pair consistent with the temporary client and browser. Record the exact values in the private run record only if needed; do not change tracked Compose configuration or IAM routes for this spike.
6. Preserve the isolated volume until the result is reviewed. Stopping its container is allowed after the run; deleting the volume or test account requires separate approval.

If the existing deployment already binds the selected port or uses the proposed project/volume name, stop and choose another isolated name/port. Do not solve a collision by stopping, renaming, or deleting existing resources without approval.

## Test protocol

Use a temporary OIDC relying-party harness with PKCE and normal issuer, signature, audience, nonce and state validation. IAM remains outside this experiment: it currently has no product OIDC callback or session API. For each run, retain only a sanitized record of the signed token's relevant claims and the observed browser ceremony; never retain bearer credentials in the report.

| Case | Procedure | Required observation |
| --- | --- | --- |
| Fresh passkey ceremony | Start a new authorization-code flow and complete the synthetic account's passkey ceremony with user verification. | Identify the actual factor used, confirm UV from trusted provider evidence, and show that the authentication time is bound to this ceremony rather than mutable account history or token-exchange time. |
| Weaker-factor negative control | Where the isolated provider can safely offer a weaker path, attempt password-only or any configured non-passkey path. Do not add SMTP or real recovery channels just to create this case. | The V1 policy does not classify the weaker result as qualifying passkey proof. Record unsupported controls as not tested, not passed. |
| Missing/ambiguous UV | Where the browser/provider supports a safe negative control, attempt a ceremony without the required user verification or use a client configuration that cannot establish UV. | Missing or ambiguous UV evidence is not accepted as satisfying the policy. Do not infer UV from account enrollment alone. |
| Remembered-device / existing SSO | Repeat authorization with any remembered-device or existing-SSO state available in the isolated setup, then compare it with a genuinely renewed passkey ceremony. | Reuse must not manufacture a fresh qualifying ceremony or refresh `auth_time`/factor evidence. Record provider limitations explicitly. |
| Freshness boundary | Compare a fresh ceremony with an older authenticated session and, if safe and deterministic, a ceremony on either side of the strict `< PT5M` threshold. | Evidence must represent the actual ceremony time; boundary/skew behavior remains unqualified unless the timestamp source, precision and clock handling are demonstrated. |

For all cases, inspect the provider's configured policy and the signature-verified ID token. Record only sanitized claim values (`iss`, `aud`, `acr`, `amr`, `auth_time`, and relevant protocol result) plus test conditions. Never treat `iat`, callback receipt time, a generic MFA marker, account WebAuthn-enabled state, or an unsigned browser value as a substitute for actual factor/UV/ceremony-time proof.

## Decision criteria and stop conditions

The standard-configuration route passes only if evidence demonstrates all of the following without relying on account state or a weaker factor:

- the user completed the actual passkey factor required by policy;
- user verification is asserted by trustworthy provider evidence for that ceremony;
- freshness is tied to that ceremony and is reliably testable against the strict less-than-`PT5M` requirement, including the clock-skew contract once separately frozen;
- remembered-device/SSO reuse cannot satisfy or refresh the qualifying proof;
- evidence is signed, bound to the intended issuer/client/authorization flow, and can be verified without trusting client-controlled callback data.

Stop and report **not qualified** if a claim is missing, ambiguous, account-derived, mutable, unbound to the ceremony, or impossible to test reliably. Do not weaken the V1 passkey/UV/freshness floor. If standard configuration is insufficient, the result may justify preparing a separate narrowly scoped Rauthy correction proposal with tests and maintenance ownership; it does not authorize editing, forking, pinning, or deploying provider code. No IAM implementation is unblocked by a merely successful OIDC redirect.

## Result record

### Environment and configuration

- Tested image: `ghcr.io/sebadob/rauthy:0.38.0`, local image digest `sha256:decf4815b13a253221000ad640e80ed2ccdecae6168e1a4a33666f37d0b9f2e5`. This is a tested research candidate, not an approved production pin.
- Isolated Compose project: `ffs2-rauthy-spike-20261206`; Rauthy only; loopback port `127.0.0.1:18444`; retained named volume `ffs2-rauthy-spike-20261206_rauthy-data`.
- `LOCAL_TEST=true`; isolated override advertises `PUB_URL=localhost:18444`, `RP_ID=localhost`, `RP_ORIGIN=https://localhost:18444`. The existing Compose file, its service, and its volumes were not modified or restarted for this spike.
- Synthetic client `ffs2-spike-client`: public (`Confidential=false`), `authorization_code` enabled, PKCE S256 enabled and plain disabled, exact callback `http://localhost:18989/callback`, no client secret, no allowed origins or post-logout redirect URIs. Client `Force MFA` was false; the password, device-code, client-credentials, refresh-token and token-exchange grants were disabled. The request used `openid profile email`, `prompt=login`, `max_age=0`, fresh state/nonce and PKCE S256.
- One synthetic verified account was used. A Resident Key passkey was explicitly selected; the virtual authenticator was CTAP2/internal with resident-key support and user verification set true. No real person, SMTP, or production credential was used. The private local configuration/credential file is outside the repository and mode `0600`; it contains no authorization code, token, cookie, PKCE verifier, state, nonce, or virtual private key.

### Sanitized observations and outcomes

| Case | Outcome | Observation |
| --- | --- | --- |
| Fresh passkey ceremony | **OIDC protocol pass; proof qualification fail** | A virtual WebAuthn assertion was observed and its signature counter advanced from 1 to 2. Authorization Code + PKCE S256 completed. The ID-token signature verified with the discovered JWKS using `EdDSA`; issuer, audience, authorized party, state, nonce, `iat` and `exp` checks passed. Sanitized signed claims: `iss=https://localhost:18444/auth/v1/`, `aud=[ffs2-spike-client]`, `azp=ffs2-spike-client`, `amr=[mfa]`, `acr` absent, `auth_time=2026-12-06T10:33:56Z`, `iat=2026-12-06T10:33:56Z`; calculated `auth_time` age was 0 seconds at validation. The subject was present but its value was not recorded. The virtual authenticator was configured for UV, but the ID token contained no signed UV-specific evidence. Generic `amr=mfa` does not identify the factor used, and `auth_time==iat` does not bind time to the ceremony; prior source review identifies account-derived `amr` and mutable last-login `auth_time` semantics.
| Weaker-factor negative control | **Rejected before password entry; no token** | The provider displayed “Expecting Passkey Authentication” after account selection, offered no password field, and returned no OIDC callback. No weaker-factor ID token was obtained, so this is not a token-claim comparison. Client `Force MFA` was false; this observation is limited to this account and tested configuration.
| Missing or ambiguous UV | **Not tested** | The signed token already lacked UV evidence, meeting the stop condition; no claim was made that account enrollment or the virtual-authenticator setting proves provider-attested UV.
| Remembered-device / existing SSO | **Not tested** | The run stopped after the signed factor/UV/ceremony evidence failed the required criteria. No remembered-device behavior is qualified.
| Freshness boundary | **Not qualified** | `auth_time` matched `iat` and was recent at validation, but no evidence ties it to the actual ceremony or establishes strict `< PT5M` behavior, timestamp precision, or clock handling.

### Conclusion

**NOT QUALIFIED for the V1 passkey proof profile.** The OIDC code flow, PKCE, signature, issuer, audience, state and nonce were validated, but the signed claims do not prove the actual factor, UV, or an immutable ceremony-bound authentication time. A successful passkey assertion/redirect and a recent `auth_time` are not substitutes. The external proof gate remains open; IAM authentication is not unblocked.

This result concerns the tested configuration, not an exhaustive elimination of every standard configuration. `auth_time==iat` may legitimately occur within one second; the relevant provenance problem is the source-reviewed mutable User history read, not timestamp equality alone. The subsequent read-only configuration review and proposed correction are in [the separate ceremony-proof proposal](17-rauthy-ceremony-proof-correction-proposal.md); no provider implementation is approved by that document.

No Rauthy source, tracked Compose configuration, release pin, fork, IAM route, or authentication implementation was changed. The outcome satisfies the prerequisite for preparing a separate, narrowly scoped signed ceremony-proof correction proposal with tests and maintenance ownership; it does not authorize implementation or deployment. Preserve the isolated volume and synthetic data until review. Never copy secrets or raw tokens into this report.
