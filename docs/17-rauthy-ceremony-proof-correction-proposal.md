# Rauthy ceremony-bound authentication proof proposal

> **Superseded for provider implementation:** ADR-047 selects Logto and the IAM-side proof bridge. The earlier isolated Rauthy correction authorization is revoked for this delivery path; do not implement, pin, fork, or deploy a Rauthy correction under this proposal. Its source analysis remains historical evidence only. See [the Logto decision and proof bridge](18-logto-provider-adoption.md).

Date: 2026-12-06.
Status: **historical Rauthy proposal; superseded by the approved Logto/IAM bridge; no Rauthy implementation authorized**.

## Scope and recommendation

The proof contract below is frozen, and implementation is authorized only in the isolated source copy at `/tmp/opencode/rauthy-patch-20261206`. This does not authorize deployment, production pinning, changes to the existing instance/Compose stack, IAM authentication integration, or changes to the retained spike. The isolated correction remains unqualified until the required tests and independent review pass. The IAM team owns upstream tracking, security review and requalification; no individual maintainer has been named.

The protected profile is selected by a server-side allowlist, `webauthn.proof_clients`, which is
empty by default. Browser requests, scopes, User attributes and provider claims cannot opt a client
in or out. Clients outside the allowlist retain their explicitly tested legacy behavior.

Recommend capturing the verified WebAuthn result at ceremony completion, binding its immutable snapshot to the exact authorization transaction/code, and signing that snapshot in the ID token. Do not reconstruct proof from User, passkey-registration metadata, provider-session activity, callback time or JWT issuance time. Keep passwords, WebAuthn verification and keys in Rauthy.

The [isolated spike](16-rauthy-local-spike-plan.md) validates one passkey OIDC code flow, not the V1 proof profile or every possible standard configuration. Its failure plus the source data path justify a targeted proposal; they do **not** establish experimentally that every standard configuration or newer release is insufficient. No newer release has been qualified by this analysis.

## Verified source data path: v0.38.0

The references below use the reviewed tag, not a moving default branch.

| Location | Observed behavior | Consequence |
| --- | --- | --- |
| [`authenticate.rs:135–261`](https://github.com/sebadob/rauthy/blob/v0.38.0/src/data/src/entity/webauthn/authenticate.rs#L135-L261) | The WebAuthn library returns an authentication result; the handler checks `user_verified()` when required, matches credential/User, and checks login session/User binding. It then authenticates the session and updates User login history. | Capture actual method, UV and completion time here, after successful checks. Registration-time UV is not this ceremony's UV. Service/test ceremonies must not become login proof. |
| [`authenticate_rk.rs:129–193`](https://github.com/sebadob/rauthy/blob/v0.38.0/src/data/src/entity/webauthn/authenticate_rk.rs#L129-L193) | Resident Key discovery verifies the assertion, checks UV when configured, validates the User handle/session principal, then issues a Resident Key ticket. | The discoverable-credential path needs the same capture; fixing only named-account authentication misses the successful spike path. |
| [`rk_token.rs:13–100`](https://github.com/sebadob/rauthy/blob/v0.38.0/src/data/src/entity/webauthn/rk_token.rs#L13-L100) | The one-use ticket contains expiry, session and browser binding. Validation returns the session User, not a factor/UV/time snapshot or authorization-intent binding. | Do not replace this with a lookup of the session's latest ceremony. Carry the verified snapshot through a one-use ticket bound to the intended authorization transaction. |
| [`authorize.rs:513–606`](https://github.com/sebadob/rauthy/blob/v0.38.0/src/service/src/oidc/authorize.rs#L513-L606) | The code is created and cached before an awaited MFA ceremony completes. Multiple permitted methods can be offered under the pending login. | A pending code cannot be treated as ready proof; its final proof must come from the method that actually succeeds. |
| [`auth_codes.rs:13–40, 66–81`](https://github.com/sebadob/rauthy/blob/v0.38.0/src/data/src/entity/auth_codes.rs#L13-L81) | AuthCode stores client, User, session, redirect, PKCE, nonce and scopes, but no authentication snapshot. Cache consumption uses `get_remove`. The code comments warn about positional bincode serialization. | Add explicit readiness/proof or an equivalent bound record, preserve one-use consumption, and test cache-format compatibility. Do not use `serde` field skipping to hide an incompatible positional format change. |
| [`authorization_code.rs:183–210`](https://github.com/sebadob/rauthy/blob/v0.38.0/src/service/src/oidc/grant_types/authorization_code.rs#L183-L210) | Token exchange derives AuthTime from mutable `user.last_login`, falling back to now. Session authentication metadata is updated afterwards. | For the protected profile, use the code's immutable verified snapshot, with no fallback to User history or exchange time. |
| [`token_set.rs:326–389`](https://github.com/sebadob/rauthy/blob/v0.38.0/src/service/src/token_set.rs#L326-L389) | ID-token `amr` comes from account WebAuthn/OTP enablement; `auth_time` is the passed AuthTime. | Generic `mfa` is not an actual-factor assertion. Carry proof explicitly into the signing path. |
| [`sessions.rs:131–154`](https://github.com/sebadob/rauthy/blob/v0.38.0/src/data/src/entity/sessions.rs#L131-L154) | `MfaAssurance::Ceremony` covers OTP and WebAuthn; session state retains only a boolean MFA result. | A session MFA flag cannot distinguish a passkey with UV or supply its immutable ceremony time. |
| [`oidc.rs:120–156`](https://github.com/sebadob/rauthy/blob/v0.38.0/src/api/src/oidc.rs#L120-L156) and [`authorize.rs:267–312`](https://github.com/sebadob/rauthy/blob/v0.38.0/src/service/src/oidc/authorize.rs#L267-L312) | `prompt=login` selects a fresh-session path; `max_age` uses inferred session creation time. Authorization refresh can request MFA according to `session_renew_mfa`. | These affect login behavior; neither provides signed actual-factor/UV/time evidence by itself. Enforce the protected profile on every server entry path, not only the rendered login page. |

`auth_time == iat` alone is not proof of an implementation defect: both may legitimately fall in the same second. The defect relevant here is the verified mutable-history/fallback data source, not equality of the observed timestamps.

## Why configuration alone is not an established solution

Passkey-only account setup, UV enforcement, client `Force MFA`, `prompt=login`, `max_age=0` and MFA renewal can strengthen enforcement. They cannot, through the reviewed token-construction path, replace account-derived `amr` with a verified ceremony snapshot. A static custom User attribute signed into a token remains static account evidence.

Do not require `acr` merely for its name: a precisely specified signed proof extension can establish the contract without an invented assurance level. Conversely, an arbitrary `acr` string or an account-level `passkey=true` custom claim does not fix provenance. Do not infer hardware-backed keys, biometrics, device binding or an AAL from a WebAuthn result that does not establish them.

The additional read-only configuration review found the following:

| Standard mechanism | Verified source / limit |
| --- | --- |
| Client `force_mfa` | [`clients.rs:1418–1445`](https://github.com/sebadob/rauthy/blob/v0.38.0/src/data/src/entity/clients.rs#L1418-L1445) accepts account WebAuthn, OTP or upstream MFA; it is not a WebAuthn-with-UV-only evidence switch. |
| Passkey-only account / forced UV | [`requires_uv`](https://github.com/sebadob/rauthy/blob/v0.38.0/src/data/src/entity/webauthn/ceremony.rs#L13-L20) and [`webauthn.force_uv`](https://github.com/sebadob/rauthy/blob/v0.38.0/config.toml#L3567-L3581) enforce server checks; the reviewed ID-token builder still has no ceremony UV claim. |
| Resident Key | [`authenticate_rk.rs:22–41`](https://github.com/sebadob/rauthy/blob/v0.38.0/src/data/src/entity/webauthn/authenticate_rk.rs#L22-L41) requests required UV. Discoverability is not an OIDC assurance claim; the runtime implementation is stronger evidence of support than the tag's older Passkeys documentation. |
| `acr_values` / OIDC `claims` request | [`AuthRequest`](https://github.com/sebadob/rauthy/blob/v0.38.0/src/api_types/src/oidc.rs#L184-L223) has neither field; [`default_acr_values`](https://github.com/sebadob/rauthy/blob/v0.38.0/src/api_types/src/clients.rs#L45-L74) is listed as unsupported. Discovery nevertheless advertises [`claims_parameter_supported=true`](https://github.com/sebadob/rauthy/blob/v0.38.0/src/data/src/entity/well_known.rs#L178-L182). That metadata is not proof these assurance requests are implemented on the examined route. |
| Custom scopes / attributes | [Official custom-scope documentation](https://github.com/sebadob/rauthy/blob/v0.38.0/book/src/work/custom_scopes_attributes.md) and [`token_set.rs:480–527`](https://github.com/sebadob/rauthy/blob/v0.38.0/src/service/src/token_set.rs#L480-L527) map persisted User values, not the local WebAuthn result. Root `acr`, `amr`, `auth_time` overrides are rejected as [reserved collisions](https://github.com/sebadob/rauthy/blob/v0.38.0/src/jwt/src/claims.rs#L220-L247). |
| Provider refresh | [`validation.rs:359–390`](https://github.com/sebadob/rauthy/blob/v0.38.0/src/service/src/oidc/validation.rs#L359-L390) preserves the initial signed refresh-token `auth_time` when present, but does not repair its initial provenance; the legacy missing-field fallback uses now. Refresh passes `AuthCodeFlow::No`, so the examined ID-token `amr` logic yields `pwd`, not a faithful preservation of the original method. |

**Finding:** none of these examined standard mechanisms supplies the complete dynamic signed proof contract. This is a supported conclusion about the reviewed v0.38.0 data path, not an exhaustive claim about every route, extension or release. Before authorizing a patch, confirm upstream's preferred proof API/claims. If an upstream supported mechanism demonstrably supplies all required evidence, prefer it and repeat the isolated qualification instead of maintaining a local patch.

## Frozen minimal correction boundary

For each configured protected client, require a **fresh local WebAuthn login with UV for every authorization**. The initial correction deliberately does not implement general assurance policy, remote-provider proof translation, remembered-device strong-proof reuse or provider-refresh proof propagation. SSO and provider refresh must not copy, renew or otherwise refresh this proof.

This conservative profile trades seamless SSO for a smaller auditable proof path. It is not a new V1 business requirement or a claim that legitimate historical proof can never be reused; relaxing it would require separately specified provenance/freshness rules and additional qualification.

1. **Bind authorization intent before the challenge.** Validate client, exact redirect, PKCE S256, nonce and session/browser context; retain an opaque internal authorization transaction. For Resident Key discovery, bind the challenge and one-use result ticket to this transaction, not just the browser/session. A browser echo cannot manufacture that binding. Retain existing WebAuthn challenge, RP/origin, signature, credential and principal checks.
2. **Capture only after verified success.** Create an internal typed snapshot of the local WebAuthn method, actual `user_verified()` result, and provider UTC completion time. Record the bound principal, authorization transaction and session internally. No snapshot on registration, failed assertion, service/test verification, OTP, password, recovery, MFA cookie or upstream login.
3. **Finalize the correct code once.** Model the protected authorization as pending → verified → consumable. For named-account flows, carry an explicit code/transaction reference in the server's pending WebAuthn request rather than parsing a redirect URL. For Resident Key, consume the intent-bound ticket carrying the exact snapshot. Rauthy must reject any snapshot whose binding does not match the exact authorization code being exchanged. Snapshot finalization must be one-way, expiry-bounded and coordinated with code consumption; no replacement by a later ceremony on the same session.
4. **Fail closed on pending/missing proof.** Token exchange must reject pending, absent, incompatible, expired or wrong-binding proof before token issuance. An early exchange may fail and force a new login; it must never make a code reusable after consumption. If cache writes, one-use consumption or finalization fail, return failure and issue no qualifying token. Choose and test actual cache atomic primitives before implementation; the reviewed `get_remove` alone does not specify a multi-record transaction.
5. **Sign from that snapshot.** Pass it explicitly to the ID-token builder. For this profile, standard `auth_time` is `floor(authenticated_at_ms / 1000)`, with no fallback. Add the frozen reserved, versioned proof claim. Custom scope/User mappings must not override that claim, including nested/flattened claim paths. Do not expose an unsigned substitute endpoint.
6. **Guard all alternate paths.** Protected-client SSO/authorization refresh must trigger a new bound WebAuthn ceremony, or return the appropriate OIDC error when interaction is forbidden. `prompt=none` cannot silently create fresh proof. A previously earned session MFA boolean cannot satisfy this profile. Disable other grant types for this client initially; do not add strong proof to machine or password grants. IAM's local refresh remains separate and cannot update proof freshness.

The security boundary cannot be reduced to a one-line JWT change. Frontend request plumbing may be needed for intent-bound Resident Key discovery; actual schema/cache changes and all affected callers must be enumerated in the implementation review. Do not silently drop the Resident Key path merely to shrink the patch.

## Frozen signed claim contract

The claim shape and fixed values below are normative. The timestamp is ceremony data, not a
sample credential or fixed timestamp:

```text
ID token's reserved claim: "urn:ffs2:iam:authn-proof"
  version: 1
  method: "webauthn"
  uv: true
  authenticated_at_ms: <provider UTC Unix milliseconds at verified completion>
standard auth_time: floor(authenticated_at_ms / 1000)
```

- The namespace, version, fields and timestamp precision are frozen as shown. Preserve standard OIDC `iss`, opaque `sub`, `aud`/`azp`, nonce and signature binding. No separate signed JWT, extra proof credential, per-ceremony User identifier, credential ID, AAGUID or private key is required in the token. Upstream review may recommend an equivalent supported mechanism, but any contract change requires a new decision and requalification.
- `method=webauthn` means a local assertion verified under the approved RP/origin profile; `uv=true` means this assertion's authenticated UV result, not registration metadata or authenticator configuration. It does not assert a specific biometric or hardware protection.
- Existing legacy `amr` must not be accepted by IAM as stronger evidence. The minimal extension may preserve legacy `amr` for compatibility while marking it non-authoritative for this profile; an upstream correction to standard actual-method `amr` semantics is preferable if agreed, but must not invent `hwk`, `swk` or `mfa` from insufficient evidence. No arbitrary `acr` value is needed as a workaround.
- Precision is not clock accuracy. At the authoritative decision point for the sensitive effect,
  IAM computes `worstCaseAge = iamNow - authenticatedAt + maxClockUncertainty`, using the
  explicitly configured maximum provider↔IAM clock uncertainty. Require a sane positive timestamp,
  reject timestamps further in the future than that uncertainty, and accept only when
  `worstCaseAge >= 0` and `worstCaseAge < PT5M`. Uncertainty handling must never extend the strict
  five-minute maximum. The configured uncertainty value is a deployment/qualification input, not
  permission to relax the threshold.
- Proof binding to an exact authorization intent/code is internal to Rauthy; IAM still validates its own single-use login/reauthentication state and nonce. For sensitive reauthentication, additionally bind the IAM flow to current User/session/context and expected purpose; recheck authorization/current epoch and the strict proof-freshness predicate at the authoritative decision point for the sensitive effect, not only at the OIDC callback. Waiting or deferred execution must not preserve an expired authorization decision. `coordinationId` stays correlation only.
- Missing/unknown version, wrong type, ambiguous duplicate claim, mismatched standard `auth_time`, non-WebAuthn method or `uv != true` fails the strong-proof check. IAM must not substitute `iat`, callback time, session activity or token refresh time.

## Required qualification tests (not executed)

| Area | Required evidence |
| --- | --- |
| Real positive flows | Named-account and Resident Key login, verified UV true, full PKCE/signature/issuer/audience/nonce/state validation; snapshot timestamp originates at verified completion, not exchange. |
| Negative UV / assertion | UV false, missing/invalid UV, wrong challenge/RP/origin/signature, credential/User mismatch and wrong user handle: no qualifying code/token. Use a genuine supported negative harness; absence of a test is not a pass. |
| Alternate factors | Password, OTP, MFA cookie, recovery, account with passkey enrolled but weaker login, trusted upstream generic MFA, service/test WebAuthn: cannot receive the protected proof. |
| Authorization binding | Exact authorization-code mismatch, cross-client/redirect/nonce/PKCE/session/browser/intent substitutions and reuse of a Resident Key result for another flow fail; altering browser fields cannot alter the server snapshot. |
| Concurrency | Ceremony A → code A; ceremony B on the same User/session before exchanging A; A retains A's time/method/UV. Concurrent A/B tabs do not swap snapshots. A's code exchanged before A's ceremony completes cannot later be resurrected. |
| One use / storage failure | Duplicate code, ticket or challenge consumption, concurrent exchanges, failure/crash between verification/finalization/signing, missing/expired cache records: no double issuance or qualifying fallback. Preserve existing code/PKCE/client validation. |
| Delayed exchange / consent | Wait after verification, update User login history, renew session activity or accept terms/consent: proof time remains unchanged. Code lifetime/terms acceptance must not extend proof age or finalize another flow. |
| SSO / refresh | Existing strong or weak provider session, `prompt=none`, direct authorization-refresh requests, MFA renewal disabled and same-second `max_age=0`: cannot bypass fresh bound verification. SSO and provider refresh do not copy or refresh the proof. Disallowed grants are rejected; IAM refresh preserves original proof age. |
| Strict freshness | Deterministic clock tests below/at/above `PT5M`, timestamp units/precision mismatch, future/bad times and approved uncertainty boundaries. Exactly five minutes is rejected; no tolerance extends it. Proof accepted at callback but expired before the sensitive-effect decision is rejected. |
| Claims / compatibility | Unknown/malformed/duplicate version/UV/time claims, mapping collisions, mismatched `auth_time`, unapproved algorithms/issuers and wrong audience/nonce fail. The server allowlist is empty by default; legacy clients retain explicitly tested behavior and client requests/User-supplied claims cannot opt in or bypass the profile. |
| Upgrade / privacy | Cache serialization changes, rolling version mismatch, outstanding pending codes and restart recovery fail closed without resurrecting proof. Logs/reports contain no codes, tokens, cookies, private keys or raw credential IDs. |

Use unit tests around snapshot provenance/serialization/claim validation, provider integration tests around the code state machine, and an independent OIDC/WebAuthn browser harness for both positive and negative flows. Existing successful OIDC signature tests alone do not qualify this correction. No new test result is claimed here.

## Delivery, maintenance and approval gates

1. The proof/client/freshness contract is frozen. The IAM team must track upstream's preferred extension or standard claim mapping and perform security review. No issue/PR is published automatically.
2. Implement only in the authorized source copy pinned to the reviewed v0.38.0 commit. Build/test outside existing deployments and use only synthetic data. Preserve both original and retained spike data; do not alter the existing instance or Compose stack.
3. The IAM team owns patch maintenance, upstream tracking, release/security review, reproducible image/commit/digest provenance, dependency/toolchain compatibility and rerunning the full qualification suite. No individual maintainer is named.
4. Review cache-format/version rollout. Pending proof/code records may need expiry or explicit invalidation during upgrades; no rolling deployment or rollback compatibility is assumed. Rollback closes the IAM proof profile, never falls back to legacy MFA claims.
5. Independently review the sanitized new runtime results. Only after qualification and separate approval may a provider release be pinned or a separate IAM proof adapter/login slice be implemented. No authenticated IAM endpoint or real MQ/NATS publisher is part of this work.

**Current state:** the proof/client/freshness contract is frozen, isolated implementation is authorized, and the IAM team owns maintenance and requalification. Until independent qualification and separate approval, keep the proof gate closed.
