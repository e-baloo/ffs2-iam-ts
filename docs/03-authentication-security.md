# Authentication, sessions, and security

Future repository path: `docs/03-authentication-security.md`.
Scope: R03, R04, R08–R12, R16, R17, R23–R34, R36–R44, R48–R53.

> **Provider decision updated 2026-12-06 (ADR-048):** Keycloak is selected as the human OIDC and machine `client_credentials` authority. An isolated passkey-test realm/client and required-WebAuthn/UV flow are now provisioned, but no user, passkey proof, signed token or end-to-end flow has been qualified. The current scope and gates are authoritative in [the Keycloak decision](19-keycloak-provider-adoption.md). Rauthy has been removed from the main Compose stack; its historical research and retained data are separate.

## Identity provider topology

Each customer has one or more approved OIDC connections and an authentication policy. Keycloak is the selected direct human provider for V1. A bootstrap-only OIDC callback exists but has not been run against the POC; ordinary customer login/session issuance and release qualification are not complete. A customer may accept multiple approved connection records. Entra ID and Google are future provider adapters/reference architecture, not V1 integration or release gates. Multiple approved connections do not merge distinct issuer/sub identities or grant memberships automatically.

Keycloak hosts local human identities for the selected V1 profile. Its database and account lifecycle are separate from IAM's SQLite database and memberships. The earlier Rauthy and Logto evaluations remain historical work, not the selected V1 provider.

Keycloak is selected for both human OIDC and machine `client_credentials`, but the two client profiles remain separate. ADR-049 freezes the machine audience/scope semantics; machine client registration, Keycloak claims/mappers, IAM bindings and rotation remain unimplemented and unqualified. Do not infer a machine profile from the human login client.

Provider connection configuration includes issuer, discovery/JWKS endpoints, client/audience information, approved redirect URIs, secret references, and provider-specific restrictions.

Only operators can approve issuer configuration in V1. Protect discovery and JWKS fetching from SSRF: approved destinations, HTTPS outside controlled local tests, bounded requests, and no arbitrary URL obtained from an untrusted JWT.

## Local accounts hosted by Keycloak

Offer an approved connection such as **Local account — Keycloak** in the provider chooser. Keycloak hosts accounts, passwords, passkeys and provider-managed verification factors. Both initial customers require a verified phishing-resistant passkey for ordinary humans; password/email OTP or generic MFA alone is insufficient. IAM uses Authorization Code with PKCE; it never receives, stores or verifies the password or factor. Do not add an IAM password-login endpoint or use the OAuth resource owner password grant for this flow.

The target sequence is: choose an approved Keycloak connection → authenticate on Keycloak → validate the OIDC callback and map only the approved signed Keycloak WebAuthn evidence → opaque selection ticket → select an eligible customer → committed customer-bound session and IAM-signed application JWT/refresh. The non-HTTP flow now composes callback verification, context creation and automatic confirmation: one eligible customer reaches a committed session/JWT/refresh, while multiple customers retain the pending context and return refreshed choices. The confirmation revalidates the choice, commits session/refresh/audit and makes signed credentials available only after commit. No HTTP/DI or browser-cookie handling is wired, and customer selection is never bypassed. The private AMR mapping is not qualified until an application realm enforces WebAuthn UV and emits the marker only for that execution. Other future policies do not change the initial defaults.

### Administrative provisioning and account lifecycle

- V1 remains administratively provisioned, without public self-registration or an IAM invitation workflow. Disable public Keycloak registration for this deployment.
- Create the account through Keycloak's controlled administration UI/API, obtain authoritative issuer/subject evidence, then provision the IAM User and memberships through existing scoped administration. Prove the management-user-ID-to-OIDC-subject mapping; do not guess `sub` from an email address.
- Password setup/reset, email changes, passkey enrollment and recovery stay in Keycloak. Any IdP initialization email is part of its account lifecycle, not an automatic invitation or membership grant in IAM.
- Keycloak and IAM have independent databases; account creation is not a distributed transaction with membership creation. A Keycloak account without a provisioned IAM identity/membership must not obtain application access.
- Keycloak human-account disablement follows [the approved active detection policy](#provider-outage-and-human-account-disablement), not a uniform five-second IdP guarantee. IAM refresh alone is not detection; authoritative status checks and verified notifications only if Keycloak supports them must qualify the nominal five-minute objective. This does not establish password-reset/lost-factor or machine-client-disablement detection promises.

The target V1 process is semi-automatic: an already-bootstrapped operator creates the account in Keycloak's administration, then a controlled tool reads authoritative identity through Keycloak's administrative API and calls existing IAM management endpoints for User/membership creation. Validate that the directory identifier maps to the OIDC subject for the approved client. The tool does not create accounts in Keycloak or process passwords/factors. Keycloak password setup/activation, passkey enrollment, identity mapping and least-privilege management scopes remain to be qualified, without inventing a public IAM invitation workflow. The first IAM operator instead uses the separate controlled bootstrap below.

The first-operator bootstrap is limited to the local `GET /auth/oidc/start` and `GET /auth/oidc/callback` flow. It is disabled unless its complete runtime configuration is supplied, forbidden in production, and requires the exact fixed callback `https://localhost:8443/auth/oidc/callback`. It consumes a state/browser-binding transaction once, verifies Keycloak's response issuer, PKCE exchange, ID-token signature/nonce and configured WebAuthn marker, then atomically writes the one-time operator binding and audit events. It does not issue a session or application token. Before enabling it, configure `IAM_KEYCLOAK_BOOTSTRAP_SUBJECT` to the exact, independently verified OIDC `sub` for the intended operator; never derive it from a name, email or unverified management identifier. The runtime client secret is supplied only through the runtime secret source. Local HTTP provider endpoints are accepted only outside production when `IAM_KEYCLOAK_ALLOW_INSECURE_LOCALHOST=true` and every such endpoint is loopback. The callback has not been tested against a provisioned Keycloak realm and is not ordinary login or public registration.

Use separate least-privilege Keycloak identity-read and IAM management credentials, never administrative secrets in the browser. IAM management calls use the approved operator context established with phishing-resistant authentication; a static universal administrator secret in the tool must not bypass that floor. Define import idempotency and safe resumption after a partial failure; do not create duplicate Users/memberships or repeat a completed creation as a new operation. The Keycloak account may exist while IAM provisioning has failed, but must not grant business access. IAM's committed creations retain their normal audit/outbox requirements.

### Email OTP capability and security policy

Keycloak can use OTP and other factors according to its configured authentication flow. This is a provider capability, not proof that a particular login used a passkey. The IAM verifier currently requires the private WebAuthn AMR marker from [the Keycloak adoption record](19-keycloak-provider-adoption.md); that mapping is not trusted until realm policy and negative flows are qualified.

Keep these uses distinct:

| Use | Meaning |
| --- | --- |
| Password followed by email OTP | An additional login check, weaker than a phishing-resistant passkey. Do not label it NIST-conformant MFA/AAL2. |
| Email code without a password | A passwordless flow, not automatically MFA. General standalone email-only login is not an agreed V1 profile. |
| Email activation/verification code | Address verification, not proof of a second factor on subsequent logins. |

[NIST SP 800-63B-4, section 3.1.3.1](https://pages.nist.gov/800-63-4/sp800-63b.html#ooba) prohibits email for out-of-band authentication under its requirements; that does not prohibit its distinct address-verification/recovery uses. Email codes are vulnerable to phishing and mailbox compromise. If the mailbox can both reset the password and receive OTPs, the recovery path can undermine factor independence. Phishing-resistant authentication, such as a passkey/FIDO2, is mandatory for platform operators and customer administrators; email OTP cannot satisfy that floor or the two initial customers' ordinary-human passkey requirement.

Customer Alpha `1000000001` and Customer Beta `1000000002` both default to **verified phishing-resistant passkey required** for ordinary humans. Initialize these authentication policies through separate controlled IAM administration/configuration seeding, not `ConfigFakeOrganization`/directory existence or duration defaults; connections and memberships remain separately approved/provisioned. Password-only, password/email OTP and generic MFA cannot establish default eligibility. Other future approved customer-policy profiles remain conceptual possibilities, not default V1 profiles or mandatory successful OTP-login release gates.

In such future profiles, OTP requirements are imposed by each customer's approved policy, not offered as a user-controlled per-login bypass. The chosen connection/profile must provide the required proof before that customer can be confirmed. Since the working customer is chosen after OIDC, verify proof against each candidate policy; insufficient evidence rejects eligibility or requires bound authentication. Only explicitly approved connections and verified assurance qualify. Future Entra-only or stronger-factor customers remain unavailable through a weaker local profile even with active membership or matching email. No policy disables the mandatory operator/admin floor.

Phase 0 must validate provider-specific authentication evidence, including `acr`, `amr` and `auth_time` where supported, and its mapping to approved policy. Do not assume those claims are present or that a generic MFA indicator distinguishes email OTP from a passkey. Missing or ambiguous evidence must not satisfy a stronger policy. Define remembered-device/SSO behavior, reauthentication freshness and how selection, switch and application refresh preserve those limits; refresh is not a new MFA event.

### Historical Rauthy source evidence (not the selected provider path)

Source inspection on **2026-12-04** found that Rauthy **v0.38.0** cannot directly establish fresh qualifying ceremony proof from native `amr` plus `auth_time`:

- [`token_set.rs`, ID-token construction](https://github.com/sebadob/rauthy/blob/v0.38.0/src/service/src/token_set.rs#L326-L390) derives `amr: Mfa` from the account's WebAuthn-enabled state, not the actual factor used in this ceremony.
- [Authorization-code grant](https://github.com/sebadob/rauthy/blob/v0.38.0/src/service/src/oidc/grant_types/authorization_code.rs#L183-L199) supplies `AuthTime` from mutable `user.last_login`, falling back to current time, read at token exchange rather than immutable proof bound to this authorization ceremony.

Rauthy v0.38.0 source review found account-derived `amr` and mutable `auth_time`; its isolated standard-configuration run did not qualify the proof profile. The details remain in [the Rauthy spike record](16-rauthy-local-spike-plan.md) and [the historical correction proposal](17-rauthy-ceremony-proof-correction-proposal.md). That proposal is superseded by the Keycloak decision; no Rauthy correction, pin or deployment is authorized by this plan.

The Rauthy runtime result is historical and not an approved V1 provider pin. Preserve opaque `(issuer, sub)` identities for every provider; never impose a UUID parser on human subjects.

### Selected Keycloak evidence mapping and proof gate

Keycloak is selected under [ADR-048](09-decisions-open-questions.md#accepted-architecture-decisions). The verifier requires exact issuer/audience/nonce/signature checks and the configured private AMR marker `urn:ffs2:iam:amr:webauthn-uv`; it maps that marker to the v1 proof (`method=webauthn`, `uv=true`). It does not require the prior Logto-specific `acr` or public `amr` values. **This mapping remains release-gated:** configure the marker exclusively on a required WebAuthn Passwordless execution with UV required, and test that the AMR mapper's exact reference and max-age behavior cannot qualify password-only, OTP, recovery or SSO. See [the adoption record](19-keycloak-provider-adoption.md).

Keycloak `auth_time` is an integer Unix timestamp in seconds. The adapter converts it to the v1 millisecond field without claiming millisecond source accuracy and returns a 1,000 ms resolution value; freshness calculations must conservatively include that resolution and configured clock uncertainty. Unit tests cover signature/issuer/audience/authorized-party/nonce/algorithm and marker mapping. The bootstrap callback remains limited to the audited one-time operator bootstrap; the ordinary non-HTTP flow now composes callback, browser-bound context and confirmation into a session/token for one eligible customer, or returns refreshed choices for several. In the isolated Keycloak POC, positive/negative factor cases including signed UV=false rejection, configured mapper max-age behavior, refresh, and one existing-SSO reauthentication are observed. The internal token verifier/session check is not wired into an HTTP guard; broader SSO/recovery, browser TLS trust, successful-callback replay, ordinary IAM session/login integration and physical-browser qualification remain open, so the overall proof/release gate stays closed.

For V1 passkey defaults, remembered-device/SSO and recovery paths must not manufacture qualifying passkey evidence from a weaker ceremony. The current authorization request sends `prompt=login` and `max_age=0`, but their Keycloak behavior and provider refresh effects on `auth_time` still require live qualification. IAM independently enforces freshness at the sensitive-effect decision point.

## External identity rules

- Key Users by validated `(iss, sub)`, never by email.
- Same email at different issuers produces separate Users.
- A known identity can have memberships in multiple customers only when it satisfies each customer's configured authentication policy.
- An Entra directory tenant identifier is not an application `TenantId`. Never conflate these namespaces.
- A Google issuer may serve identities for many organizations. Domain hints, email domains, and UI customer selection are not authorization proofs.
- Provisioning identities/memberships is administrative. An unknown external identity does not obtain access just because OIDC authentication succeeded.
- Administrative provisioning must use authoritative issuer/subject evidence. Define how operators obtain this evidence without relying on a guessed email mapping.

## Browser login sequence

1. SPA lets the user choose an approved Keycloak connection in V1; multiple connection records remain supported. Future Entra/Google adapters can extend the chooser. A provider brand alone may not identify a future Entra directory/client configuration; use controlled routing, never unrestricted discovery.
2. IAM starts Authorization Code with PKCE S256, state, and nonce. This chooses an authentication connection, not yet the working customer.
3. Store short-lived, single-use login transaction state with approved connection, expected issuer, redirect target, nonce, PKCE context and browser binding.
4. On callback, validate the exact expected issuer, signature algorithm, audience/authorized party, state, nonce, time claims, and provider-specific rules.
5. Resolve an existing active User and transactionally create a short-lived customer-selection context with its creation audit/outbox. Set its high-entropy opaque ticket in a Secure/HttpOnly cookie only after commit, then return to the selection screen. Do not issue a business JWT or application refresh credential yet.
6. With this ticket, determine active customer memberships compatible with the verified identity and authentication policy. If exactly one customer is eligible when the flow starts, automatically confirm it through the same protected completion use case; if several are eligible, display the list for user selection; if none is eligible, create no session. If another customer becomes eligible after the current flow starts, do not interrupt the flow to present the new choice; it can be offered next time. The final transaction rechecks the chosen customer's eligibility and all security state, but does not reject solely because the eligible-customer count increased.
7. At confirmation, recheck ticket, User security version, membership, customer/tenant state and authentication policy. Atomically consume the selection context and persist session, refresh family, creation audit and outbox; apply global switch rules when replacing a working customer.
8. Only after commit, return the application JWT in an HTTPS response, install the application refresh cookie and clear the selection cookie. No credential belongs in a redirect URL.
9. SPA holds the short-lived application JWT only in memory. The refresh credential is a Secure/HttpOnly cookie issued by IAM.

Never use an OIDC ID token as a general business API access token. External OIDC authenticates a person; the application JWT identifies the IAM session/context.

## Opaque customer-selection ticket

This internal IAM credential is not a standard OIDC token or a customer-less business session. Store only its digest in a durable temporary context with User, verified connection/proof metadata, security version, browser binding, expiry and consumed/cancelled state. Do not store raw credentials or unnecessary external tokens in that context.

The ticket permits only listing eligible customers, confirming selection and cancelling the flow. It is rejected by business gRPC methods, management endpoints and application refresh. Use strict credential separation; never accept any valid IAM cookie/token as equivalent to a business JWT.

Listing may be repeated within the short validity window; successful confirmation consumes the ticket once, transactionally with session creation. Concurrent submissions cannot create multiple sessions. After a lost confirmation response, use normal refresh if a usable new refresh cookie was received; otherwise start a new OIDC login. Never retry by reconsuming the old ticket, reusing a revoked epoch or reviving an old session. No new recovery credential, confirmation retry-idempotency or grace protocol is approved.

Every eligible-customer list follows [the approved numbered-page contract](05-contracts.md#numbered-page-list-contract): first/default `page: 1`, default `page_size: 25`, accepted integer sizes `10`–`100` inclusive; reject invalid values, never clamp. Safe `id`/`label` information and totals describe only the current User's compatible memberships, filtered before paging/counting. A short or last page can return fewer than `10` items. Determine single-customer eligibility from the whole authorized set, never the number of items in one page: a one-item last page with other eligible customers on earlier pages still requires explicit selection. Recheck permissions for each current-state request and return coherent items/totals; there is no cross-page snapshot or permanently trusted list. Labels never establish membership, provider compatibility or an authorization scope.

Protect confirmation/cancellation with Origin/CSRF checks. Expiry, User suspension and changed security version invalidate the context. It has no refresh capability and does not contain a permanently trusted customer list.

The selection list requires the authentication proof to satisfy each customer's approved connection/issuer/client/assurance policy; the same issuer alone is insufficient. If another connection is needed, restart a bound OIDC transaction; if issuer/sub changes, resolve a distinct User rather than merging identities.

A preferred eligible customer may be proposed when several are eligible, but must still pass confirmation checks. When exactly one is eligible at flow start, automatically confirm it with the same rechecks and atomic transaction. If a second becomes eligible during asynchronous preparation, keep the current flow and chosen customer; do not interrupt it or present the new option until the next opportunity. List/GET operations never create a business session; use the CSRF/Origin-protected confirmation/completion mutation even if the UI does not ask for a click. Do not create a synthetic fallback/global customer to avoid selection or query its configuration. The approved V1 fake supplies normal fixture references, not a shortcut around these checks. Numeric IDs starting with `0` are system-customer IDs and are not used by the fake defaults; neither that prefix nor a label grants authority. The ticket's global startup lifetime defaults to `PT5M`, with explicit minimum `PT1S` and maximum `PT5M`, independently of customer-bound durations. Preferred-customer presentation and other provider/directory chooser UX remain phase-0 contracts.

## Application credentials

The V1 customer access token uses the minimal claims `iss`, `aud`, `sub`, `sid`, `cid` (customer ID), `epoch` (User security epoch), `iat`, `nbf`, and `exp`; its protected header is `alg=RS256`, configured `kid`, and `typ=JWT`. Issuer and single audience are trusted runtime configuration; the private signing key is injected from secure configuration and is never stored in source or audit data. `nbf` equals `iat`, and `exp` is capped by the current durable session idle/absolute deadlines and the one-hour JWT maximum. An internal verifier requires the exact claim/header set, trusted key ID, RS256, exact issuer and single audience, and strict timestamps; an application use case then checks active session, User epoch/status, membership/customer status and token-to-session deadline binding without updating activity. Internal refresh now signs a replacement token before single-use rotation and rechecks its issue/expiry bounds in the write transaction; failed signing or an already-expired speculative token does not consume refresh. Refresh does not record session activity and cannot extend the persisted absolute deadline. Internal signing and verification configurations are wired as described below; the trusted local verifier keyring can include current and retiring public keys. Public JWKS publication/distribution, HTTP guard wiring and full authorization remain unimplemented. Controlled internal key-pair reload is available via SIGHUP when a trusted runtime manifest is configured; it does not write IAM audit/outbox data.

Internal signing uses the all-or-none settings `IAM_CUSTOMER_ACCESS_TOKEN_ISSUER`, `IAM_CUSTOMER_ACCESS_TOKEN_AUDIENCE`, `IAM_CUSTOMER_ACCESS_TOKEN_KEY_ID`, and `IAM_CUSTOMER_ACCESS_TOKEN_PRIVATE_KEY_FILE`. The last setting must be an absolute path to a PEM RSA private-key file of at least 2048 bits; the file must be regular and have no group/other permission bits. The application parses the key into a process-local `KeyObject` and clears the read buffer. Verification uses the shared issuer/audience plus `IAM_CUSTOMER_ACCESS_TOKEN_VERIFICATION_JWKS_FILE`; any partial verifier configuration fails startup without reflecting configured values. The absolute local JWKS file is limited to 64 KiB and 1–16 exact public RSA JWK entries (`kty`, `kid`, `use`, `alg`, `n`, `e`), all pinned to `use=sig` and `alg=RS256`. If the signer is configured, its `kid` and derived public key must match a keyring entry. The keyring is loaded from local files at startup and, in runtime-manifest mode, on explicit SIGHUP without remote fetch. Atomically select the new signer together with a keyring containing the new and retiring public keys; retain the retiring key for the one-hour maximum token lifetime plus rollout/skew margin, then select a keyring without it and reload again. With all access-token configuration absent, the signer and internal authenticator are unavailable; partial or invalid settings fail startup. The verifier and state-checking authenticator are available only as internal DI providers: public JWKS publication/distribution, HTTP guards and full authorization remain outstanding.

Do not place the full role/permission catalog or an unbounded tenant list in each JWT. IAM resolves effective access from current state. The customer claim is validated against the persisted session, not trusted by itself.

Every BC API validates the IAM JWT locally before making an IAM gRPC authorization call. An invalid signature, issuer, audience, time claim, algorithm, or unknown signing key is rejected at the API boundary without an IAM call. A valid JWT is not itself an authorization decision: the API forwards it to IAM for the role/right check. JWT validation must enforce:

- Algorithm allowlist; no `none` or algorithm selected solely from token content.
- Trusted issuer, intended audience, bounded clock skew and token length.
- Known signing key and safe JWKS refresh behavior.
- Required claim shape and signed-claim integrity. IAM binds `sub`/`sid`/`cid`/`epoch` to the current persisted session and checks session status, membership, customer/tenant status, and User epoch during the gRPC authorization check.

Each API needs trusted verification-key distribution and safe refresh/rotation behavior. Cache of JWKS/signing keys is separate from the optional R51 BC authorization cache.

### Customer-bound duration configuration

Resolve each duration through the application configuration port `getConfig(customerId, namespace, key, defaultValue: string)`, using `bc-iam` and independent `PT1H` defaults for JWT, refresh, idle and absolute timeout. See the approved exact keys and default-only adapter in [the configuration/duration contract](13-configuration-duration-contract.md). A real Config BC adapter is a future integration, not a V1 dependency.

Configuration namespaces are slugs and keys are `UPPER_SNAKE_CASE`. The future Config BC owns requested-customer → common `"*"` → supplied `defaultValue` resolution on absence; IAM makes one call without duplicating fallback. The configuration-only `*` marker is never a business CustomerId or session/RBAC context. Global operator-duration/ticket startup settings and mandatory security floors remain unchanged. Global infrastructure audit retention instead uses explicit `getConfig("*", "bc-audit", "AUDIT_RETENTION", "P30D")` for all events, without customer overrides or a separate no-customer startup policy.

Validate and resolve ISO 8601 strings before using them; invalid or excessive durations must not silently become a permissive security policy. Resolve customer settings only after a real customer is known, and before database transactions. The selection ticket uses its separate global setting. The global operator context uses the same four independent `PT1H` defaults and the same caps as customer-bound sessions, without the customer port or a fictitious customer. Provider-side email OTP expiry/SSO settings remain separate.

JWT and refresh expiration must be capped by session validity. Persist the absolute deadline at session creation; refresh rotation, activity and restart cannot extend it. A refreshed JWT may reach the current durable idle deadline, but never exceed the original absolute deadline or its one-hour maximum. With all four defaults at one hour, refreshing does not buy another hour past the original absolute expiry. Session/epoch and idle-expiry checks still apply to every protected operation, so a one-hour JWT never implies one hour of stale authorization or changes the nominal five-second revocation objective.

Every authorized protected application call persists activity in a short local transaction, without coalescing. Automatic refresh, denies, introspection, unrelated probes and health/readiness do not count. IAM records allow, not the business BC's eventual result. Revalidate current unexpired session/epoch before activity; enforce monotonic `last_activity` updates and unchanged absolute expiry. The approved SQLite linearization contract re-reads the session and User epoch in the write transaction, updates `last_activity = max(previous, now)` and `idle_expiry = min(absolute_expiry, now + resolved_idle_timeout)`, and treats commit order against revocation/switch as authoritative. If activity persistence fails, reliably verifiable valid access may continue under the existing exception, but no RAM-only/non-durable idle extension is allowed: the previous durable deadline remains authoritative. With all four defaults at `PT1H`, the absolute one-hour limit can expire a session regardless of activity.

The activity linearization and SQLite transaction/version-fencing contract is approved; the current repository implements customer-session persistence and a non-HTTP application service that samples the clock inside the transaction. End-to-end authorization integration and race/load qualification remain outstanding. Effects of future configuration changes on existing sessions remain open. Distinguish configuration absence from remote failure; future outage fallback/cache/update semantics need a separate explicit decision. The new configuration BC is not covered automatically by the existing IAM/organization five-second synchronization guarantee.

### Duration units, calendar arithmetic and bounds

Session-duration settings support positive integer elapsed-time units only: weeks, days, hours, minutes and seconds. Calendar years and months are not accepted for session settings. No session-duration setting may exceed `PT720H` (720 elapsed hours); the existing, stricter per-setting maxima below remain in force. Fractions and subseconds are never supported. Positive durations have whole-second precision; a one-second minimum for session settings is a technical consequence of positivity/precision, not an additional explicit user-selected minimum.

The general duration parser and global audit-retention setting retain positive integer ISO 8601 years/months/weeks/days/hours/minutes/seconds. Audit years/months use UTC calendar arithmetic from a reference instant, clamping invalid target days to month end; do not substitute fixed 30-day months or 365-day years. The approved session activity timing/version-fencing contract is separate from duration parsing and remains subject to end-to-end qualification. See [the configuration/duration contract](13-configuration-duration-contract.md).

| Setting | Default | Approved minimum | Approved maximum |
| --- | --- | --- | --- |
| Application JWT lifetime, customer or global operator | `PT1H` | Positive, whole-second precision | `PT1H` |
| Refresh lifetime, customer or global operator | `PT1H` | Positive, whole-second precision | `P7D` |
| Idle timeout, customer or global operator | `PT1H` | Positive, whole-second precision | `PT24H` |
| Absolute timeout, customer or global operator | `PT1H` | Positive, whole-second precision | `P7D` |
| Overall ceiling for any configured session duration | — | — | `PT720H` (stricter per-setting maxima above still apply) |
| Global customer-selection ticket | `PT5M` | `PT1S` | `PT5M` |
| Global infrastructure audit retention, all BCs/customers | `P30D` | `P1D` | `P1Y` |

Audit's `P1Y` cap uses the same UTC calendar rules, not a fixed 365-day substitution. Audit retention is infrastructure configuration, not a functional customer setting: one global `bc-audit` value covers customer, platform, unauthenticated and no-customer events. Its `P30D` default and `P1D`–`P1Y` bounds are technical validation rules; there is no customer override or separate no-customer policy. NATS retention remains independent global deployment `P7D`, never a customer lookup.

## Refresh rotation

- Generate high-entropy opaque refresh credentials; store only their cryptographic digest.
- Associate each credential with a session, refresh family, generation, expiry, and consumed/revoked status.
- Consume the old credential and create the successor atomically; at most one refresh can win for the same generation.
- Treat reuse of a consumed credential as replay; revoke **only the affected refresh family and session**, not all sessions of the User. Customer switch remains the separate global revocation operation.
- Coordinate SPA refresh strictly across browser tabs: **one rotation in flight**. The exact browser mechanism remains to implement; server single-consumption/replay enforcement is mandatory even with coordination.
- A lost refresh response may require a new OIDC login. No retry idempotency, grace window or recovery credential is approved; do not replay the consumed refresh credential.
- Apply Origin/CSRF protections to refresh, logout, and cookie-authenticated mutations. SPA/IAM routes **must share one HTTPS origin behind a reverse proxy in V1**, as approved; Keycloak need not share that origin. Keep Secure/HttpOnly cookies, JWT memory storage and public Swagger security unchanged. No actual hostname is supplied; production proxy certificates belong to Ops/Infra.
- Never store JWTs or refresh credentials in localStorage/sessionStorage or logs.
- A refresh cannot revive a globally revoked User epoch or a removed customer membership.
- An automatic refresh does not update application activity or the timestamp of the last verified phishing-resistant authentication. It cannot revive an idle-expired session or extend the existing absolute deadline.
- Ordinary successful refresh has no separate required audit event. Rotation still changes durable state and must fail if its required writes cannot commit; replay denials and resulting revocation, as well as session creation, remain audited.

## Customer-session logout

The internal logout use case authenticates the current IAM access token and revalidates the token/session/User/customer/membership state at its transaction effect point. It revokes only the authenticated session and its refresh family; other sessions for that User remain active. The session transition and its dedicated `session.customer.logout` audit/outbox event commit atomically. Denials use `session.customer.logout_denied`; unauthenticated attempts omit actor/subject/customer scope, while post-authentication state races may include the resolved User actor/subject and customer scope. Neither event includes a session identifier or credential. Replaying a token after logout is unauthenticated and cannot emit another success event. This internal slice does not clear a browser cookie, end the provider SSO session, or expose an HTTP endpoint.

## Global customer switch

1. Authenticate the current access token against its persisted session, then recheck its expiry at the transaction effect point. Verify the target customer's active membership, the exact configured OIDC connection ID bound to the session and its trusted issuer, the target's active connection approval and assurance policy, and a fresh phishing-resistant proof.
2. Use the token's User security epoch as the expected version so competing or stale switch attempts cannot advance it twice.
3. In one transaction increment the User epoch, revoke every prior session and refresh family for that User, and create a new immutable session bound to the target customer and incremented epoch. Never mutate or reactivate the source session.
4. Commit the new-session audit plus one `session.customer.switched` event/outbox with fixed `previousCustomerId` and `targetCustomerId`; do not emit one `session.customer.revoked` event per old session. Do not claim success before commit.
5. Invalidate relevant RAM entries and ensure stale cache fills cannot restore the old epoch.
6. Issue/return credentials for the committed new epoch. A switch to the already active customer is a no-op with no mutation or event.

The non-HTTP application slice implements the authentication, target-policy checks, proof freshness, source-token expiry recheck, epoch fence, global session/family revocation, replacement session, refresh credential, access token and transactional audit. A new session stores the trusted OIDC connection ID; a later switch also uses the issuer from trusted runtime configuration when checking the target approval, rather than inferring it from any identity linked to that User. Existing sessions migrated with no connection ID fail closed for switching and require a new login/session. This does not expose a route or implement cache invalidation, cookie transport, browser coordination, or end-to-end revocation qualification.

This affects all devices of the same internal User. Older JWT signatures can remain valid, but session/epoch checks reject them after the switch transaction commits.

If the switch response is lost, use normal refresh only with the usable new refresh cookie if received; otherwise start a new OIDC login. Do not reuse the previous revoked context, reconsume a selection ticket or introduce a new recovery-credential protocol.

If the target requires a different issuer/sub, use a separate login instead of an identity-changing switch. The user experience for signing out the old identity before that login remains to be specified; there is no automatic global account linkage.

## Machine principals and two-credential rotation

Machine principals are customer-bound, with explicit customer/tenant permissions. They do not use browser refresh cookies or end-user sessions.

### V1 machine client-credentials semantics (approved; Keycloak profile pending)

The V1 semantic contract is approved: each consuming business BC has an exact resource audience, and access-token scopes map to exact permission identifiers as a ceiling over IAM RBAC, never as an authorization grant. The remaining provider-profile details below are not implementation approval: machine tokens, provider-integrated client verification, and machine routes do not yet exist. Keycloak remains the selected authority, separate from the human OIDC client profile.

- **Token and issuer:** accept only an access token from an explicitly approved machine issuer. The V1 Keycloak profile is proposed to use signed JWT access tokens verified locally against the preconfigured issuer/JWKS trust; do not accept an ID token, opaque token, or issuer/JWKS URL taken from an unverified token. Check signature using a configured algorithm allowlist, exact `iss`, `exp`, `nbf` when present, and the receiver-specific audience. Token lifetime, clock-skew bounds, algorithm, and Keycloak signing-key rotation still require a provider profile and qualification.
- **Audience/resource (approved 2026-12-15):** each consuming business BC has one stable, exact resource identifier. A machine token is issued for only that BC resource, not a shared wildcard or a generic IAM audience. The API validates its configured resource locally. IAM independently validates the forwarded token and derives the expected resource from the caller BC identity authenticated by mandatory gRPC mTLS; it must not trust a resource/audience supplied in the request body. The resource identifier format and exact Keycloak audience mapper remain to be frozen and tested.
- **Machine identity:** resolve the exact pair `(approved issuer, verified OAuth client identifier)` to a registered active client binding. Do not use an arbitrary `sub`, email, service-account username, or caller-supplied client ID as the machine identity. The exact signed Keycloak claim that carries the client identifier (for example, `azp` or `client_id`) is deliberately not chosen until the selected Keycloak release/profile is tested. Human `(issuer, sub)` bindings remain a separate identity type.
- **IAM principal and customer:** a binding resolves to one active IAM `ServicePrincipalId`, which is permanently bound to exactly one `CustomerId`. Deactivation or customer transfer must not silently retarget that principal; any future transfer requires a separately approved, authorized, and audited lifecycle. The request's customer cannot override the binding. Tenant access requires explicit tenant-scoped IAM assignments and a currently active tenant under that customer; a valid token or customer membership alone grants no permission.
- **OAuth scopes and IAM permissions (approved 2026-12-15):** the access-token `scope` claim is an upper bound on operations, not an authorization grant. Each scope maps exactly to an imported/approved permission identifier for the receiving BC; no wildcard, implicit action implication, customer ID, tenant ID, or `openid`/human-login scope is accepted as a business permission. The operation must be covered both by the verified token scope and by the principal's current IAM role assignment at the requested customer/tenant scope. IAM remains authoritative for active state, catalog approval, roles, explicit Deny, and target scope; missing, unknown, or insufficient scope fails closed. The precise Keycloak claim/mapping and serialization still require provider qualification.
- **Separate service authentication:** a BC's mTLS identity authenticates that BC to IAM; it does not identify or authorize the customer machine. Conversely, the external machine access token does not authenticate the BC's gRPC caller. The API verifies the token before making an IAM rights call, and IAM independently verifies the token and its machine binding.
- **No human-session semantics:** machine tokens do not create or represent a User, browser session, refresh-cookie family, customer-switch context, or phishing-resistant human proof. They cannot call human login/session flows or inherit User permissions.

The provider qualification must establish the exact client-identity claim and its stability, the audience and scope mappers, the signing algorithm/JWKS behavior, token lifetime/skew, and supported client-authentication/rotation behavior. These are provider integration gates, not changes to the approved audience/scope semantics.

### Credential rotation

IAM never stores the machine client's private secret merely to validate signed access tokens. A token identifies the OAuth client, not which of that client's secrets was used; IAM therefore cannot selectively reject tokens minted with one of two secrets for the same client. If retirement must immediately stop acceptance of the old client identity while another remains active, use two distinct OAuth client identities bound to the same ServicePrincipal/customer during the overlap, then retire the old IAM binding. In either model, a removed binding prevents IAM authorization even while an already-issued token remains cryptographically valid.

Support a rotation overlap of at most two active client identities/bindings per ServicePrincipal:

- If the IdP supports two simultaneous secrets/keys for one OAuth client, they share one client identity/binding; retiring one secret stops future token issuance with it, but IAM cannot identify or selectively reject tokens already issued with that secret.
- Otherwise register two OAuth clients and bind both verified client identities to the same IAM service principal/customer.
- Track binding state and validity windows; bound the active overlap to two and prohibit customer reassignment.
- Rotate: create the new credential/client, register its binding when it has a distinct client identity, test it, migrate callers, then retire the old credential/client and remove the old IAM binding when selective binding retirement is required.
- Existing tokens from a retired secret may remain cryptographically valid. Removing the IAM binding makes the application stop accepting that client identity; key rotation alone is not token revocation.

Qualify Keycloak machine-client credential rotation before promising dual-secret support. The fallback is dual clients, not a homemade OAuth2 authorization server.

**Internal IAM lifecycle slice:** IAM can now create a customer-bound principal with its first exact issuer/client-identifier binding, add a second distinct binding for overlap, and retire a binding terminally, with transactional audit/outbox. These use cases accept an exact client identifier already resolved by a trusted registration caller; they do not prove the identifier from a Keycloak token, authenticate/authorize the caller, store client secrets, or expose an API. They are not machine-token support.

## Transport and operator security

OpenAPI and Swagger UI are publicly readable in V1, as explicitly approved. This exposes API descriptions, not live User/Customer/Tenant directories or credentials. Swagger-initiated calls still obey normal authentication, RBAC, Origin/CSRF and recent phishing-resistant authentication requirements; public documentation never disables them. Use synthetic examples only and do not persist authorization tokens in browser storage or send credentials to external documentation/validation services.

- HTTPS for public HTTP; **mTLS is mandatory in V1 for inter-BC gRPC service callers**, independently of any forwarded User credential or external machine OAuth token. Verify per-BC certificate identity and enforce an explicit method/action allowlist; an internal network is not an authentication boundary. Test the actual TypeScript client.
- Ops/Infra supplies production certificates and trust material. No IAM CA or certificate-issuance automation is implied. Exact certificate-to-BC trust binding and allowlist representation remain technical contracts; customer business machines keep external OAuth2 `client_credentials` unchanged.
- NATS credentials and subject permissions separate organization publication, IAM consumption, and audit publication.
- Operator login has its own trusted connection and explicit administrative permissions. It does not bypass tenant business checks.
- APIs cannot remove/suspend/demote the last active platform operator, including indirect User/binding/role effects; enforce transactionally under concurrency, with no approved exception. Active IAM state does not prove Keycloak factor usability: external disablement can still lock out. One-time bootstrap completion never reopens for recovery; no local break-glass/recovery feature is approved. Last-customer-admin authorized-operator override remains unchanged.
- V1 business catalogs are versioned JSON manifests imported by an authorized platform operator, with validated BC namespace/scopes and explicit available-catalog/scope approval per customer. No auto-grants/remote publication or IAM administrative-namespace overwrite/operator-capability grant; reject entire import if removed permissions remain role-referenced. Operator first removes references through authorized/audited flow.
- The first IAM operator is initialized once through the controlled local Keycloak callback after account/passkey creation and authoritative issuer/sub verification. The configured exact OIDC subject must match before the atomic identity, operator binding and required audit/outbox writes. This is not ordinary login or public registration; no shared/default secret or startup-config automatic regrant is allowed. Concurrent retries cannot regrant a revoked/demoted operator, and completion never reopens. Subsequent operator authentication retains its mandatory floor. Local callback exposure and recovery procedure remain release gates.
- Require phishing-resistant authentication, such as passkeys/FIDO2, for operators and customer administrators; the IdP enforces the ceremony and IAM validates suitable trusted proof. Generic MFA/email OTP is insufficient. Customer configuration cannot downgrade the requirement; provider claim mappings, bootstrap enrollment and recovery must be validated before release.

### Recent authentication for sensitive administration

Only the **most sensitive API operations** require qualifying phishing-resistant authentication aged **less than `PT5M`**:

- Role, role-permission and role-assignment changes, including creation/deletion, grants/revocations, explicit self-assignment, and creation/modification/deletion of role-attached `Deny` rules.
- Administrator removal, including effective suspension/demotion through User, membership or role changes.
- Approved authentication connection and authentication-policy configuration.
- Machine credential/client-binding registration, rotation and retirement.

Classify the operation's actual effects, not its HTTP verb or endpoint name: another endpoint affecting these roles, administrator status, connections or bindings cannot bypass the check. Other ordinary management mutations require a valid strong session and RBAC but **not** this extra five-minute check; reads also do not require it. The controlled offline first-operator bootstrap is a separate initial trust step, not an ordinary API operation needing an already-existing operator.

Technical effect-based classification maps catalog imports and per-customer catalog/scope availability approval changes to sensitive permission-configuration effects requiring the same less-than-`PT5M` verified proof and transactional security-mutation audit. This is implementation mapping of effects, not a new blanket user-selected recent-proof rule for all management writes. Freeze exact manifest/version/hash/retry/scope-change contracts separately; catalog ownership remains with the business BC.

This threshold is independent of the global selection-ticket `PT5M` lifetime and the four customer-bound `PT1H` defaults. It is an additional check, not permission to bypass RBAC, last-admin protection, current session validity or User epochs. Required security-mutation audit is broader than this freshness classification.

Record the time of the actual verified qualifying authentication event, not JWT `iat`, application refresh time or a generic MFA/SSO response timestamp. Validate trusted provider-specific factor/freshness evidence; `auth_time` alone does not prove which factor was used or when a qualifying ceremony occurred. Missing, ambiguous or stale proof cannot authorize the sensitive operation. Require a bound OIDC reauthentication/step-up and recheck authorization before performing it; IAM/tool never collect passwords or factors.

Bind the new proof to the same expected User/issuer/sub, approved connection, browser/operator context and current security version; an identity change is a separate login, not an assurance upgrade. Reauthentication must not silently revive an expired/revoked context or extend an existing session's absolute deadline. Freeze provider mappings, clock-skew handling and the proof-update/retry protocol in phase 0; operation classes are approved above. The provisioning tool's calls require the extra check only when their actual effects enter these classes, and cannot bypass it with a static universal administrator secret.

## Revocation policy boundaries

The five-second objective applies end-to-end to IAM and organization changes in nominal operation. A local bounded BC authorization cache is **optional per BC/use case**, not a universal V1 obligation. For the agreed protected-request flow, each BC first verifies the JWT locally; an invalid JWT is rejected without an IAM call, while a valid JWT proceeds to IAM for the role/right check. IAM revalidates current session/context/expiry/revocation/epoch before durably recording authorized-call activity. An optional cache cannot bypass a required IAM check; no autonomous/offline allow or RAM-only idle extension.

Organization/projection delay, IAM RAM age and any BC authorization-cache age share **one five-second budget**, not five-second TTLs per layer. A hit cannot be trusted from BC-declared `allowed=true`; deny, unknown scope or current permission-version mismatch invalidates it. Cached negatives must be rechecked/reported to IAM so processed denials retain required healthy audit. Exact TTL, trusted decision receipt/state binding and RPC shape remain technical proposals; no new method/protocol is approved. Measure commit-to-last-allowed-request latency under a defined load, not an unverified cache guarantee.

Overload uses fast explicit technical rejection at bounded admission before authorization evaluation, with temporary HTTP/gRPC failure status. Never fabricate allow or ordinary `allowed=false` success, and never silently drop/sample required creation/security-mutation/processed-denial audit while healthy. Pre-evaluation capacity rejection is not an authorization deny. Numeric limits/status mapping need qualification; no V1 waiting-queue policy is required.

The V1 Organization source is an integrated default-value fake, not a deployed remote BC. Qualify IAM revocation and simulated Organization changes, but label that coverage as simulated; a static fake does not prove real source outbox, network, snapshot or end-to-end Organization propagation. The nominal integration objective remains applicable when a real source is introduced.

During organization synchronization outages, continue with the last known projection by the accepted availability policy, clearly mark degraded state, and do not claim the nominal objective still holds.

### Provider outage and human-account disablement

During Keycloak outage, **existing valid, reliably verifiable IAM human sessions and normal IAM refresh continue**, subject to current RBAC, memberships, epochs, reliable state, required committed rotation writes and existing idle/absolute/credential deadlines. No absolute extension or new qualifying proof is created by outage/refresh. New OIDC login and reauthentication are unavailable; stale/missing qualifying proof blocks sensitive operations. Do not require a live Keycloak availability probe on every business call solely to keep valid local sessions available. The storage-write failure exception remains separate: no successful refresh without durable rotation and no RAM-only activity extension.

For **Keycloak human-account disablement**, use verified notifications **only if Keycloak supports them and their authenticity is qualified**, plus **periodic authoritative provider account-status checks**. The approved **nominal end-to-end maximum is five minutes** from provider disablement to blocked IAM human sessions while IAM/provider are healthy; this is an unmeasured objective, not a guaranteed bound during provider outage or status-synchronization failure. It is distinct from the IAM/Organization five-second budget, global selection-ticket `PT5M` and strictly less-than-`PT5M` proof age. Check frequency must fit the complete detection/revocation/cache budget, not silently allocate five minutes to each component.

Once disablement is authoritatively confirmed, keep that identity blocked even during a later provider outage. Persist its session/epoch revocation with the required status-mutation audit/outbox in one local transaction; do not falsely report a committed revocation on write failure. Provider reenablement never revives old revoked sessions. Last-operator API protection does not turn an externally disabled identity into a usable operator.

Bound periodic scans to registered/active IAM human identities, using least-privilege administrative status-read credentials and trusted exact issuer/sub mapping, never an exposed unrestricted provider directory or full account-creation automation. Network calls occur **outside** database transactions. Exact notification support/authentication, administrative API/scopes, scan cadence, status/revision/cache freshness and stale-result fencing must be proposed and qualified technically. Do not assume Keycloak administrative disablement sends back-channel logout. This human-account policy does not approve a machine OAuth-client-disablement protocol or uniform five-second IdP bound.
