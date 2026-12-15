# Keycloak proof of concept

This isolated Docker Compose project runs Keycloak for local evaluation. It does not modify or depend on the repository's main Compose project.

## Start

The local `.env` file contains the bootstrap administrator password. It is ignored by Git and must not be committed or shared.

```sh
cd poc/keycloak
docker compose up -d
docker compose ps
```

To run a **separate qualification instance** without reusing the existing POC container or named volume, use a different project and loopback port:

```sh
KEYCLOAK_HOST_PORT=18081 docker compose -p ffs2-keycloak-passkey-test up -d
```

Both forms use the local ignored `.env` file. For a fresh checkout, create it from `.env.example` and replace the placeholder with a newly generated local administrator password; never commit or share the file. The isolated qualification instance stores state in its own named volume and is available at `http://localhost:18081`.

Open the administration console at <http://localhost:18080>. The temporary bootstrap administrator username is `admin`; its generated local password is stored in `.env`. Before relying on this instance long term, create a permanent administrator and then remove the temporary bootstrap account, following the [Keycloak admin bootstrapping guidance](https://www.keycloak.org/server/bootstrap-admin-recovery).

## Stop

```sh
docker compose down
```

The named `keycloak-data` volume is retained by this command, so the local realm data survives a normal stop and restart.

For the isolated passkey qualification project, stop only that project with:

```sh
KEYCLOAK_HOST_PORT=18081 docker compose -p ffs2-keycloak-passkey-test down
```

Do not add `-v`; its dedicated realm volume is retained for the next run.

## Scope and limitations

- The image is pinned to Keycloak `26.8.2`.
- The server uses Keycloak development mode and its embedded development database. It is for local evaluation only, not production.
- The HTTP listener is bound to loopback only. The canonical local issuer is `http://localhost:18080/realms/<realm>`; localhost is suitable for browser-based WebAuthn development, but this is not a production hostname or TLS setup.
- A persistent Docker volume stores local Keycloak state. Do not remove it unless you explicitly intend to erase this POC's realm data.
- Startup imports [`realms/iam-passkey-test-realm.json`](realms/iam-passkey-test-realm.json) into the separate `iam-passkey-test` realm. A fresh qualification project imports it automatically; Keycloak skips an already-existing realm on restart, so editing the file does not update imported state. The file contains no user, password, client secret, or service account.
- The public `ffs2-iam-passkey-test` client is limited to Authorization Code + PKCE S256 and one loopback callback. Its browser-flow override requires username then passwordless WebAuthn, with user verification and discoverable credentials required; it has no cookie, password, OTP, recovery-code, or broker fallback. The stock realm flow remains available for the test user's initial passkey enrollment through the account console.
- The current isolated runtime also has a separate confidential client, `ffs2-iam-bootstrap-test`, for bootstrap callback qualification. It is Authorization Code + PKCE S256 only, has the fixed redirect URI `https://localhost:8443/auth/oidc/callback`, uses the required WebAuthn flow and `basic` scope, and has no service account. Its generated client secret is stored locally with mode `0600`; it is not in this README or the imported realm JSON. A fresh qualification runtime must provision this client and its runtime secret separately.
- The client explicitly includes Keycloak's `basic` default client scope. On Keycloak 26.8.2 this scope provides the `auth_time` session-note mapper; omitting it caused the first signed-token validation attempt to fail because `auth_time` was absent.
- For recovery-code enrollment in the isolated Account Console, the built-in realm `browser` flow currently has `Recovery Authentication Code Form` set to `ALTERNATIVE`. This change does not affect the qualification client's `iam-passkey-required` override, which still contains only required username and WebAuthn Passwordless executions. Reapply this setting through the Admin Console when recreating the realm from a fresh import.
- The Keycloak AMR mapper emits `urn:ffs2:iam:amr:webauthn-uv` only from the successful WebAuthn Passwordless execution. Its reference max age is explicitly 300 seconds. In Keycloak 26.8.2, the completed execution time is stored in integer seconds and the mapper accepts it inclusively while `executionTime + maxAge >= now` ([`AuthenticatorUtils`](https://github.com/keycloak/keycloak/blob/26.8.2/services/src/main/java/org/keycloak/authentication/authenticators/util/AuthenticatorUtils.java), [`AmrUtils`](https://github.com/keycloak/keycloak/blob/26.8.2/services/src/main/java/org/keycloak/protocol/oidc/utils/AmrUtils.java)). The live probe aligned with that boundary: the marker was present at `iat-auth_time=300` and absent at 301. Since the token does not expose Keycloak's internal execution-completion note, this is corroborating runtime evidence, while the pinned source establishes the exact comparison. This does **not** make the marker proof by itself: conservative IAM freshness can expire first, and every sensitive use case must validate freshness independently. Nor does it qualify SSO/refresh behavior in general.
- `apps/iam/scripts/keycloak-passkey-poc.mjs` runs a loopback-only browser authorization-code + PKCE check, validates the signed ID token with the discovered RS256 JWKS, and prints sanitized claims only. It never writes or prints tokens. Run it from the repository root with `KEYCLOAK_POC_ISSUER=http://localhost:18081/realms/iam-passkey-test node apps/iam/scripts/keycloak-passkey-poc.mjs`; use `--timeout-seconds=90` for expected negative attempts. The `/start` entry point is single-use: later requests return HTTP 409 instead of starting duplicate authorization ceremonies. Use one tab in the isolated browser; do not reopen `/start` in another tab. If a second tab, repeated loading, or a blank/black page appears, stop the run and record it as inconclusive rather than retrying the flow. `--exchange-delay-seconds=2` deliberately delays code exchange after the browser ceremony to test AMR reference retention across a second boundary (Keycloak issue #54497); the authorization code stays in memory. To inspect a refresh after the AMR window, use `--refresh-after-seconds=310`.
- To sample the mapper boundary, use paired options such as `--refresh-probe-start-seconds=293 --refresh-probe-count=7 --exchange-delay-seconds=2`. This performs sequential refreshes at cumulative 293–299 second offsets after code exchange, advances to a rotated refresh token in memory when Keycloak returns one, and emits sanitized per-probe claim/freshness reports. The helper exits non-zero if any probe shows an AMR/freshness mismatch. This remains a mapper timing test, not a way to qualify a signed assertion with UV=false.

### Preparing a synthetic passkey user

1. In `iam-passkey-test`, create a disposable user manually. Do not put a password or user in the tracked realm file.
2. Set a temporary password in the Admin Console and use it only to access the realm's Account Console for enrollment. Enable and assign the `Webauthn Register Passwordless` required action if it is not already enabled; the policy requires UV and a discoverable credential.
3. Enroll a passkey on a supported browser/authenticator. Never use a personal production credential for this POC.
4. The test client is separate from the Account Console flow. Its required execution must still demand the passkey even if the user retains a password for enrollment.

### IAM bootstrap callback (disposable run)

On 2026-12-13, the synthetic passkey user completed one live Authorization Code + PKCE round trip through the separate `ffs2-iam-bootstrap-test` client and the IAM bootstrap callback. The callback accepted the exact configured subject and the signed, fresh WebAuthn-UV evidence. The disposable SQLite contained one user, one external identity, one active operator binding and one bootstrap-state row; the three expected audit actions each had a matching pending outbox entry, with no foreign-key errors. The test did not use the main IAM database or modify the historical `18080` POC.

Chrome still displayed “Not secure” and the user elected to continue for this synthetic localhost test. The browser's TLS trust is therefore not qualified, even though the endpoint's certificate chain and hostname verified when the local Caddy root was explicitly supplied to command-line checks. The success-path callback was not replayed. The temporary IAM runtime and Docker network bridge were removed afterward; the disposable SQLite was retained for inspection and the main Caddy service was restored. This result is functional local evidence only, not production readiness or approval to bootstrap a valuable database.

### Qualification matrix (in progress)

| Case | Expected result | Observed result |
| --- | --- | --- |
| Supported passkey with UV | Signed ID token contains the exact private AMR marker and integer `auth_time`; the helper reports signature, issuer, audience, nonce and conservative freshness checks. | **Passed (2026-12-13 and 2026-12-15):** the 2026-12-13 Chrome 157 run used the synthetic user and enrolled Google Password Manager passkey. A second isolated-browser run on 2026-12-15 again passed RS256, issuer, audience, nonce, exact AMR marker and conservative freshness (`auth_time=1797343049`, estimated age 655 ms, conservative age 2,654 ms). This remains positive-flow evidence only; it does not qualify browser TLS trust or broader SSO/recovery behavior. |
| Password-only | No successful callback and no qualifying token. The strict client flow must not show or accept a weaker fallback. | **Passed (2026-12-13):** a synthetic account with only a password was rejected with `Cannot login, credential setup required`; Admin API confirmed no passkey and the helper received no callback within 90 seconds. |
| Password fallback when passkeys are enrolled | An account with a password and passkey must still be required to use WebAuthn; no password form or successful callback. | **Passed (2026-12-15):** Admin API confirmed the synthetic account had one password and two passwordless credentials. After username submission, the page showed only `Passkey login` and `Sign in with Passkey` (zero password inputs); the helper received no callback within 45 seconds. The credential inventory was unchanged afterward. |
| Password + OTP account, no passkey | No successful callback and no qualifying token. The strict client flow must not show or accept a weaker fallback. | **Passed (2026-12-13):** a synthetic account with `password` + `otp` and no passkey was rejected with `Cannot login, credential setup required`; the helper received no callback within 90 seconds. |
| Password + OTP + recovery codes, no passkey | No successful callback and no qualifying token. The strict client flow must not show or accept a weaker fallback. | **Passed (2026-12-13):** a synthetic account with `password` + `otp` + `recovery-authn-codes` and no passkey was rejected with `Cannot login, credential setup required`; the helper received no callback within 90 seconds. |
| OTP/recovery fallback when passkeys are enrolled | An account with OTP and recovery-code credentials as well as passkeys must still be required to use WebAuthn; no weaker action or successful callback. | **Passed for option availability (2026-12-15):** the synthetic account had one OTP and one recovery-code credential alongside one password and two passkeys. After username submission, the page showed only `Passkey login` / `Sign in with Passkey`; no password, OTP, or recovery action appeared, and no callback arrived within 45 seconds. No factor code was submitted. Both temporary credentials were removed and the original inventory verified. This does not qualify execution of OTP/recovery challenges in other flows. |
| Browser passkey request canceled | A canceled authenticator request must not produce an OIDC callback or qualifying token. | **Passed (2026-12-13):** Chrome displayed `Passkey Error` after the request was canceled/timed out; no callback arrived within 300 seconds. This does not test a signed assertion with UV=false. |
| Authenticator assertion with UV=false | Keycloak rejects a signed WebAuthn assertion whose UV flag is false; no qualifying token. Use a disposable virtual authenticator or suitable test key. | **Passed (2026-12-15):** with the synthetic user and a disposable virtual credential on isolated Keycloak `18081`, the controlled browser harness captured `UP=true`, `UV=false`, and a non-empty signature. Keycloak displayed `User verification is required.`; the local helper received no OIDC callback within 90 seconds. The temporary credential was removed afterward; the two pre-existing passwordless credentials and clean required-actions state were verified. This qualifies rejection in this isolated flow only. The 2026-12-13 attempt was inconclusive and remains historical evidence. |
| Delayed code exchange (Keycloak issue #54497) | A token minted more than one second after a successful WebAuthn ceremony still contains the configured AMR marker while the 300-second reference is fresh. | **Passed (2026-12-13):** with `--exchange-delay-seconds=2`, the ID token retained the exact UV marker; `auth_time=1797177927`, `iat=1797177929`, and `evidenceClaimsPassAtCapture=true`. This does not test the 300-second boundary. |
| Existing Keycloak SSO cookie | The strict client still requires WebAuthn; `prompt=login`, `max_age=0` and the no-cookie flow are checked together. Compare `auth_time`, not only `iat`. | **Passed (2026-12-13):** two logins in the same Chrome profile; on the second, with the first SSO session present, `auth_time` advanced from `1797177749` to `1797177779` and the UV marker remained present after a fresh passkey ceremony. |
| Refresh after 310 seconds | `auth_time` remains the original authentication time and the 300-second execution reference is absent; refresh never counts as a new ceremony. | **Passed (2026-12-13):** `auth_time` stayed unchanged, the AMR marker was absent, and the helper's refresh checks passed. |
| Refresh near the 300-second boundary | The marker must not be accepted as proof once conservative `auth_time` freshness reaches the strict `<300,000 ms` cutoff. | **Qualified for Keycloak 26.8.2 mapper semantics; IAM freshness remains authoritative (2026-12-13 and 2026-12-15):** with a 2-second code-exchange delay, the live run retained the marker at `iat-auth_time=300` (`estimatedRawAgeMs=300047`, `conservativeAgeMs=302046`) and removed it at 301 (`301062` / `303061`). This aligns with the source's inclusive integer-second check on the completed execution timestamp (`executionTime + 300 >= now`); the token does not expose that internal timestamp directly. Thus the marker can outlive the conservative `<300,000 ms` proof window; the helper correctly failed the mismatching probes. Deterministic IAM tests reject stale proof at callback, context creation/list, confirmation and bootstrap decision points. |
| Stale proof at IAM bootstrap effect | Stale verified evidence is denied before identity or operator binding creation, including if it ages between initial validation and the mutation point. | **Unit tested:** a deterministic advancing clock confirms that `BootstrapFirstPlatformOperatorService` rejects stale evidence and creates neither identity nor operator binding. This is not a live Keycloak callback test and does not qualify browser TLS trust or ordinary session/login behavior. |

The captured positive/refresh report initially exited with status 1 because the helper's final aggregate check read a nonexistent property name. That bug has been fixed and subsequent post-fix positive runs reported `evidenceClaimsPassAtCapture: true`. Password-only, password+OTP and password+OTP+recovery-code accounts without passkeys, password fallback on a passkey-enabled account, OTP/recovery fallback options with passkeys enrolled, and a user-canceled passkey request produced no successful callback. In the OTP/recovery-with-passkeys test, no factor code was entered; only the absence of fallback options was qualified, not OTP/recovery challenge execution in other flows. The temporary factors were removed afterward. The cancellation case is distinct from the signed UV=false test, which passed on 2026-12-15. The two-second delayed code exchange passed. Live boundary probes and Keycloak 26.8.2 source confirm the mapper's inclusive integer-second max-age behavior; the AMR marker can persist after conservative IAM proof freshness fails, so the application must continue to reject stale evidence independently. The helper reports that disagreement as failure. Deterministic IAM tests enforce freshness at callback, context creation/list, bootstrap mutations and final session confirmation. One live disposable bootstrap callback has succeeded, but Chrome TLS trust was not established for it and ordinary login/session remains unqualified. The UV=false rejection and mapper max-age behavior are qualified for this isolated flow; this does not open ordinary-login/business routes or qualify browser TLS, callback replay, broader SSO/recovery, or `client_credentials`. `client_credentials` is not tested by this helper.

References: [Keycloak 26.8.2 Authentication Flows](https://www.keycloak.org/docs/26.8.2/server_admin/#_authentication-flows), [Keycloak 26.8.2 Passkeys](https://www.keycloak.org/docs/26.8.2/server_admin/#passkeys_server_administration_guide), [Keycloak realm import](https://www.keycloak.org/server/importExport), and [issue #54497](https://github.com/keycloak/keycloak/issues/54497).

Official container documentation: <https://www.keycloak.org/server/containers>
