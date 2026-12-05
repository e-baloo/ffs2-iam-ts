# Rauthy local passkey qualification spike plan

**Status: proposal only — no Rauthy configuration, account, passkey, volume, or test data was changed for this plan. Do not run the spike before explicit approval.**

## Purpose and current boundary

Determine whether an isolated local Rauthy deployment can enforce the V1 passkey-only, user-verification, and renewed-ceremony profile, and whether the signed OIDC evidence can prove the actual factor and ceremony time to IAM. This is evidence gathering, not qualification by itself and not authorization to change Rauthy source, pin a production release, integrate authentication into IAM, or relax the proof gate.

The current Compose file uses `ghcr.io/sebadob/rauthy:0.38.0`, `LOCAL_TEST=true`, a persistent named `rauthy-data` volume, and loopback port `8444` by default. The release is a research candidate only. Existing Compose state may contain data; never point this plan at its volume or reset/delete it.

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

After the approved run, report the exact tested image digest/version, isolated Compose project and port, synthetic policy/client settings, test cases completed/skipped, sanitized claim observations, limitations, and a pass/fail/not-qualified conclusion against each criterion. Keep secrets and raw tokens out of the report. The external passkey qualification gate remains open until the evidence is independently reviewed and accepted.
