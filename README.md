# FFS2 IAM

TypeScript/NestJS IAM service. The current implementation is an initial development foundation, not a usable IAM service: it provides a health endpoint, validated configuration/domain contract primitives, and local development infrastructure. Ordinary authentication routes, session issuance, authorization, and gRPC flows are not complete. Keycloak is the selected authentication authority for humans and machine clients; its proof mapping and end-to-end integrations remain release-gated. See the [Keycloak provider decision](docs/19-keycloak-provider-adoption.md).

## Local development

Requirements: use the versions in [`mise.toml`](mise.toml), pnpm workspace dependencies, and Docker Compose.

```sh
pnpm install
pnpm check
docker compose config --quiet
docker compose up --build -d
```

`pnpm qualify:load` builds the bundles and runs the opt-in local load qualification (about five minutes, disposable SQLite databases only, no provider; not part of `pnpm check`), including a scenario that starts `main-api.js` and `main-grpc.js` as real processes and drives them over HTTP and mutual-TLS gRPC with real RS256 signing. It prints its tables and also writes `ffs2-iam-load-report.md`. `IAM_LOAD_DIRECTORY` (default: the system temporary directory) chooses the disk to measure, `IAM_LOAD_REPORT` the report path and `IAM_LOAD_ONLY=<scenario>` runs one scenario; see [docs/08](docs/08-verification-operations.md).

The local IAM health endpoint is available at `https://localhost:8443/health/live` through Caddy's local internal CA. For a first transport smoke test, `curl -k https://localhost:8443/health/live` skips certificate verification for that one command only; do not disable certificate validation in application code. The Caddy certificate is not automatically trusted by the host/browser.

## Environment variables

### Minimum configuration to start IAM

The main development Compose stack starts without creating a `.env` file and without supplying secrets:

```sh
docker compose up --build -d
```

The IAM bundle has one entry point per process role (ADR-101); `apps/iam/dist/main.js` runs every role in one process and is what Compose starts by default. To run the roles as separate processes, migrate once and then start the others (each serves `/health/live` and `/health/ready` on `PORT`, default 3000 for `api`, 3001 for `grpc`, 3002 for `worker`):

```sh
pnpm --filter @ffs2/iam build
pnpm --filter @ffs2/iam migrate        # applies the migrations and exits; the roles below refuse an outdated database
pnpm --filter @ffs2/iam start:api      # HTTP surface, API documentation
pnpm --filter @ffs2/iam start:grpc     # inter-BC gRPC over mutual TLS (needs IAM_GRPC_CONFIGURATION_FILE), health only on HTTP
pnpm --filter @ffs2/iam start:worker   # retention cleanups, provider status synchronisation, fake Organization bootstrap
```

They must share the same `IAM_DATABASE_PATH` and configuration; a key reload by `SIGHUP` has to be sent to every process that signs or verifies tokens (`api` and `grpc`). In Compose, `docker compose --profile split up -d iam-migrate iam-api iam-grpc iam-worker` does the same on one development volume (name the services: the all-in-one `iam` shares that volume and must not run beside them).

Compose sets `NODE_ENV=development`, `PORT=3000`, and `IAM_DATABASE_PATH=/var/lib/iam/iam.sqlite` for the IAM container. The database is stored in the `iam-data` named volume. The variables below are optional overrides or are needed only to enable additional integrations.

The main Compose file currently passes only those three IAM settings to the container; a root `.env` file is used for Compose port substitutions, not automatically loaded as the IAM process environment. To enable an optional IAM integration in Compose, explicitly pass its settings and mount any secret files through an approved Compose override or runtime secret mechanism.

### Configuration (non-secret)

| Variable | Used by | Default / accepted values | Purpose |
| --- | --- | --- | --- |
| `NODE_ENV` | IAM | Compose sets `development`; `production` changes runtime composition | Disables the local console outbox publisher in production. The local Keycloak bootstrap flow is forbidden in production. |
| `PORT` | IAM | `3000` for `main.js` and `api`, `3001` for `grpc`, `3002` for `worker`; integer `1`–`65535` | HTTP listener port of the process (the business routes for `api`, only the health routes for `grpc` and `worker`). |
| `IAM_DATABASE_PATH` | IAM | `/var/lib/iam/iam.sqlite` in Compose | SQLite database file path. The parent directory must be writable and persistent. |
| `IAM_GRPC_CONFIGURATION_FILE` | IAM, optional | Absolute path of a JSON manifest | Off when absent (no gRPC port is opened). Otherwise serves `IntrospectSession`, `CheckPermission`, `CheckPermissions` and `CheckMachinePermission` over mandatory mutual TLS (ADR-099, ADR-100). The manifest (`version: 1`) names `serverCertificateFile` and `serverPrivateKeyFile`, an optional `listen` (`host`, `port`, default `0.0.0.0:50051`), an optional `maxConcurrentCalls` (default 64) and `callers`: per BC, `bcId`, one or two self-signed non-CA `certificateFiles` with distinct subjects (current and next, pinned by SHA-256 fingerprint), the allowed `methods`, the PermissionId `permissionNamespaces` it may ask about and, if and only if `CheckMachinePermission` is allowed, its exact `machineResource` (the audience of the machine tokens it consumes, unique per BC). Requires the customer session configuration; unknown keys, duplicates and unreadable files stop startup, and a change needs a restart. |
| `IAM_OPENAPI_ENABLED` | IAM, optional | `true` (default) or `false` | Publishes the generated OpenAPI document at `/api-docs/openapi.json` and Swagger UI at `/api-docs`, readable without login. `false` removes both (404); any other value stops startup. |
| `IAM_HTTPS_PORT` | Main Compose | `8443` | Host loopback port for Caddy HTTPS (`127.0.0.1`). |
| `NATS_PORT` | Main Compose, optional NATS profile | `4222` | Host loopback port for NATS. NATS is not connected to IAM yet; start it separately with `docker compose --profile nats-integration up --build -d`. |
| `OTEL_METRICS_EXPORTER` | IAM, optional | `none` or `otlp`; inferred as `otlp` if an endpoint is set | Enables optional OTLP metrics export. `otlp` requires one of the endpoint variables below. |
| `OTEL_EXPORTER_OTLP_METRICS_ENDPOINT` | IAM, optional | Absolute `http://` or `https://` URL | Preferred OTLP metrics endpoint. Takes precedence over `OTEL_EXPORTER_OTLP_ENDPOINT`. |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | IAM, optional | Absolute `http://` or `https://` URL | Generic OTLP endpoint used when no metrics-specific endpoint is set. |
| `OTEL_EXPORTER_OTLP_METRICS_PROTOCOL` | IAM, optional | `http/protobuf` | Metrics-specific OTLP protocol. Other protocols are rejected. |
| `OTEL_EXPORTER_OTLP_PROTOCOL` | IAM, optional | `http/protobuf` | Generic OTLP protocol fallback. Other protocols are rejected. |
| `OTEL_METRIC_EXPORT_INTERVAL` | IAM, optional | `60000` | Metrics export interval in positive integer milliseconds. |
| `OTEL_METRIC_EXPORT_TIMEOUT` | IAM, optional | `30000` | Metrics export timeout in positive integer milliseconds. |
| `IAM_CUSTOMER_ACCESS_TOKEN_ISSUER` | IAM, optional signing and verification configuration | No default | Trusted issuer claim for IAM customer access tokens. |
| `IAM_CUSTOMER_ACCESS_TOKEN_AUDIENCE` | IAM, optional signing and verification configuration | No default | Trusted audience claim for IAM customer access tokens. |
| `IAM_CUSTOMER_ACCESS_TOKEN_KEY_ID` | IAM, optional signing configuration | No default | Key identifier (`kid`) placed in signed access tokens. |
| `IAM_CUSTOMER_ACCESS_TOKEN_PRIVATE_KEY_FILE` | IAM, optional signing configuration | No default | Absolute path to the private PEM key file; the file contents are secret and must have restrictive permissions. |
| `IAM_CUSTOMER_ACCESS_TOKEN_VERIFICATION_JWKS_FILE` | IAM, optional verification configuration | No default | Absolute path to a local, trusted JWKS JSON file containing the current and any retiring RS256 public keys. |
| `IAM_CUSTOMER_ACCESS_TOKEN_RUNTIME_CONFIGURATION_FILE` | IAM, optional runtime key rotation configuration | No default | Absolute path to a trusted JSON manifest that selects the current signer and verification JWKS. When set, it replaces the four signer and three verifier settings above; do not combine the two modes. |
| `IAM_OPERATOR_ACCESS_TOKEN_AUDIENCE` | IAM, optional global operator token profile | Unset (operator tokens disabled) | Audience of the global platform-operator access token, issued and verified with the same issuer and keys as the customer token. Must differ from `IAM_CUSTOMER_ACCESS_TOKEN_AUDIENCE`, contain no whitespace and be at most 256 characters. With the runtime manifest, use its optional `operatorAudience` member instead and do not set this variable. |

OTLP URLs must not contain credentials or fragments. The IAM process does not currently support OTLP authentication headers through environment variables.

### Secrets and protected key material

| Variable / material | Used by | When required | Handling |
| --- | --- | --- | --- |
| `IAM_KEYCLOAK_CLIENT_SECRET` | IAM bootstrap callback | Only when enabling the local first-operator bootstrap flow | Secret for the dedicated confidential Keycloak bootstrap client. Supply through an approved runtime secret source; never commit or log it. |
| `IAM_KEYCLOAK_HUMAN_LOGIN_CLIENT_SECRET` | IAM human-login flow composition | Only when configuring the internal Keycloak human-login flow | Secret for a separate confidential client. Do not reuse the bootstrap client secret. |
| Private PEM file contents referenced by `IAM_CUSTOMER_ACCESS_TOKEN_PRIVATE_KEY_FILE` | IAM access-token signer | Only when configuring customer access-token signing | RSA private key, at least 2048 bits. Mount it as a file readable by IAM only; set restrictive permissions (for example `0600`). The environment variable itself is only a path. |
| JWKS contents referenced by the active token configuration | IAM internal access-token verifier | Only when configuring customer access-token verification | Public, but trusted key material. Mount local regular files through the trusted deployment path; files are never fetched from a URL. |
| Runtime manifest referenced by `IAM_CUSTOMER_ACCESS_TOKEN_RUNTIME_CONFIGURATION_FILE` | IAM internal key reload | Only when enabling controlled runtime rotation | Not secret, but integrity-critical: mount as trusted read-only configuration. It contains paths and public metadata only, never private-key bytes. |
| `KC_BOOTSTRAP_ADMIN_PASSWORD` | Separate Keycloak POC | Only when starting `poc/keycloak` | Local Keycloak admin password. Store in the ignored `poc/keycloak/.env`, created from `.env.example`; do not commit or share it. This is not needed to start IAM. |

The legacy signer settings remain all-or-nothing: `IAM_CUSTOMER_ACCESS_TOKEN_ISSUER`, `IAM_CUSTOMER_ACCESS_TOKEN_AUDIENCE`, `IAM_CUSTOMER_ACCESS_TOKEN_KEY_ID`, and `IAM_CUSTOMER_ACCESS_TOKEN_PRIVATE_KEY_FILE`. The legacy verifier settings are also all-or-nothing: the shared issuer and audience plus `IAM_CUSTOMER_ACCESS_TOKEN_VERIFICATION_JWKS_FILE`. When signing is enabled, verifier configuration is required and the local JWKS must contain the configured signer `kid` with the exact matching RSA public key. If signing is disabled, issuer/audience/JWKS can configure a verifier-only process. The JWKS file is limited to 64 KiB and 1–16 keys; this IAM profile accepts only public RSA JWK entries with exactly `kty`, `kid`, `use`, `alg`, `n`, and `e`, pinned to `use=sig` and `alg=RS256`. Private or extra JWK members are rejected.

For controlled in-process key rotation, configure `IAM_CUSTOMER_ACCESS_TOKEN_RUNTIME_CONFIGURATION_FILE` instead of the legacy signer/verifier variables. It points to a trusted local JSON file with exactly `issuer`, `audience`, `keyId`, `privateKeyFile`, and `verificationJwksFile` string members, plus an optional `operatorAudience` string member. `privateKeyFile` and `verificationJwksFile` point to local mounted files and are validated using the same restrictions as legacy configuration. Replace the manifest atomically with references to already-mounted, versioned key files, then send the IAM process `SIGHUP`; the signer and verifier keyring are parsed and validated as one candidate snapshot before either changes. While this runtime configuration is active, IAM consumes `SIGHUP` for reload; configure the process supervisor to use `SIGTERM` (or its explicit shutdown signal) for termination (ADR-092: in that mode `SIGHUP` is not a framework shutdown signal, so a reload never stops the process). An invalid reload keeps the last-known-good snapshot; success and failure produce only generic messages on stderr. Do not edit the manifest or its target files in place during reload. For a key change, activate the new signer together with a JWKS containing both new and retiring public keys; retain the retiring key for at least the one-hour maximum token lifetime plus rollout/skew margin, then atomically select a JWKS without it and send `SIGHUP` again. This is classified as an Infra operation: IAM does not write audit/outbox data for reloads, so the process supervisor must retain the generic messages. The operation has no HTTP endpoint. The verification keyring is published read-only and unauthenticated at `GET /.well-known/jwks.json` (public RSA members only, `Cache-Control: public, max-age=300`, `503` without a keyring), so the current key set, including retiring keys during an overlap, is visible to consuming APIs after a `SIGHUP` reload. Pushing keys to API services is not provided. The private PEM remains a separate secret file with restrictive permissions. When the human-login flow is configured, both signing and verification configuration are required.

The machine token endpoint `POST /oauth2/token` (ADR-091) answers `503 temporarily_unavailable` until the machine flow is fully configured (`IAM_KEYCLOAK_MACHINE_*`, the token signer and the SQLite scope policy). It takes HTTP Basic client credentials and a form of `grant_type=client_credentials`, one exact `resource` and a spaced `scope`, and answers RFC 6749 errors as `{"error": …}` with `Cache-Control: no-store`. It has no in-process rate limiter: put per-client or per-address limiting and request timeouts in the reverse proxy before exposing it to untrusted networks. The body is bounded to 4 KiB.

### Optional Keycloak integration settings

These are **not required to start the base IAM Compose stack**. Each integration is configured as a complete group: setting any required key enables validation of the whole group. Do not set only a subset; setting an `ALLOW_INSECURE_LOCALHOST` flag by itself also causes incomplete-group validation to fail.

#### Local first-operator bootstrap callback

Required non-secret settings:

| Variable | Purpose |
| --- | --- |
| `IAM_KEYCLOAK_CONNECTION_ID` | IAM connection identifier for this bootstrap provider. |
| `IAM_KEYCLOAK_ISSUER` | Exact trusted Keycloak issuer URL. |
| `IAM_KEYCLOAK_CLIENT_ID` | Dedicated confidential bootstrap client ID. |
| `IAM_KEYCLOAK_BOOTSTRAP_SUBJECT` | Exact pre-approved OIDC `sub` for the intended operator; verify independently. |
| `IAM_KEYCLOAK_AUTHORIZATION_ENDPOINT` | Keycloak authorization endpoint. |
| `IAM_KEYCLOAK_TOKEN_ENDPOINT` | Keycloak token endpoint. |
| `IAM_KEYCLOAK_JWKS_URI` | Trusted issuer JWKS endpoint. |
| `IAM_KEYCLOAK_REDIRECT_URI` | Must be exactly `https://localhost:8443/auth/oidc/callback`. |
| `IAM_KEYCLOAK_CLOCK_UNCERTAINTY_MS` | Integer `0`–`60000` milliseconds used for proof freshness checks. |
| `IAM_KEYCLOAK_ALLOW_INSECURE_LOCALHOST` | Optional `true`/`false`; set to `true` only for isolated loopback HTTP development endpoints. Never allowed in production. |

`IAM_KEYCLOAK_CLIENT_SECRET` is also required, as listed above. The callback is a controlled, one-time bootstrap path, not ordinary login or registration. Enabling it in production is rejected.

#### Internal ordinary human-login flow

Required non-secret settings:

| Variable | Purpose |
| --- | --- |
| `IAM_KEYCLOAK_HUMAN_LOGIN_CONNECTION_ID` | IAM connection identifier. |
| `IAM_KEYCLOAK_HUMAN_LOGIN_ISSUER` | Exact trusted Keycloak issuer URL. |
| `IAM_KEYCLOAK_HUMAN_LOGIN_CLIENT_ID` | Dedicated human-login client ID, distinct from the bootstrap client. |
| `IAM_KEYCLOAK_HUMAN_LOGIN_AUTHORIZATION_ENDPOINT` | Keycloak authorization endpoint. |
| `IAM_KEYCLOAK_HUMAN_LOGIN_TOKEN_ENDPOINT` | Keycloak token endpoint. |
| `IAM_KEYCLOAK_HUMAN_LOGIN_JWKS_URI` | Trusted issuer JWKS endpoint. |
| `IAM_KEYCLOAK_HUMAN_LOGIN_REDIRECT_URI` | Callback URI of the ordinary login. When the HTTP transport below is configured, its path must be exactly `/auth/login/callback` and its origin must equal `IAM_HUMAN_HTTP_PUBLIC_ORIGIN`; it must differ from the bootstrap callback. |
| `IAM_KEYCLOAK_HUMAN_LOGIN_CLOCK_UNCERTAINTY_MS` | Integer `0`–`60000` milliseconds used for proof freshness checks. |
| `IAM_KEYCLOAK_HUMAN_LOGIN_ALLOW_INSECURE_LOCALHOST` | Optional `true`/`false`; `true` is accepted only outside production and only for loopback HTTP endpoints. |

`IAM_KEYCLOAK_HUMAN_LOGIN_CLIENT_SECRET` and the complete signer configuration are also required. This composes the login, session and `/admin` routes (qualified live once in Chrome with a virtual passkey on 2026-12-18; see `TODO.md`); IAM is still not a production-ready login service (no production Keycloak profile, browser TLS trust unqualified; the multi-tab refresh coordinator in `apps/iam-browser-client` is used by the administrator sample's real-session path and was not run across real tabs).

#### Human HTTP transport (login and customer selection)

All three variables are required together; omit all to leave the routes answering `503`.

| Variable | Description |
| --- | --- |
| `IAM_HUMAN_HTTP_PUBLIC_ORIGIN` | Single HTTPS origin shared by the SPA and IAM (loopback `http` only outside production); no path, trailing slash or credentials. It is also the only `Origin` accepted on mutations. |
| `IAM_HUMAN_HTTP_SELECTION_PATH` | SPA path the callback redirects to when a customer must be chosen. |
| `IAM_HUMAN_HTTP_SIGNED_IN_PATH` | SPA path the callback redirects to after an automatic confirmation; must differ from the selection path. |

Routes: `GET /auth/login/start`, `GET /auth/login/callback`, `GET /auth/customer-selection`, `POST /auth/customer-selection/confirm`, `POST /auth/customer-selection/cancel`. Session lifecycle: `POST /auth/refresh` (refresh cookie), `POST /auth/logout` and `POST /auth/switch-customer` (Bearer access token). Credentials travel only in `__Host-` Secure/HttpOnly cookies; the access token is returned only in the JSON body of a successful confirmation.

#### Platform-operator login

Optional and independent of the human login: it signs a platform operator in on a dedicated Keycloak client and creates a global operator session (ADR-066). It requires the human HTTP transport, `IAM_OPERATOR_ACCESS_TOKEN_AUDIENCE` (or the manifest `operatorAudience`) with the signer, and the human-login clock bound `IAM_KEYCLOAK_HUMAN_LOGIN_CLOCK_UNCERTAINTY_MS`; IAM refuses to start otherwise. All nine variables are required together; omit all to leave the routes answering `503`.

| Variable | Description |
| --- | --- |
| `IAM_KEYCLOAK_OPERATOR_LOGIN_CONNECTION_ID` | IAM connection identifier, distinct from the human-login and bootstrap ones. |
| `IAM_KEYCLOAK_OPERATOR_LOGIN_ISSUER` | Exact trusted Keycloak issuer URL. |
| `IAM_KEYCLOAK_OPERATOR_LOGIN_CLIENT_ID` | Dedicated operator client ID, distinct from the other flows' clients. |
| `IAM_KEYCLOAK_OPERATOR_LOGIN_CLIENT_SECRET` | Secret of that client; never shared with another flow. |
| `IAM_KEYCLOAK_OPERATOR_LOGIN_AUTHORIZATION_ENDPOINT` | Keycloak authorization endpoint. |
| `IAM_KEYCLOAK_OPERATOR_LOGIN_TOKEN_ENDPOINT` | Keycloak token endpoint. |
| `IAM_KEYCLOAK_OPERATOR_LOGIN_JWKS_URI` | Trusted issuer JWKS endpoint. |
| `IAM_KEYCLOAK_OPERATOR_LOGIN_REDIRECT_URI` | Callback URI; path exactly `/operator/auth/login/callback` on `IAM_HUMAN_HTTP_PUBLIC_ORIGIN`, no query or fragment. |
| `IAM_KEYCLOAK_OPERATOR_LOGIN_SIGNED_IN_PATH` | Operator console path the callback redirects to. |
| `IAM_KEYCLOAK_OPERATOR_LOGIN_ALLOW_INSECURE_LOCALHOST` | Optional `true`/`false`; `true` only outside production and only for loopback HTTP endpoints. |

Routes: `GET /operator/auth/login/start`, `GET /operator/auth/login/callback`, `POST /operator/auth/refresh` (`__Host-iam_operator_refresh` cookie) and `POST /operator/auth/logout` (Bearer operator token). The `/operator` routes accept only the operator access token. No live qualification has been run.

#### Session cleanup

IAM removes ended sessions (revoked, or past their idle deadline) with their refresh data, and finished customer-selection contexts, in the background. It runs by default; both variables only tune it, and an out-of-policy value stops startup.

| Variable | Default | Description |
| --- | --- | --- |
| `IAM_SESSION_CLEANUP_RETENTION` | `P7D` | ISO 8601 elapsed duration an ended session is kept before removal; minimum `P1D`, maximum `P30D`, no years or months. Audit and outbox events are never removed by it. |
| `IAM_SESSION_CLEANUP_INTERVAL_SECONDS` | `3600` | Integer `60`–`86400` seconds between cleanup passes. |

#### Audit cleanup and worker coordination

The local audit-retention cleanup runs by default and removes only audit evidence already published in the outbox once it is older than the global `bc-audit` retention (`P30D`). It never removes anything in production until an outbox publisher is wired.

| Variable | Default | Description |
| --- | --- | --- |
| `IAM_AUDIT_CLEANUP_INTERVAL_SECONDS` | `3600` | Integer `60`–`86400` seconds between audit cleanup passes; an out-of-range value stops startup. |

When several IAM processes share one database, each periodic cleanup takes a lease stored in that database (term = its interval), so across processes it runs about once per interval.

### Organization fake snapshot (opt-in)

| Variable | Default | Description |
| --- | --- | --- |
| `IAM_ORGANIZATION_FAKE_BOOTSTRAP` | off | Exactly `true` resynchronizes the local Organization projection at startup from the versioned fake snapshot (2 customers, 4 tenants) under a persisted watermark checkpoint, so a restart is a no-op; `false` or absent does nothing and any other value fails startup. It creates no User, membership or role, and never overwrites a newer revision or a deleted entity. Fictitious data: leave it off for a durable database unless you want it. |

### Separate local tooling variables

These are for the isolated Keycloak POC or its browser test helper, not the IAM service:

| Variable | Used by | Default / purpose |
| --- | --- | --- |
| `KC_BOOTSTRAP_ADMIN_USERNAME` | Keycloak POC | `admin`; local bootstrap administrator name, stored in `poc/keycloak/.env`. |
| `KC_BOOTSTRAP_ADMIN_PASSWORD` | Keycloak POC | No safe default; generate a local password and store in the ignored `.env` file. |
| `KEYCLOAK_HOST_PORT` | Keycloak POC Compose | `18080`; use `18081` for the separate qualification project as described in the [POC instructions](poc/keycloak/README.md). |
| `KEYCLOAK_POC_ISSUER` | Passkey test helper | `http://localhost:18080/realms/iam-passkey-test`; override for another local POC issuer. |
| `KEYCLOAK_POC_CLOCK_UNCERTAINTY_MS` | Passkey test helper | `1000`; integer `0`–`60000` milliseconds. |

The passkey helper also accepts command-line options such as `--refresh-after-seconds` and the paired `--refresh-probe-start-seconds` / `--refresh-probe-count`; these are flags, not environment variables. The Keycloak POC and helper are development-only and do not qualify a production deployment.

NATS JetStream is available on `127.0.0.1:4222` and persists data in a named volume. Its monitoring endpoint is not published to the host. IAM initializes its SQLite schema and has internal persistence slices, but it does not yet expose ordinary business writes or connect to NATS.

Keycloak runs as a separate POC under [`poc/keycloak`](poc/keycloak/README.md), not in this Compose stack. Rauthy has been removed from the checked-in stack; its stopped containers and data volumes are retained for now. The Keycloak POC is development-only and does not qualify the authentication-proof profile or a production deployment.

## React administrator sample

Run the sample UI separately from Compose:

```sh
pnpm --filter @ffs2/admin-sample dev
```

Open the local URL printed by Vite (by default `http://127.0.0.1:5173`). The sample shows an administrator console with synthetic users, customer access, roles, and audit entries. Its first sign-in button only opens the local preview: it does **not** authenticate with Keycloak or call IAM, and a persistent banner marks that session and its data as simulated.

When the browser supports Web Locks and BroadcastChannel, a second button, **Se connecter via IAM**, starts a real session: IAM's login redirect, the customer-selection screen, the cross-tab refresh coordinator from `apps/iam-browser-client`, customer switch and logout. Once signed in, the console reads IAM with the session's Bearer token: the **Membres** view (list, label search, rename, suspend or reactivate) and the **Rôles & permissions** view (roles with their rules and holders) come from `/admin/memberships` and `/admin/roles`, the overview counts come from the same routes, and the banner says so. Suspending or reactivating needs a passkey proof younger than five minutes, and a refusal is shown as such. IAM's console has no audit view: reading audit events belongs to another service and UI, so the real console only says so. The synthetic views stay only for the simulated demo. A signed-in customer needs memberships, an approved connection and an assurance policy first (the `/operator` provisioning routes) and, to read or write anything under `/admin`, the matching permissions. The real flow needs IAM on the same origin as the page: the Vite dev server proxies `/auth` and `/admin` to `IAM_DEV_PROXY_TARGET` (default `https://localhost:8443`), IAM's `IAM_HUMAN_HTTP_PUBLIC_ORIGIN` must be the dev server's origin, its selection/signed-in paths must match `VITE_IAM_SELECTION_PATH` (default `/select-customer`) and `VITE_IAM_SIGNED_IN_PATH` (default `/`), and `<origin>/auth/login/callback` must be the registered human-login redirect URI. This path was qualified once in Chrome with a virtual passkey on 2026-12-18 (see `TODO.md` for what was and was not covered); access-token expiry was checked on 2026-12-18 with forged expired tokens and a shifted page clock (not by waiting an hour); a provider outage was also run (sessions keep working, new logins fail safely); real TLS trust is not qualified. The UI is a prototype, not an authorization boundary.

Stop the containers without deleting local state with:

```sh
docker compose down
```

The Compose stack is local-development infrastructure, not a production deployment. It does not configure production secrets, external certificates, NATS authentication, operational backups, or a qualified Keycloak deployment. The separate Keycloak POC uses development mode and an embedded database; it must not be used for production data.
