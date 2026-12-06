# FFS2 IAM

TypeScript/NestJS IAM service. The current implementation is an initial development foundation, not a usable IAM service: it provides a health endpoint, validated configuration/domain contract primitives, and local development infrastructure. Authentication routes, session issuance, authorization, audit, and gRPC flows are not implemented yet. Logto is the selected target human OIDC provider; see the [provider decision and proof bridge](docs/18-logto-provider-adoption.md).

## Local development

Requirements: use the versions in [`mise.toml`](mise.toml), pnpm workspace dependencies, and Docker Compose.

```sh
pnpm install
pnpm check
docker compose config --quiet
docker compose up --build -d
```

The local IAM health endpoint is available at `https://localhost:8443/health/live` through Caddy's local internal CA. For a first transport smoke test, `curl -k https://localhost:8443/health/live` skips certificate verification for that one command only; do not disable certificate validation in application code. The Caddy certificate is not automatically trusted by the host/browser.

NATS JetStream is available on `127.0.0.1:4222` and persists data in a named volume. Its monitoring endpoint is not published to the host. The IAM process does not yet connect to NATS or write to the mounted SQLite volume.

The checked-in local Compose stack still exposes the legacy Rauthy `0.38.0` service at `https://localhost:8444` with `LOCAL_TEST=true`, bound to loopback only. This synthetic development service is retained unchanged and is not the selected V1 provider or a production configuration. Do not reuse its volume for another identity-provider instance or production data. The separate Logto POC and the limits of the current IAM code are documented in the [Logto decision](docs/18-logto-provider-adoption.md).

## React administrator sample

Run the sample UI separately from Compose:

```sh
pnpm --filter @ffs2/admin-sample dev
```

Open the local URL printed by Vite (by default `http://127.0.0.1:5173`). The sample shows an administrator console with synthetic users, customer access, roles, and audit entries. Its sign-in button only opens the local preview: it does **not** authenticate with Logto or call IAM. A persistent banner marks the session and data as simulated. This UI is a prototype for the future integration, not an IAM client or an authorization boundary.

Stop the containers without deleting local state with:

```sh
docker compose down
```

The Compose stack is local-development infrastructure, not a production deployment. It does not configure production secrets, external certificates, NATS authentication, operational backups, or a qualified Logto deployment. The existing Compose file has not been migrated from its isolated Rauthy development service.
