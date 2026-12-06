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

The local IAM health endpoint is available at `https://localhost:8443/health/live` through Caddy's local internal CA. For a first transport smoke test, `curl -k https://localhost:8443/health/live` skips certificate verification for that one command only; do not disable certificate validation in application code. The Caddy certificate is not automatically trusted by the host/browser.

NATS JetStream is available on `127.0.0.1:4222` and persists data in a named volume. Its monitoring endpoint is not published to the host. IAM initializes its SQLite schema and has internal persistence slices, but it does not yet expose ordinary business writes or connect to NATS.

Keycloak runs as a separate POC under [`poc/keycloak`](poc/keycloak/README.md), not in this Compose stack. Rauthy has been removed from the checked-in stack; its stopped containers and data volumes are retained for now. The Keycloak POC is development-only and does not qualify the authentication-proof profile or a production deployment.

## React administrator sample

Run the sample UI separately from Compose:

```sh
pnpm --filter @ffs2/admin-sample dev
```

Open the local URL printed by Vite (by default `http://127.0.0.1:5173`). The sample shows an administrator console with synthetic users, customer access, roles, and audit entries. Its sign-in button only opens the local preview: it does **not** authenticate with Keycloak or call IAM. A persistent banner marks the session and data as simulated. This UI is a prototype for the future integration, not an IAM client or an authorization boundary.

Stop the containers without deleting local state with:

```sh
docker compose down
```

The Compose stack is local-development infrastructure, not a production deployment. It does not configure production secrets, external certificates, NATS authentication, operational backups, or a qualified Keycloak deployment. The separate Keycloak POC uses development mode and an embedded database; it must not be used for production data.
