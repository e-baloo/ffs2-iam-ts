# FFS2 IAM

TypeScript/NestJS IAM service. The current implementation is an initial development foundation, not a usable IAM service: it provides a health endpoint, validated configuration/domain contract primitives, and local development infrastructure. Authentication, persistence, authorization, audit, and gRPC flows are not implemented yet.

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

Rauthy is exposed at `https://localhost:8444` with `LOCAL_TEST=true`, bound to loopback only. This mode uses hard-coded demonstration secrets and is for local evaluation only; it is not a security or passkey qualification. The pinned `0.38.0` development volume is isolated from other projects; Rauthy documents this release as non-downgradable to 0.37. Do not reuse this local volume for another Rauthy instance or production data.

Stop the containers without deleting local state with:

```sh
docker compose down
```

The Compose stack is local-development infrastructure, not a production deployment. It does not configure production secrets, external certificates, NATS authentication, operational backups, or a qualified Rauthy policy.
