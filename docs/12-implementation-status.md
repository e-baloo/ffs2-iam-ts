# Implementation status

Date: 2026-12-04.
Status: an initial TypeScript development foundation is implemented; **this is not yet a usable IAM service**.

## Repository state

The repository now has a pnpm workspace and one TypeScript/NestJS application package. Delivered code includes the health endpoint, shared slug and DI-token primitives, a clock port/adapter, CustomerId/TenantId normalization, a defaults-only configuration port/adapter, the approved integer duration parser and UTC deadline calculations, and a SQLite unit-of-work transaction spike. Vite builds a Node server entry point; TypeScript type-checking runs separately; Vitest checks emitted NestJS constructor metadata, exercises the decorated controller, and proves SQLite rollback/deny behavior at runtime.

The local Compose stack starts the IAM health-only process, Caddy HTTPS reverse proxy, JetStream-enabled NATS, and Rauthy `0.38.0` with `LOCAL_TEST=true`. Compose validation, container build, service startup, health routing, and the NATS health endpoint have been checked. The stack is development-only; Rauthy login/passkey policy, certificate trust, production secrets, and operational recovery have not been qualified.

Current verification used Node.js `26.12.1` and pnpm `12.15.0`: TypeScript type-check passed, all 95 tests passed, Vite build passed, `docker compose config --quiet` passed, and the Docker image's type-check/test/build steps passed. The locally started Compose stack was smoke-tested; its containers remain running unless explicitly stopped.

## What is specified, not implemented

- Authentication/OIDC login, passkey proof qualification, account/session lifecycle, refresh rotation, authorization, scoped RBAC, machine principals, bootstrap, and revocation behavior.
- The production IAM schema/migrations, application use-case integration with SQLite, session-deadline persistence, product audit/outbox writes, audit cleanup, and a NATS publisher/consumer. A test-only transaction spike proves atomic rollback and durable deny persistence; it does not mean the IAM process writes business state. The HTTP process does not yet use its mounted data volume or connect to NATS.
- The full application/API contract, gRPC/Protobuf, public generated OpenAPI/Swagger UI, integrated fake Organization source, and provisioning tooling.
- The real Config BC integration; V1's `DefaultConfigAdapter` returns the supplied string unchanged. The pure session deadline plan is not session creation or lifecycle behavior.
- Production deployment, Rauthy security/passkey qualification, trusted host/browser TLS, backups, RPO/RTO achievement, and performance or durability guarantees.

The Rauthy container's successful startup/HTTP redirect is not evidence that OIDC, password/passkey enrollment, proof claims, or client credential rotation work. `LOCAL_TEST=true` uses demonstration configuration and must remain isolated from production data or secrets.

## Next implementation gates

1. Complete domain invariants and approved boundary contracts beyond the initial identifier/configuration primitives; keep the wildcard configuration scope separate from business identity.
2. Prototype SQLite transaction atomicity and then implement explicit SQL, versioned migrations, and the transaction-scoped business/audit/outbox boundary.
3. Keep the Rauthy proof gate, provider claims, and authentication/session work blocked from security claims until qualified against the selected release.
4. Continue vertical slices with acceptance tests from the [roadmap](07-roadmap.md); do not expose unauthenticated registration or provisioning shortcuts.

See the [delivery roadmap](07-roadmap.md) for phase ordering and acceptance criteria. No code change should convert these planned capabilities into a claim of delivery without corresponding source and verification evidence.
