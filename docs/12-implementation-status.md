# Implementation status

Date: 2026-12-04.
Status: an initial TypeScript development foundation is implemented; **this is not yet a usable IAM service**.

## Repository state

The repository now has a pnpm workspace and one TypeScript/NestJS application package. Delivered code includes the health endpoint, shared slug and DI-token primitives, a clock port/adapter, CustomerId/TenantId normalization, customer-scoped `TenantKey`, organization lifecycle, pure customer/tenant membership invariants, explicit scope and all-or-nothing target helpers, a default-deny scoped-RBAC evaluator, and tenant/multi-tenant domain decision helpers that combine membership, lifecycle, and scoped RBAC. These authorization helpers do not check sessions, epochs, recent authentication proof, trusted resource ownership, or audit and are not an end-to-end IAM authorization service. Other foundation includes a defaults-only configuration port/adapter; a library-backed duration-parser port with strict contract validation and UTC deadline calculations; and SQLite transaction/migration infrastructure. Startup migrations now include core User/external identity, organization projection, membership, and audit/outbox tables; transaction-scoped membership reads/writes, audit/outbox appends, a generic audited-command boundary, a leased outbox relay core with JetStream publisher, initial payload-free outbox/audited-transaction metrics, and bounded calendar-aware cleanup of published audit/outbox pairs are implemented. The cleanup service performs the global default configuration lookup but has no scheduled invocation; metrics are internal and process-local, not an external exporter or alert integration. The relay is not yet composed as a background worker; the HTTP process still has no product provisioning/session use cases or consumer. Vite builds a Node server entry point; TypeScript type-checking runs separately; Vitest checks emitted NestJS constructor metadata, exercises the decorated controller and duration/config DI bindings, proves SQLite rollback/deny behavior during simulated audit outage, membership constraints, lease recovery, payload-free metrics, retention boundaries and atomic cleanup, audit/outbox atomicity, and migration upgrade/checksum/failure recovery.

The local Compose stack starts the IAM health-only process, Caddy HTTPS reverse proxy, JetStream-enabled NATS, and Rauthy `0.38.0` with `LOCAL_TEST=true`. Compose validation, container build, service startup, health routing, and the NATS health endpoint have been checked. The stack is development-only; Rauthy login/passkey policy, certificate trust, production secrets, and operational recovery have not been qualified.

Current verification used Node.js `26.12.1` and pnpm `12.15.0`: TypeScript type-check passed, all 163 tests passed, Vite build passed, `docker compose config --quiet` passed, and the Docker image's type-check/test/build steps passed. The locally started Compose stack was smoke-tested; its containers remain running unless explicitly stopped.

## What is specified, not implemented

- Authentication/OIDC login, passkey proof qualification, account/session lifecycle, refresh rotation, authorization, scoped RBAC, machine principals, bootstrap, and revocation behavior.
- The complete production IAM schema/migrations, most transaction-scoped business repositories/use cases, session-deadline persistence, business audit/outbox wiring, scheduled audit cleanup, external metrics/alert export, and a composed NATS background publisher/consumer. The relay core and JetStream adapter are not yet wired to a worker; no real NATS connection/stream is opened, and the HTTP process still performs no IAM business writes.
- The full application/API contract, gRPC/Protobuf, public generated OpenAPI/Swagger UI, integrated fake Organization source, and provisioning tooling.
- Organization projection ingestion, source revision/tombstone fencing, labels, membership persistence/use cases, role/permission persistence and full authorization. The pure tenant-scoped evaluator combines supplied membership/lifecycle facts with RBAC, but does not check sessions, projection freshness, trusted resource ownership or audit, so it is not an end-to-end access decision.
- The real Config BC integration; V1's `DefaultConfigAdapter` returns the supplied string unchanged. The pure session deadline plan is not session creation or lifecycle behavior.
- Production deployment, Rauthy security/passkey qualification, trusted host/browser TLS, backups, RPO/RTO achievement, and performance or durability guarantees.

The Rauthy container's successful startup/HTTP redirect is not evidence that OIDC, password/passkey enrollment, proof claims, or client credential rotation work. `LOCAL_TEST=true` uses demonstration configuration and must remain isolated from production data or secrets.

## Next implementation gates

1. Complete P1.2/P1.4 by wiring the pure tenant/multi-target decisions with current session, epoch, authentication-proof and trusted resource checks in an application use case; define role/permission persistence only from approved catalog contracts. Freeze label Unicode and source revision/recreation semantics before projection integration. Keep the wildcard configuration scope separate from business identity.
2. Extend the initial core SQLite schema with session/RBAC and audit/outbox structures, then add transaction-scoped repositories and an audited application use case; keep remaining open session/provider contracts explicit.
3. Keep the Rauthy proof gate, provider claims, and authentication/session work blocked from security claims until qualified against the selected release.
4. Continue vertical slices with acceptance tests from the [roadmap](07-roadmap.md); do not expose unauthenticated registration or provisioning shortcuts.

See the [delivery roadmap](07-roadmap.md) for phase ordering and acceptance criteria. No code change should convert these planned capabilities into a claim of delivery without corresponding source and verification evidence.
