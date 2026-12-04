# Implementation status

Date: 2026-12-04.
Status: an initial TypeScript development foundation is implemented; **this is not yet a usable IAM service**.

## Repository state

The repository now has a pnpm workspace and one TypeScript/NestJS application package. Delivered code includes the health endpoint, shared slug and DI-token primitives, a clock port/adapter, CustomerId/TenantId normalization, customer-scoped `TenantKey`, organization lifecycle, and pure customer/tenant membership invariants, a defaults-only configuration port/adapter, a library-backed duration-parser port with strict contract validation and UTC deadline calculations, a SQLite unit-of-work transaction spike, and a standalone versioned migration runner. Vite builds a Node server entry point; TypeScript type-checking runs separately; Vitest checks emitted NestJS constructor metadata, exercises the decorated controller and duration-port binding, proves SQLite rollback/deny behavior, and tests migration upgrade/checksum/failure recovery.

The local Compose stack starts the IAM health-only process, Caddy HTTPS reverse proxy, JetStream-enabled NATS, and Rauthy `0.38.0` with `LOCAL_TEST=true`. Compose validation, container build, service startup, health routing, and the NATS health endpoint have been checked. The stack is development-only; Rauthy login/passkey policy, certificate trust, production secrets, and operational recovery have not been qualified.

Current verification used Node.js `26.12.1` and pnpm `12.15.0`: TypeScript type-check passed, all 111 tests passed, Vite build passed, `docker compose config --quiet` passed, and the Docker image's type-check/test/build steps passed. The locally started Compose stack was smoke-tested; its containers remain running unless explicitly stopped.

## What is specified, not implemented

- Authentication/OIDC login, passkey proof qualification, account/session lifecycle, refresh rotation, authorization, scoped RBAC, machine principals, bootstrap, and revocation behavior.
- The production IAM schema/migrations, migration-on-startup/readiness integration, application use-case integration with SQLite, session-deadline persistence, product audit/outbox writes, audit cleanup, and a NATS publisher/consumer. Test-only transaction and migration prototypes prove atomic rollback/durable deny persistence and migration-history/checksum/recovery behavior; they do not mean the IAM process writes business state. The HTTP process does not yet use its mounted data volume or connect to NATS.
- The full application/API contract, gRPC/Protobuf, public generated OpenAPI/Swagger UI, integrated fake Organization source, and provisioning tooling.
- Organization projection ingestion, source revision/tombstone fencing, labels, membership persistence/use cases, scoped RBAC, and authorization. Pure membership predicates enforce same-user/customer and active parent/child prerequisites only; they do not grant access.
- The real Config BC integration; V1's `DefaultConfigAdapter` returns the supplied string unchanged. The pure session deadline plan is not session creation or lifecycle behavior.
- Production deployment, Rauthy security/passkey qualification, trusted host/browser TLS, backups, RPO/RTO achievement, and performance or durability guarantees.

The Rauthy container's successful startup/HTTP redirect is not evidence that OIDC, password/passkey enrollment, proof claims, or client credential rotation work. `LOCAL_TEST=true` uses demonstration configuration and must remain isolated from production data or secrets.

## Next implementation gates

1. Continue P1.2 from the tenant-key/lifecycle/membership predicates into role/scope ownership and all-or-nothing multi-tenant rules; freeze label Unicode and source revision/recreation semantics before implementing those open projection rules. Keep the wildcard configuration scope separate from business identity.
2. Define and approve the physical IAM schema, then add its versioned migrations and connect the existing standalone migration/unit-of-work prototypes to application startup and transaction-scoped repositories.
3. Keep the Rauthy proof gate, provider claims, and authentication/session work blocked from security claims until qualified against the selected release.
4. Continue vertical slices with acceptance tests from the [roadmap](07-roadmap.md); do not expose unauthenticated registration or provisioning shortcuts.

See the [delivery roadmap](07-roadmap.md) for phase ordering and acceptance criteria. No code change should convert these planned capabilities into a claim of delivery without corresponding source and verification evidence.
