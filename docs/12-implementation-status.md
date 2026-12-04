# Implementation status

Date: 2026-12-04.
Status: foundation, SQLite transaction spike and configuration/duration planning; **not a usable IAM service**.

## Delivered boundary

The five-crate workspace follows the dependency direction in the design:

| Crate | Implemented in this slice |
| --- | --- |
| `iam-domain` | Validated identifiers/scopes and pure RBAC; checked integer ISO durations, UTC calendar arithmetic and same-reference bounds |
| `iam-application` | Transaction spike/receipts; typed configuration port and pre-transaction initial session/ticket deadlines plus global audit-age planning |
| `iam-contracts` | Numbered-page validation and the exact response envelope; caller-supplied authorized, filtered, ordered collections |
| `iam-adapters` | Explicit SQLite statements/transactions/migrations and file-backed WAL/FULL/FK; `DefaultConfigAdapter` returns only caller defaults |
| `iam-server` | Composition root with `migrate <sqlite-file>` only; no listening service |

The registration primitive is **not an authorized provisioning endpoint**. It accepts typed inputs from a trusted caller solely for the transaction spike, has no inbound route/CLI command, and creates no memberships, roles, provider approvals, credentials, or sessions. Future provisioning must verify identity evidence, scoped authority, and current security state before integration. Duplicate identity registration is a conflict/denial, not an implemented management retry-idempotency protocol.

Only SQLite persistence is supported. No placeholder adapter is advertised as another supported backend. No test identity can log in: authentication does not exist yet.

## Requirement and backlog coverage

- **P0.2 / part of P1.2 / R18, R30, R31, R38:** approved raw-byte limits, six ASCII trim characters, ASCII lowercasing, strict canonical UUID/ten-digit string forms, system classification, tenant grammar and composite identity; shared JSON fixtures and pure rules. Persisted organization/membership constraints remain future work.
- **Part of P0.14 / R39:** pagination defaults/bounds/envelope, checked offsets, short/empty/out-of-range pages and coherent in-memory totals. No HTTP collection endpoint, eligibility selection, directory, or OpenAPI is implemented.
- **P0.3 / early P1.1, P1.3 / R01, R14, R15, R21, R22:** Linux build workflow, migration creation/upgrade/checksum validation, transaction failure injection, cancellation rollback, deny-after-rollback, and restart tests. The schema is intentionally limited to this spike, not the complete V1 IAM schema.
- **P0.7/P0.10 / part of P1.7:** user-approved exact configuration keys, object-safe typed port/default-only adapter, strict ordered integer durations with combined weeks, sequential UTC calendar stages and same-reference bounds; initial deadline/credential clipping and one global audit-retention lookup. See [the implementation contract](13-configuration-duration-contract.md). No session creation, deadline persistence, refresh/activity lifecycle or audit cleanup is delivered.

This does not close all Phase 0 contracts or complete Phase 1. Pure RBAC inputs are already-resolved trusted state; session/customer-context validation, catalog approvals, actual operator/admin authority, auditing of protected calls, and activity persistence are not implied by a pure permission result.

## Local technical choices

- Build toolchain: Rust/Cargo `1.100.1`, verified in the official Linux image; `rust-toolchain.toml` pins it.
- Base image: `rust:slim-bookworm@sha256:e7e97f5b70b6b2ddad4aa07a235d2cf56863618ea254483aebf9e93fbac6f3bc`, observed on 2026-12-04. The derived development image adds rustfmt/clippy.
- SQLx `0.9.1`, no ORM, literal SQL with bound runtime values. `Cargo.lock` records the resolved dependency graph. This is compatibility qualification, not a full security/advisory assessment of V1 dependencies.
- SQLite: file-backed storage, foreign keys on each connection, WAL, `synchronous=FULL`, one-second busy timeout, four pool connections, two-second pool acquisition timeout. Empty paths, `:memory:` and SQLite `file:` URIs are rejected so URI parameters cannot silently select RAM storage. These are bounded initial engineering settings, **not measured capacity or finalized overload/admission limits**.
- Migration `0001` creates users, exact unique issuer/subject bindings (one per User), audit evidence, linked pending outbox, and an audit-update rejection trigger. Migration `0002` adds evidence-age/publication-state indexes without rewriting data. SQLx records applied versions and SHA-384 checksums. Failed/mismatched/unknown-version migrations reject storage readiness; temporary storage failures remain technical unavailability, not schema incompatibility.
- Audit payloads are closed, internal registration-spike metadata, not the frozen public V1 event schema. They omit issuer/sub and arbitrary request input. Creation/evidence writes share one transaction; a business conflict rolls back before a second denial transaction starts. A failed denial write returns a denial **without** a durable receipt. Audit/outbox failures are not business denials.
- Paging JSON fields are `u32`, exactly representable by JavaScript. Larger numeric values/counts are rejected, never truncated. Internal offsets widen to checked `u64`, with checked database/index conversions. This is an initial Rust boundary representation, not a finalized HTTP/Protobuf schema.
- UTC calendar calculations use Chrono `0.4.45` (`std` only, no clock/timezone) behind domain types. Duration components are checked `u32`; whole-second UTC references/deadlines must fit its finite calendar range. Configuration uses only the two approved namespaces and five approved keys, without guessing the real Config BC's general namespace grammar.

There is no audit relay or retention cleanup yet: pending evidence is never automatically deleted. The controlled audit-update trigger/linkage does not constitute WORM or protection against a privileged SQLite administrator. This slice does not implement backup tooling.

### Commit and cancellation boundary

Before commit submission, dropping/cancelling a transaction rolls back attempted writes. Once `COMMIT` is submitted to the SQLite worker, cancellation or connection loss can make its outcome **unknown to the caller**: either the entire business/audit/outbox transaction is durable or none of it is. Cancellation is not evidence that a submitted commit failed. Success/receipts are returned only after acknowledgement; the spike does not implement retry recovery/idempotency for an unknown commit outcome. Tests probe this boundary and a subsequent writer, not merely WAL reads, and permit either complete outcome while rejecting partial evidence.

## Reproduce the checks

From the repository root with Docker's Linux engine accessible:

```sh
docker compose -f compose.build.yaml build
docker compose -f compose.build.yaml run --rm build cargo test --workspace --locked
docker compose -f compose.build.yaml run --rm build cargo fmt --all -- --check
docker compose -f compose.build.yaml run --rm build cargo clippy --workspace --all-targets --locked -- -D warnings
docker compose -f compose.build.yaml run --rm build cargo run --locked -p iam-server -- migrate /workspace/target/dev-iam.db
```

The source is bind-mounted; registry and target artifacts use named Docker volumes. This is development build configuration, **not production Compose**. The migration command can be safely rerun against an unchanged compatible schema. It neither starts an HTTP/gRPC listener nor bootstraps an operator.

### Development network trust

On a TLS-inspecting network, supply an organization-approved **public root certificate** in PEM format to the development image build. Obtain/verify it through the existing host trust store or your infrastructure team, not from an arbitrary download. Do not export a private key or disable TLS checks.

```sh
docker build --secret id=build_ca,src=approved-root.pem -f deploy/compose/Dockerfile.build -t ffs2-iam-build .
docker compose -f compose.build.yaml run --rm build cargo test --workspace --locked
```

The image name above assumes the default Compose project name `ffs2-iam`; adapt the tag if your project name differs. Compose `run` reuses the built image unless rebuilding is requested. The optional root is installed only in the derived development image; the certificate file stays outside version control. No Windows trust-store changes are made. Rustup downloads use its curl backend with normal system certificate verification. This is unrelated to future IAM runtime mTLS/provider trust and must not define that trust policy.

## Verification record

Initial transaction-slice checks executed successfully on 2026-12-04 inside the Linux development container:

| Check | Result |
| --- | --- |
| Development image build with the host-approved proxy root | Passed; Rust/Cargo `1.100.1`, rustfmt and clippy available |
| `cargo test --workspace --locked` | **68 passed, 0 failed, 0 ignored**: 28 domain/property tests, 15 pagination tests, 6 application orchestration tests, 19 SQLite tests |
| `cargo fmt --all -- --check` | Passed |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | Passed |
| Migration CLI, then rerun against the same development database | Both succeeded |

Configuration/duration slice verified successfully on 2026-12-04 in the same Linux development container:

| Check | Result |
| --- | --- |
| `cargo test --workspace --locked` | **112 passed, 0 failed, 0 ignored**: 46 domain/property tests, 15 pagination tests, 27 application tests, 24 adapter tests; 44 tests added since the initial slice |
| `cargo fmt --all -- --check` | Passed |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | Passed after correcting a collapsible condition in the test double |
| Migration CLI against the existing development database, then rerun | Both succeeded; applied migration files/checksums unchanged |

Shared duration fixtures include 24 accepted syntax cases, 82 rejected cases, 33 deadline cases, 19 bound comparisons and 9 Unix-reference cases. The two invalid `i64` extremes use decimal strings, avoiding JavaScript JSON precision loss. `Cargo.lock` adds only Chrono `0.4.45` to the existing dependency graph; clock/timezone features remain disabled.

The tests exercise pure domain/property rules, shared identifier fixtures, paging DTOs, application orchestration, and temporary file-backed SQLite migrations/transactions. No live IdP, broker, HTTP/gRPC, production durability/power-loss, throughput, revocation-latency, or backup/restore qualification is implied.

## Next gates

1. Qualify standard Rauthy passkey-only/user-verification/fresh-ceremony evidence and administrative-ID-to-OIDC-subject mapping. The documented native `amr`/`auth_time` proof gate remains open; do not substitute mock/static/JWT-time evidence or implement a provider correction before demonstrating necessity.
2. Freeze label Unicode sets, fake snapshot initialization/version boundary and session activity timing/fencing before their implementation. Exact configuration keys and the local duration/port contract are now defined; the real Config BC's general namespace/transport remains future work. Real Organization/Config integrations remain outside V1.
3. Expand the schema through new migrations for organization projection, memberships and sessions, with isolation/concurrency tests. Never modify an applied migration.
4. Deliver subsequent authenticated vertical slices and the audit relay; do not expose this persistence spike as a production provisioning API or silently add default grants.

All other roadmap requirements remain tracked in [the delivery backlog](07-roadmap.md) and [decision register](09-decisions-open-questions.md).
