# Implementation status

Date: 2026-12-04.
Status: documentation baseline only; **not an implemented or usable IAM service**.

## Repository state

The repository contains design documents under `docs/`, plus root `LICENSE.md` and `mise.toml` setup files. It has no `package.json`, TypeScript/NestJS source, Zod schemas, migrations, Protobuf files, Docker Compose files, generated OpenAPI document, or executable application command. Consequently, this document does not claim that any application feature, persistence slice, transaction spike, or test has been delivered.

The architecture target is TypeScript with NestJS and Zod v4, using a pnpm workspace, Vite for builds, and Vitest for tests. These are planned tool choices, not installed or qualified components. Older implementation-status text described source files, migrations, and successful test runs that are not present in this repository checkout; those delivery claims are superseded and must not be used as evidence of current implementation or verification.

## What is specified, not implemented

- Domain and security requirements, including canonical identifiers, scoped RBAC, sessions, customer selection, refresh rotation, machine principals, phishing-resistant authentication, and revocation objectives.
- SQLite as the V1 source of truth, explicit SQL, versioned migrations, and a transaction-scoped business/audit/outbox unit of work; no ORM.
- Runtime validation with Zod v4 and a NestJS application/composition boundary.
- A defaults-only configuration adapter and the exact duration/configuration contract in [the configuration and UTC duration contract](13-configuration-duration-contract.md).
- An integrated fake Organization source, public generated OpenAPI/Swagger UI, gRPC/Protobuf contracts, audit outbox/NATS export, and a TypeScript interoperability example as roadmap items.

These are design requirements and planned work, not implemented features. No test/build result, Rauthy integration, security qualification, performance measurement, or operational guarantee is claimed.

## Next implementation gates

1. Establish the pnpm workspace and Node.js/TypeScript/NestJS toolchain; verify the initial Node.js `26`/pnpm `12` pins in `mise.toml`, qualify Vite's Node build and Vitest's test transform for NestJS decorators/metadata, add a separate TypeScript type check, and create a reproducible Linux-container workflow. Select compatible remaining versions only after checking NestJS, Zod v4, OpenAPI generation, and gRPC/mTLS integration.
2. Freeze the remaining technical contracts identified in [the decision register](09-decisions-open-questions.md), especially the Rauthy proof gate, label Unicode sets, SQLite transaction semantics, and session activity/fencing.
3. Implement and test pure TypeScript domain identifiers and rules, with shared fixtures and Zod boundary schemas.
4. Prove atomic SQLite business/audit/outbox transactions and versioned migration behavior using the selected Node.js driver.
5. Deliver subsequent vertical slices in the [roadmap](07-roadmap.md); do not expose an unauthenticated registration or provisioning shortcut.

See the [delivery roadmap](07-roadmap.md) for phase ordering and acceptance criteria. No code change should convert these planned capabilities into a claim of delivery without corresponding source and verification evidence.
