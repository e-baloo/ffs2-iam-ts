# Implementation status

Date: 2026-12-18.
Status: the IAM core, its HTTP surface and the Keycloak integrations are implemented and were qualified live on a local, isolated Keycloak with disposable SQLite databases. **This is a development build, not a production-ready IAM service**: the provider profile, TLS trust, the real Organization source, NATS, gRPC/mTLS and the operational envelope are still open (see [Not delivered](#not-delivered-or-not-qualified)). This page records what exists in the repository; it never converts an approved design into a claim of delivery. Decision records are in [the decision log](09-decisions-open-questions.md), the backlog and its evidence in [`TODO.md`](../TODO.md).

## What is delivered

### Workspace and foundation

A pnpm workspace with the NestJS/Fastify IAM service (`apps/iam`), a React administrator sample (`apps/admin-sample`) and a framework-free browser client (`apps/iam-browser-client`, Web Locks + BroadcastChannel refresh coordination). The IAM foundation: health endpoint, slug and DI-token primitives, clock port, CustomerId/TenantId normalization, UUIDv7 generation, defaults-only configuration port (the V1 Config adapter returns the supplied string unchanged), a library-backed ISO-8601 duration parser with UTC deadline arithmetic and the shared `PT720H` ceiling for session settings, and SQLite transaction/migration infrastructure (migrations 001–027, checksum and failure recovery tested). SQLite is the development and test store only; there is no production storage or backup commitment.

### Domain and authorization

Pure customer/tenant membership and lifecycle invariants, a default-deny scoped-RBAC evaluator with exact PermissionId matching and explicit-Deny precedence, and tenant/multi-tenant decision helpers. Roles, exact allow/deny role permissions and user or machine-principal assignments are persisted (migration 020). `AuthorizeCustomerOperationService` is the single human access decision: in one transaction it rechecks the token against session, epoch and membership, resolves the exact target inside the session's customer, checks the catalog and the customer's approval, evaluates current scoped roles, and optionally requires strict `PT5M` proof; it writes nothing (ADR-104), and ADR-083 keeps its cost independent of the catalog size. `AuthorizeMachineOperationService` is its machine counterpart: exact audience, current binding/principal/customer, owning catalog, customer approval, the token's scope ceiling and the principal's current roles, the decision staying IAM's. A decision, allow or deny, writes neither activity nor audit (ADR-104); the refresh rotation advances the session's idle deadline.

### Human authentication and sessions

Ordinary Keycloak login (Authorization Code + PKCE, state, nonce, `prompt=login` with `max_age=0`) through `HumanLoginController`, with `__Host-` cookies and exact-Origin checks on mutations. A verified passkey proof must carry the private AMR marker and be younger than 300 000 ms (conservative, with clock-uncertainty and one-second timestamp resolution), and is rechecked at every effect point. The callback resolves only an exact, pre-provisioned `(issuer, sub)` identity; customer selection (list, confirm, cancel; automatic confirmation when one customer is eligible) creates the session, an RS256 access token (`iss/aud/sub/sid/cid/epoch/iat/nbf/exp`) and an opaque refresh family stored as SHA-256 digests. A verified provider login that does not reach an active User leaves one anonymous `authentication.login_denied` event (ADR-093; `session.operator.creation_denied` / `identity-unavailable` for the operator login, ADR-094). Refresh (cookie, signed before consumption, replay revokes the family), logout (Bearer, session and family together) and global customer switch (epoch advance, every earlier session revoked) are routes with their audit/outbox events. Per-customer OIDC-connection approvals and the closed `webauthn_uv_v1` assurance policy gate eligibility (migration 009). A provider outage is answered `503` with `Retry-After: 30` at the callback (ADR-089); the Keycloak SSO session is deliberately not ended at logout (ADR-088).

Signing keys: a restricted absolute-path PEM signer and a local keyring of 1–16 public RS256 keys; a trusted manifest reloaded atomically on `SIGHUP`, which does not stop the process (ADR-092; a failed reload keeps the last-known-good pair, with generic stderr messages and no audit). The keyring is published read-only at `GET /.well-known/jwks.json` (ADR-090, `Cache-Control: public, max-age=300`, no discovery document or key push).

### Platform operators

Global operator sessions (ADR-065, migration 023; audience `ffs2-iam-operator`, same key and issuer) with their own Keycloak connection and routes `GET /operator/auth/login/start|callback`, `POST /operator/auth/refresh|logout` (cookie `__Host-iam_operator_refresh`) (ADR-066). The `PlatformOperatorGuard` accepts only the operator token and requires a `PT5M` proof for mutations. Operators grant and revoke operator bindings (ADR-067/068, never the last usable operator), list operators (ADR-071), import permission catalogs and approve or withdraw them per customer with the importer ≠ approver rule (ADR-072), manage roles and assignments (ADR-073), read catalogs, approvals and roles (ADR-074), register machine principals and bindings (ADR-078), provision Users and memberships (ADR-086), set the per-customer connection approval and assurance policy (ADR-087, migration 027) and suspend or reactivate a User globally (ADR-062/064). `ProvisionCustomerIamAdminService` (ADR-058) is the only code that creates the reserved `customer-iam-admin` role.

### Customer administration

Behind the Bearer guard and the customer decision: `GET /admin/roles`, `/admin/roles/{roleId}`, `/permissions`, `/assignments`, `/admin/memberships`, `/admin/tenants/{tenantId}/memberships` (label search `q`, ADR-057; optional display label, ADR-055/056), `PUT /admin/memberships/{userId}/label`, `PUT /admin/memberships/{userId}/status` (ADR-061), and `PUT`/`DELETE /admin/roles/{roleId}/assignments/users/{userId}` (ADR-059/060, last-administrator rule). The built-in `bc-iam:*` permissions are ADR-054.

### Machine clients

Keycloak is the upstream credential authenticator behind IAM-owned contracts (ADR-048/049/051; [provider adoption record](19-keycloak-provider-adoption.md)). Machine principals and exact client bindings (at most two active per principal, migrations 014–015; a principal can be retired as a whole with its active bindings by `DELETE /operator/machine-principals/{id}`, ADR-096), the resource/catalog/approval policy (migrations 016–017), an RS256 `typ=at+jwt` machine token (exact `aud`, `bid`, PermissionId scope ceiling, 300 s, 30 s tolerance) and `POST /oauth2/token` (ADR-091): HTTP Basic client authentication, strict form, RFC 6749 errors, `no-store`, 4 KiB body bound, refusals audited as `machine.token.issuance_denied`. Rate limiting is left to the reverse proxy.

### Inter-BC gRPC

`IamAuthorizationGrpcServer` (ADR-099, `adapters/inbound/grpc/`) serves `IntrospectSession`, `CheckPermission` and `CheckPermissions` from the embedded `authorization.proto` for customer access tokens and, since ADR-100, `CheckMachinePermission` for IAM machine access tokens (the audience is the BC's own `machineResource` from the manifest; `AuthorizeMachineOperationService.execute`), over mandatory mutual TLS, only when `IAM_GRPC_CONFIGURATION_FILE` is set (otherwise no port is opened; a manifest without the customer session services fails startup). A calling BC is bound by the SHA-256 fingerprint of one of at most two pinned self-signed certificates (`PinnedFingerprintBcCallerIdentityResolver`, behind `BcCallerIdentityResolverPort`), may call only its allowed methods and ask only about its PermissionId namespaces, and shares a bounded admission limit (64 calls by default, then `RESOURCE_EXHAUSTED`). `CheckPermissions` is one OR group decided in one transaction (`AuthorizeCustomerOperationService.executeAny`). No PKI is installed or planned in this repository; the trust material and any later SAN-URI binding come from the infrastructure BC.

### Process roles

One bundle per entry point in `apps/iam/dist` (ADR-101): `main.js` runs every role in one process (local development, the container default and the composition tests), `main-api.js` serves the HTTP surface, `main-grpc.js` the inter-BC gRPC transport, `main-worker.js` the retention cleanups, the provider status synchronisation and the fake Organization bootstrap, and `main-migrate.js` applies the migrations once and exits. Each long-running role serves `/health/live` and `/health/ready` on `PORT` (3000 api, 3001 grpc, 3002 worker by default); only `api` and `all` mount the business routes and the API documentation. Only `all` and `main-migrate.js` migrate: the other roles refuse to start on a database that is not current. `createIamModule(role)` builds the role's root module from the same providers as `AppModule`. Compose has a `split` profile for them (`iam-migrate`, `iam-api`, `iam-grpc`, `iam-worker`). `/health/ready` is real (ADR-102): it answers `503` without detail while the database cannot be read, the gRPC port is not bound (`grpc`) or a worker scheduler has failed three cycles in a row, and journals each change of state; `/health/live` stays constant. Not delivered: a live run of the split under load, and Caddy in front of the split api.

### Organization projection

Source events apply to the local projection (ADR-075, migration 026): revision fence, tombstones that stay deleted, a persisted quarantine for tenants whose customer is unknown, audited status transitions. The quarantine is bounded (1 000 per customer, 10 000 in total, overflow rejected with the audited reason `quarantine-full`) and `ResyncOrganizationProjectionService` applies complete snapshots under a persisted per-source watermark checkpoint with a run trace (ADR-097, migration 028): older snapshots are refused, an unreadable source leaves the projection serving, absent entities are counted and never removed. With `IAM_ORGANIZATION_FAKE_BOOTSTRAP=true` the projection is resynchronized once at startup from the versioned fake snapshot (ADR-076/097). The in-memory `FakeOrganizationAdapter` and the projection are not a real Organization source.

### Audit, outbox and maintenance

Atomic audit/outbox writes with redacted, catalog-validated events ([catalog](16-audit-event-catalog-extension-proposal.md)); a local publisher that logs synthetic payloads (no NATS); optional OTLP/HTTP, payload-free metrics (Prometheus routing and alerts belong to Infra/Operations). Default-on in-process cleanups of audit retention (ADR-070) and of ended sessions (ADR-069), each under a per-task lease in the shared database (migration 025). Issued machine tokens (`machine.token.issued`) are audited as a **sample**, at most one event per principal, permission and reason per 60 s window and process, with the repeats counted in the log (ADR-095). Reading audit events is not an IAM function: IAM writes them, another BC and UI read them.

### Provider account status

When `IAM_KEYCLOAK_STATUS_*` is configured, a timer reads each active bound identity's `enabled` flag through the Keycloak Admin REST API and suspends the User as the `system` actor on a confirmed disablement only (ADR-063; the status client needs the `view-users` role **and** the `kc-admin-api` default client scope on Keycloak 26.8).

### HTTP contract

The OpenAPI 3.1 document is generated from the runtime Zod contracts and committed at `docs/openapi/iam.openapi.json` (ADR-079; 70 operations, a test fails on drift, camelCase names with the RFC 6749 OAuth names as the documented exception, ADR-085). It is served at `/api-docs/openapi.json` with Swagger UI at `/api-docs` (ADR-084, switch `IAM_OPENAPI_ENABLED`). Operation ids and proxy base paths are not frozen.

### Administrator sample

`apps/admin-sample` offers a clearly labeled simulated demo and an opt-in real-session path (IAM login, customer selection and switch, logout, members and roles read and write through the Bearer token). It has no audit view and is not an authorization boundary. Run it with `pnpm --filter @ffs2/admin-sample dev`.

## Qualified live

All on the isolated Keycloak `26.8.2` at port 18081 (realm `iam-passkey-test`, synthetic users) and disposable SQLite databases, each with explicit approval; the evidence is in `TODO.md`:

- Passkey/UV claim path, UV=false rejection, mapper max-age boundary, password/OTP/recovery negatives (2026-12-13 to 2026-12-15); first-operator bootstrap callback and its replay refusal (2026-12-16).
- Normal login end to end in Chrome with a virtual WebAuthn authenticator: selection, members and roles reads, switch, reload refresh, logout, refresh rotation and replay; token expiry; stopping Keycloak (established sessions keep working, new logins fail safely) (2026-12-18).
- Operator login and the `/operator` routes, including the two-person catalog rule and fresh-proof expiry (2026-12-18).
- Machine token exchange, `POST /oauth2/token`, its edge cases (secret rotation, binding overlap, paused and faulty provider) and the published JWKS (2026-12-18).
- Key rotation by `SIGHUP` with the old and new `kid` overlapping, then the old key retired (customer, operator and machine tokens, published JWKS, refused reload), and the `503` + `Retry-After: 30` answer of the human and operator callbacks against a stopped Keycloak (2026-12-18, ADR-092; the first run found that `SIGHUP` also shut the process down).
- Account-disablement synchronization: suspension within seconds with sessions revoked, no reactivation, no action during a provider outage (2026-12-18).

## Not delivered or not qualified

- **Business routes.** IAM has no business resource routes; the customer-facing surface is IAM administration only. Consuming BCs verify IAM tokens locally from the published JWKS; no consuming-API qualification exists.
- **Browser TLS trust** (Chrome and the passkey origin) is deferred (decision 2026-12-15). The production Keycloak profile (image, domain/TLS/RP ID, realm, keys, account and passkey policy) is undefined and belongs to Infra/Ops (ADR-098).
- **Not re-run live:** multi-tab refresh in real tabs. HTTP and mutual-TLS gRPC throughput with real RS256 signing is measured locally (ADR-103, docs/08); not covered there: TLS on the HTTP side (it ends at the reverse proxy), several `api` processes, a client on another host and soak runs.
- **Organization:** no real source, transport, inbox (`eventId` deduplication) or resync trigger beyond the fake startup run, all postponed to the external Organization BC integration (ADR-098); Entra ID/Google adapters are future and do not qualify Keycloak.
- **Transport:** no NATS/JetStream adapter. gRPC serves the three V1 authorization methods for customer access tokens and the machine decision `CheckMachinePermission` over mandatory mTLS (ADR-099, ADR-100, off unless `IAM_GRPC_CONFIGURATION_FILE` is set); not delivered: an OR group for machine decisions, a SAN-URI binding and any PKI (none is planned in this repository), a reload without restart, decision receipts and a live run with a real BC. No audit publication mapping exists for any event.
- **Audit gaps** ([inventory G1–G8](16-audit-event-catalog-extension-proposal.md#inventory-of-unaudited-transitions-2026-12-18); G1 is closed by ADR-093 and ADR-094, G2 (authorization refusals) by ADR-095 and removed again by ADR-104, G3 by ADR-095, G7 by ADR-096; G5, G6 and G8 are explicitly out of V1: membership removal and tenant-membership status, User deletion, global catalog retirement, role metadata change and authentication-configuration kind replacement).
- **Authorization gaps:** resource ownership, per-permission scope levels, decision receipts, audit of allows and cache use (a bounded in-process cache primitive exists, no TTL or key contract is qualified).
- **Operators:** no connection registry, no operator console, no two-person rule for operator grants, no global catalog retirement.
- **Operations:** no HTTP rate limiting (reverse proxy), no cleanup or status-sync metrics, no lease for the status synchronization, no automated key rotation, no durable-delivery relay worker. Backup, RPO/RTO and production sizing are outside the project (ADR-037/R47).
- Keycloak SSO/recovery behavior beyond the configured flow, physical authenticators and identity lifecycle are unqualified; the historical Rauthy and Logto records do not apply.

## Verification

`pnpm check` (pnpm `12.15.0`) on 2026-12-18: IAM type-check and 1 337 tests in 178 files, the React sample and browser-client suites, and the production builds, all passing. Live runs never touched a durable IAM database; the optional load suite is `pnpm qualify:load` (ADR-082).

## Next implementation gates

1. Keep business routes closed until a consuming BC needs them. gRPC/mTLS serves customer access tokens (ADR-099) and the single-permission machine decision (ADR-100); do not add an OR group for machines or claim a PKI-backed identity without a new decision.
2. The real Organization source, transport, inbox and resync trigger are decided with the external Organization BC (ADR-098); the snapshot/watermark contract and the quarantine bound are delivered (ADR-097). Freeze label Unicode and recreation semantics first.
3. Qualify what remains live: multi-tab refresh in real tabs. The production Keycloak profile and browser TLS trust are Infra/Ops work (ADR-098).
4. Complete the contract-gated audit/outbox events and the NATS adapter only after the event format and every BC producer are approved.
5. Continue vertical slices in the [roadmap](07-roadmap.md) order with acceptance tests; do not expose unauthenticated registration or provisioning shortcuts.
