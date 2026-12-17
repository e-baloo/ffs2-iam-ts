# Boundary contracts and TypeScript integration

Future repository path: `docs/05-contracts.md`.
Scope: R02, R05, R06, R09, R12, R14, R17, R18, R20, R23–R34, R36–R54.

## Sources of truth

| Channel | Contract source | Consumers |
| --- | --- | --- |
| gRPC | Versioned Protobuf in `contracts/proto/iam/v1/` | NestJS gRPC handlers and generated TypeScript clients. |
| HTTP APIs | Zod v4 boundary schemas and OpenAPI generated from those schemas, served with public Swagger UI | NestJS handlers, inferred TypeScript types/client, and human readers. |
| Organization and audit events | Versioned Zod v4 schemas, generated/derived JSON Schema, and example fixtures | TypeScript consumers/publishers and runtime validators. |
| Business IDs | Explicit canonicalization specification and shared fixtures | Zod v4 parsers and distinct branded TypeScript types. |

Keep domain types separate from NestJS transport DTOs and database models. TypeScript interfaces and generated Protobuf declarations do not validate arbitrary untrusted JSON at runtime; use Zod v4 parsing at every untrusted boundary.

Generate OpenAPI and event JSON Schema from the canonical Zod v4 schemas, export the artifacts, and review them in CI. Protobuf remains canonical for gRPC wire shape. Do not independently edit Zod schemas, TypeScript interfaces, and JSON schemas and hope they agree; qualify the selected Zod v4/OpenAPI toolchain before implementation.

## Proposed HTTP surface

These are endpoint responsibilities, not a frozen routing specification. Freeze exact paths, resource DTOs, errors and idempotency in phase 0; pagination follows the approved contract below.

| Group | Responsibilities |
| --- | --- |
| Authentication | Controlled provider/connection choice, including approved local Keycloak accounts, and OIDC start/callback returning opaque selection cookies or a committed customer-bound session/JWT/refresh. The internal non-HTTP flow is composed; no complete public login flow is wired. |
| Customer selection | List eligible customers, confirm one and cancel the temporary context; automatically confirm a single eligible customer through the same protected mutation. Only the dedicated opaque ticket is accepted here. |
| Sessions | Refresh, current session, logout, global customer switch. |
| Self queries | Current identity and paginated authorized customer/tenant contexts including identifiers and labels; never unrestricted global directories. |
| Operator administration | Approved customer connections, first customer admin, controlled last-admin override, machine authority configuration. |
| Customer users | Provision known identities, manage customer memberships/status, manage tenant memberships. |
| RBAC | Define permitted scoped roles, assign/revoke scoped roles, query effective scoped permissions. |
| Machines | Create/deactivate customer-bound principals, register/retire verified OAuth client bindings. |
| Operations | Health/readiness, metrics, controlled projection synchronization status. |
| API documentation | Public generated OpenAPI document and Swagger UI for HTTP routes; documentation access grants no API permission. |

There is **no public registration or general-purpose bootstrap API**. The current implementation has a dedicated local, configuration-gated Keycloak start/callback path for the first operator; it is forbidden in production, requires an exact pre-authorized OIDC subject, and must be qualified before use. It does not create sessions or ordinary users. Preserve one-time completion and no startup/rerun regrant; see [ADR-048](19-keycloak-provider-adoption.md).

Keycloak is the initial human OIDC provider and upstream machine-client authenticator behind IAM-owned contracts under ADR-048/051. An isolated `26.8.2` passkey-test realm/client and required WebAuthn flow are provisioned, but no complete ordinary user/token flow has been qualified. The bootstrap path is wired; the ordinary callback/context/confirmation flow, RS256 signing, token/session verifier, and refresh-to-access-token rotation exist only as internal slices, with no HTTP/DI guard or public key publication; controlled internal signer/keyring rotation is available through a trusted manifest and SIGHUP. The initial IAM machine request/JWT profile, signer/verifier, non-HTTP issue/authenticate services, and empty-by-default SQLite resource/catalog/customer-scope tables plus policy reader are also internal slices. Catalog import and customer approval exist only as internal, non-HTTP use cases; no machine endpoint or public JWKS is exposed. Provider tokens are not the Batch-facing contract. The private AMR-to-UV mapping depends on positive and negative qualification of the required WebAuthn realm flow and mapper. The connection model still supports multiple approved records per customer. Entra/Google human routing and provider-specific adapters are future reference architecture, not V1 implementation or real-integration gates.

SPA/IAM routes share one approved HTTPS origin behind a reverse proxy; Keycloak issuer origin need not match. Exact hostname/routes remain technical and examples synthetic; production proxy certificates belong to Ops/Infra. Preserve Origin/CSRF, Secure/HttpOnly refresh, JWT memory and public Swagger with protected API calls.

Keycloak outage leaves existing valid reliably verifiable IAM human sessions and normal local refresh available subject to current RBAC/epoch/storage/required committed writes/deadlines, without absolute/proof extension. New login/reauthentication is unavailable; stale proof blocks sensitive operations. Do not introduce a mandatory live provider availability probe per protected call. Keycloak human-account disablement detection uses authoritative account-status reads and verified notifications only if actually supported, with an unmeasured nominal end-to-end maximum five-minute blocking objective while IAM/provider are healthy. Confirmed disabled identity remains blocked through outage; durable session/epoch revocation and status-mutation audit/outbox share a local transaction, reenablement never revives old sessions. Freeze notification verification/support, limited administrative-read credentials/scopes, bounded registered/active identity scans, exact issuer/sub mapping, cadence/revisions/fencing; no global exposed directory or machine-disablement protocol. Provider calls occur outside transactions.

The selected Keycloak proof mapping and code boundary are documented in [the adoption record](19-keycloak-provider-adoption.md). The verifier requires a private AMR marker and pins RS256, but no configured realm has established that the marker only follows WebAuthn with UV; ordinary login and customer selection are exposed over HTTP only as described in the human HTTP transport note; protected business routes are not implemented; the Bearer guard exists but no route uses it. Earlier Rauthy/Logto research is historical. No IAM password/passkey/OTP endpoint or weaker-proof fallback is allowed.

Each administrative operation explicitly declares customer/tenant scope and required permission. Customer admins cannot assign platform roles or manage another customer's IdP connections.

Operator/customer-admin operations also require trusted proof of phishing-resistant authentication; a role assignment, valid JWT signature or generic MFA indicator alone is insufficient. The semi-automatic local-account provisioning tool is a consumer of existing authorized management endpoints, not a new password/OTP API. Use authoritative provider identity evidence, scoped permissions and a defined idempotency protocol for retrying imports.

Require actual verified phishing-resistant authentication aged less than `PT5M` only for role/role-permission/assignment changes, admin removal including effective suspension/demotion, approved authentication connection/policy configuration and machine credential/client-binding registration/rotation/retirement. Classify actual effects across endpoints, including indirect changes; a User/membership/status endpoint cannot bypass an effective admin-removal check. Other ordinary management mutations need a valid strong session and RBAC without this extra check; reads also do not require it. Recent JWT issuance/refresh is insufficient. Freeze safe stale/insufficient-proof errors and bound reauthentication/proof-update contracts; never accept browser-declared factor/time. Reauthentication does not remove permission, session/epoch or last-admin checks.

Each BC retains its own permission semantics/scopes; IAM owns administrative definitions/role management. V1 business catalogs use [operator-imported versioned JSON manifests](#business-permission-manifest-import-and-customer-approval), not automatic remote publication/API integration. Platform operator explicitly approves available catalogs/scopes per customer; Customer IAM Admin autonomously delegates within that own-customer perimeter, including business permissions not personally held, never platform/other-customer rights. V1 predefines only platform-operator/per-customer IAM Admin roles, no business templates/implicit business grants. Approval/delegation is not User access; explicit self-assignment uses normal authorized/audited flow. Manifest revision/fingerprint and complete-set scope replacement decisions are recorded below; source trust, authorization/evidence, audit, and catalog removal remain open.

Creation and required security-mutation success require business state, audit and outbox in one local transaction. Audit scope includes role/membership changes/deletes, status changes, revocations/logout/switch, machine bindings, authentication policy/connections and operator interventions; it is broader than the recent-proof classes. Required audit failure blocks success. Ordinary successful refresh has no separate audit event but cannot succeed when its rotation writes fail; session creation and refresh replay denials remain audited. Neither allowed reads/requests nor activity updates require separate audit events.

Every resource-collection list API uses bounded numbered-page pagination and deterministic ordering. This covers Users, self-query collections, memberships, roles, permission catalogs, machine principals, directories and selection, including fake source-port lists; a small fake dataset is not an unrestricted-list exception. Freeze safe creation/import idempotency and switch version/concurrency semantics; do not infer a retry protocol for refresh or lost confirmation/switch responses from ordinary management idempotency.

Public errors should not expose account existence, secrets, or another customer's membership. Keep precise internal audit reason codes separate from safe public messages.

Use correct technical versus business status: validation error, unauthenticated, forbidden, conflict, and unavailable must not collapse into one generic permission result.

### Business permission manifest import and customer approval

V1 accepts versioned JSON manifests through an **authorized platform-operator import use case**, not automatic BC publication or a remote catalog integration API. The authorized IAM platform operator is the trust anchor: no BC signature, remote-source identity, or payload `sourceBc` is accepted as proof of trust. The internal manifest shape is exactly `{ catalogNamespace, catalogVersion, resourceIdentifier, permissionIds }`: namespace is a business-BC slug other than IAM's reserved `bc-iam`; version is a positive safe integer; resource is one exact opaque non-wildcard identifier of 1–256 non-whitespace characters; and PermissionIds are unique, exact, valid IDs belonging to that namespace. Canonical JSON uses this fixed property order and lexically sorted PermissionIds; its UTF-8 bytes are fingerprinted with lowercase SHA-256 hex. For a namespace, a lower version is stale, the same version+hash is an idempotent no-op, the same version with a different hash is a conflict, and only a higher version advances the catalog. This freezes the internal schema/fingerprint/revision rules, not a public route. Manifests cannot overwrite IAM's predefined administrative permissions or grant operator capabilities. Imports create no automatic roles, assignments or User grants.

The operator explicitly approves available catalogs and scopes for each customer. A scope-approval mutation supplies the complete replacement PermissionId set and commits atomically; an empty set means no PermissionIds are currently approved while the separate catalog-availability approval remains. It does not cascade, auto-approve, or grant access to Users. Tokens already issued retain their bounded scope until expiry (at most five minutes), subject to current RBAC checks. Approval is a separate audited mutation scoped to the target customer; its authenticated platform-operator approver must differ from the importer of that catalog revision. Customer IAM Admin acts autonomously only inside that approved own-customer perimeter, including delegation of business permissions not personally held; cross-customer/platform delegation remains forbidden. Catalog-removal behavior remains to be frozen before mutation is enabled.

Permission identifiers retain their meaning across catalog versions; a semantic change requires a new ID and deprecation of the old one. If a new version removes a permission still referenced by any role, **reject the entire import transaction**; leave the previous catalog/role state intact, no partial apply, silent disable or cascade. The operator first removes affected references through existing authorized/audited flows. Reference validation and import commit must be concurrency-safe in one local transaction.

Technical effect-based classification: catalog import and availability/scope approval changes require verified phishing-resistant proof aged less than `PT5M` and required security-mutation audit/outbox with local state. This is sensitive-permission-effect mapping, not a blanket extra recent-proof rule for all writes. Denials preserve normal audit/outage behavior. Manifest/scope validation, revision comparison, and the four typed audit events are implemented as internal components; import and approval mutations are wired transactionally as internal use cases with active-operator/recent-proof enforcement and whole-import rejection of referenced PermissionId removal; they remain unexposed.

### Last active platform operator

API removal, suspension or demotion of the last active platform operator is rejected, including indirect User/binding/role effects. Validate/update transactionally under concurrency, with **no approved exception**. Active IAM binding is not evidence that a Keycloak account/factor works; provider disablement can still lock out. Bootstrap completion never reopens for recovery; no local break-glass/recovery endpoint or command is approved. The existing authorized-platform-operator last-customer-admin override is unchanged.

### Numbered-page list contract

The approved strategy is `page` and `page_size`; cursor pagination is not the V1 choice. These logical parameters and response fields apply to every resource-collection list, including the fake directory port.

| Parameter | Approved behavior |
| --- | --- |
| `page` | Positive integer, first page `1`; omission defaults to `1`. Reject `0`, negative and non-integer values. |
| `page_size` | Integer, default `25`; accept `10` through `100` inclusive. Reject non-integers and values outside these bounds; never silently clamp/truncate a requested size. |

`page_size` bounds the requested page size, not the minimum number of returned records. A short collection or the last page may contain fewer than `10` items, including one or zero; do not pad results or reject a valid request because the collection is small.

The exact logical response envelope is `{items, pagination: {page, page_size, total_items, total_pages}}`. `total_items` counts the whole authorized filtered set before paging. `total_pages` is `ceil(total_items / page_size)` for a nonempty set and `0` for an empty set. Echo the requested/defaulted `page` and `page_size`, including when the requested page is beyond the end. A valid positive page beyond the last page returns HTTP `200` with `items: []` and the actual totals; an empty collection has `total_items: 0` and `total_pages: 0`.

Apply current membership/authorization and scope filters before computing totals and selecting the ordered page. Pagination metadata must not reveal inaccessible-record counts. Use stable ordering with a canonical ID tie-breaker (the composite customer/tenant identity where needed); labels are not identity. Check `(page - 1) * page_size` and related arithmetic before converting to database offsets: no integer overflow, wraparound or unchecked narrowing. Do not permit unbounded lists or expensive arbitrary sorting.

Each request reads the current state and returns mutually coherent items and totals from that request's authorized filtered view. There is no cross-page snapshot: creation/deletion can move records between pages, and permission changes can alter the visible set. Recheck the caller/context and permissions on every list call and during confirmation; never trust an earlier page as a lasting grant.

Approved response example using the default fake dataset, assuming the caller is authorized for both customers; omitting both parameters produces this first page:

```json
{
  "items": [
    { "id": "1000000001", "label": "Customer Alpha" },
    { "id": "1000000002", "label": "Customer Beta" }
  ],
  "pagination": {
    "page": 1,
    "page_size": 25,
    "total_items": 2,
    "total_pages": 1
  }
}
```

This example contains both eligible customers on one page and requires a choice. More generally, a one-item last page does not establish that only one customer is eligible overall: use `total_items` for presentation and determine initial zero/one/multiple eligibility over the entire authorized filtered set on the server. Recheck the chosen customer's eligibility and security state during protected completion; do not interrupt an in-progress flow solely because another customer became eligible. Use injected extra fixtures for multi-page tests, never an invalid `page_size: 1` or changes to the default Alpha/Beta dataset. Pagination applies to collection retrieval, not a bounded `CheckPermissions` input batch or a fixed schema's technical arrays.

### Customer/Tenant source and display contracts

V1 uses an integrated `FakeOrganizationAdapter`, not an extra Customer/Tenant HTTP service. Its logical directory boundary supplies:

| Record | Required display/context information |
| --- | --- |
| Customer | `id` (CustomerId), `label` |
| Tenant | `customer_id`, `slug` (TenantId), `label` |

Include the trusted status/revision metadata required by projection/authorization separately from display fields. IAM does not assign another numeric identity to a tenant slug or use labels as authorization keys. The same canonical TenantId may be called `tenant_id` in established IAM context DTOs and `slug` in directory DTOs; freeze this explicit mapping, never model two independent tenant identities.

Customer/Tenant labels preserve display case and contain **1–255 Unicode code points**, not UTF-8 bytes, UTF-16 code units or grapheme clusters. Reject blank/whitespace-only labels and controls. Freeze the exact Unicode whitespace/control sets in shared fixtures and Zod/domain tests; no broad normalization or identifier trim/lowercase rule applies to labels.

Use the approved defaults in [the fake source dataset](04-storage-consistency.md#v1-integrated-fake-organization-source). Both source list methods and exposed resource collections use numbered paging. Retrieval endpoints return only records authorized by the current operator/customer/session/selection context; public Swagger does not make those directories public. Customer/Tenant creation, label editing and lifecycle management in a real Organization BC are not new IAM HTTP endpoints.

### Public OpenAPI and Swagger UI

Expose the generated OpenAPI document and Swagger UI publicly without login in V1. Proposed paths are `/openapi.json` and `/swagger-ui`; freeze exact paths, operation IDs, supported OpenAPI version and proxy base paths with the HTTP contract. Document HTTP operations, schemas, paging parameters, errors, authentication schemes and sensitive-operation reauthentication behavior from the same Zod v4 schemas used by implementation.

API calls, including Swagger's interactive requests, retain authentication/RBAC, session/epoch, Origin/CSRF and recent phishing-resistant authentication requirements. Public documentation contains only schemas and synthetic examples, never real User/customer directory snapshots, secrets or usable tokens. Do not persist authorization credentials in browser storage or send them to external validators. Swagger is API documentation, not a production management UI or a new OIDC/password-login flow.

Native gRPC remains described by Protobuf and generated clients. No gRPC-to-HTTP gateway is added just to expose gRPC methods in Swagger. OpenAPI's schema arrays and the documentation resource itself are not paginated directory endpoints.

### Customer-selection contract

The provider chooser exposes only approved safe connection metadata, not a global customer/user directory or secrets. The selected V1 provider is Keycloak; provider choice remains unimplemented, while the login, customer-selection and session-lifecycle routes below exist. Future Entra directory routing is defined separately from working-customer selection.

The local-account choice will route to Keycloak's hosted login. Password entry, OTP, enrollment and recovery are not IAM HTTP/gRPC contracts. The browser cannot declare that passkey verification succeeded; IAM evaluates trusted provider evidence and the approved connection policy. Use only the gated Keycloak mapping in [the adoption record](19-keycloak-provider-adoption.md), including fail-closed insufficient-evidence handling and bound reauthentication without weakening issuer/sub or session invariants.

Alpha `1000000001` and Beta `1000000002` both require verified phishing-resistant passkeys for ordinary humans by default, initialized by separate controlled IAM authentication-policy configuration/seeding. `ConfigFakeOrganization`/fake directory records and duration defaults do not approve connections or memberships. Password/email OTP alone is not default eligibility; other future customer policies remain conceptual capabilities.

The post-OIDC selection cookie permits a paginated list of the current User's eligible customers and a CSRF-protected confirmation/cancellation. Exact routes and resource DTOs remain to be frozen; the list envelope and paging behavior above are approved. No business credential is returned merely by listing customers.

This list is paginated with `page`/`page_size` and carries safe Customer `id`/`label` data. A single item on one page does not prove there is only one eligible customer overall. Automatic confirmation must use the whole eligible set and the same protected rechecks as manual selection.

When exactly one customer is eligible at the start of the flow, the SPA invokes the same protected confirmation/completion mutation automatically, without an extra user confirmation screen. The server rechecks the chosen customer's eligibility and current security state, then consumes the ticket transactionally. A newly eligible second customer does not interrupt the current flow or cause a refreshed choice list; it can be offered the next time. Zero initially eligible customers means no session; several initially eligible customers require explicit selection. List/GET remains read-only. The ticket uses global default `PT5M`, minimum `PT1S`, maximum `PT5M`, not customer-dependent configuration.

Confirmation revalidates membership, authentication policy, current User epoch and ticket expiry/consumption, then atomically creates one customer-bound session and consumes the ticket. Return JWT/refresh only after commit. After a lost confirmation/switch response, normal refresh is allowed only with a usable new refresh cookie if received; otherwise start a new OIDC login. Never reconsume the old ticket, reuse an old revoked epoch or revive an old session; no new recovery credential/retry-idempotency protocol is approved.

**Human HTTP transport (implemented, not live-qualified).** `GET /auth/login/start` sets a SameSite=Lax login-binding cookie and redirects to Keycloak. `GET /auth/login/callback` answers `302` to the configured SPA path with cookies only: `__Host-iam_refresh` after an automatic confirmation, or `__Host-iam_selection_ticket` + `__Host-iam_selection_binding` when a customer must be chosen; no credential appears in the URL or body, and the callback never returns the access token. Failures are a generic `400`/`503` text. `GET /auth/customer-selection` (cookies required; `page`/`page_size` strictly validated) returns the page JSON or `401 {"error":"selection-unavailable"}`. `POST /auth/customer-selection/confirm` (body `{}` or `{"customerId"}`) returns `200 {"accessToken","accessTokenExpiresAtMs"}` with the refresh cookie and cleared selection cookies, `200 {"status":"selection-required","options"}`, `401`, or `403 {"error":"selection-denied"}`; `POST .../cancel` (body `{}`) returns `204` or `401`. Mutations require the exact configured `Origin` (`403 origin-not-allowed`) and `application/json` (`415`) before any cookie is read. All routes answer `503` without `IAM_HUMAN_HTTP_*` configuration or the flow. Every response is `no-store`.

**Session lifecycle routes (implemented, not live-qualified).** All three require the exact configured `Origin` (`403`) and `application/json` (`415`) before any credential is read, and answer `503` without the transport configuration or signer. `POST /auth/refresh` (body `{}`, cookie `__Host-iam_refresh`) returns `200 {"accessToken","accessTokenExpiresAtMs"}` and replaces the refresh cookie; any denial is `401 {"error":"refresh-unavailable"}` and leaves the cookie untouched, because a dead credential cannot be told apart from a transient store failure. `POST /auth/logout` (body `{}`, `Authorization: Bearer`) returns `204` and always expires the refresh cookie; an unusable token is `401` with `WWW-Authenticate: Bearer`, the cookie still expired. `POST /auth/switch-customer` (body `{"customerId"}`, Bearer) returns `200` with a new access token and refresh cookie, or `200 {"status":"unchanged"}` for the current customer; `401` for an unusable session, `400` for an invalid command, `403 {"error":"switch-denied"}` for target/membership refusals without the reason.

**Bearer guard for IAM-hosted customer routes (implemented, unused).** `CustomerOperationGuard` reads one `Authorization: Bearer` header and delegates the whole decision to the customer-operation authorizer; a route declares its exact `permissionId`, target (`customer`, or a `tenant` taken from a named route parameter and resolved inside the token's customer) and whether recent proof is required. Responses: `401` with `WWW-Authenticate: Bearer`, `400`, a generic `403 {"error":"forbidden"}`, `403 {"error":"recent-proof-required"}` as the only step-up signal, `503` when unavailable. A guarded route without a declaration is refused. No Origin check applies, because a Bearer header is not an ambient browser credential. No route uses it yet, because the IAM administrative permissions are not frozen.

**Bearer guard for IAM-hosted machine routes (implemented, unused).** `MachineOperationGuard` reads one `Authorization: Bearer` IAM machine token and delegates to the machine-operation authorizer. A route declares in code its exact `expectedResource` (the token audience), `permissionId` and target (`customer`, or a `tenant` taken from a named route parameter and resolved inside the principal's customer); the audience is never read from the request. Responses: `401` with `WWW-Authenticate: Bearer`, `400`, a generic `403 {"error":"forbidden"}`, and `503` for a temporary key or store failure, so a consumer retries instead of treating the principal as unauthorized. An undeclared or malformed declaration is refused. Business BCs still derive their expected resource from their own authenticated mTLS identity, which is not implemented.

**Platform-operator routes (implemented, ADR-064).** Under `/operator`, behind `PlatformOperatorGuard`: the Bearer token must be the global operator access token of ADR-065/066 (a customer access token no longer authenticates here), and the guard requires an active platform-operator binding and proof younger than `PT5M`. `401` (`WWW-Authenticate: Bearer`), a generic `404 {"error":"not-found"}` for an authenticated caller who is not an operator, `403 {"error":"recent-proof-required"}` for stale proof, generic `403`, `503`; every answer is `no-store`. `PUT /operator/users/{userId}/status` takes exactly `{"status":"active"|"suspended"}` and answers `204` (also when already in that status), `409 last-platform-operator`, `409 user-unavailable` (deleted User), `404` (unknown or malformed id), `415`/`400` for a wrong media type or body. `POST /operator/customers/{customerId}/administrators/{userId}` has no body and answers `201 {"role_id","user_id","role_created"}`, `409` with `assignment-already-exists`, `principal-unavailable`, `scope-unavailable` or `role-conflict`, or `404` for a malformed id. `PUT /operator/users/{userId}/operator-binding` (grant) and `DELETE` on the same path (revoke) take no body and are idempotent: `204` also when already in that state (and for revoking a User who is not an operator); `409 user-unavailable` (grant to a suspended or deleted User), `409 last-platform-operator` (revoking the last usable operator, oneself included), `404` for an unknown or malformed id, `403` for a lost authority. A revocation also ends that User's operator sessions (ADR-067/068). Targets come from the path only; audit events carry origin `http` and the operator as actor. `GET /operator/operators` (ADR-071) lists every operator binding (active and revoked) as a numbered page (`page`, `page_size`; other parameters answer `400`); it requires an active binding and a valid operator access token but not strictly fresh proof, is read-only and unaudited, and exposes no external identity.

**Global operator session and login (implemented, ADR-065/066; not live-qualified).** A platform operator has a session of their own, not tied to any customer, with an access token on the same issuer and key but a dedicated audience (`IAM_OPERATOR_ACCESS_TOKEN_AUDIENCE`, or `operatorAudience` in the runtime manifest) and exactly the claims `iss`, `aud`, `sub`, `sid`, `epoch`, `iat`, `nbf`, `exp` (no `cid`). `PlatformOperatorGuard` accepts only that token; the use case re-derives the principal from its own session table, requires an active operator binding and, for sensitive effects, proof younger than `PT5M`. Routes, on a dedicated operator Keycloak connection (`IAM_KEYCLOAK_OPERATOR_LOGIN_*`): `GET /operator/auth/login/start` (`302` to Keycloak with a Lax `__Host-iam_login_<state>` binding cookie), `GET /operator/auth/login/callback` (`302` to the operator console with the Strict `__Host-iam_operator_refresh` cookie only; a generic `400` for every failure including a caller who is not an operator; `503` when unconfigured or failing), `POST /operator/auth/refresh` (exact Origin, `application/json`, empty body, refresh cookie; `200 {"accessToken","accessTokenExpiresAtMs"}` with a rotated cookie, `401 {"error":"refresh-unavailable"}`, `403`/`415`/`400`/`503`) and `POST /operator/auth/logout` (Bearer operator token; `204` and the cookie cleared, `401` otherwise). The access token is never placed in a URL or redirect. Refresh is single use and a replay revokes the session and its family.

**IAM administrative reads (routes implemented, unused by any shipped role).** `GET /admin/roles` lists the customer-scoped roles of the caller's own customer as an ADR-029 page (`page` default 1, `page_size` 10–100 default 25, other parameters and out-of-range values `400`, never clamped; ordered by name then id). Each item is `{id, name, allow_count, deny_count}`; rules are not expanded. It is behind the Bearer guard, requiring `bc-iam:role.read` at customer scope; the customer comes from the token, never the request. The `bc-iam` permissions are a built-in catalog (ADR-054) — no manifest import, no per-customer approval, tenant targets invalid, machines excluded — and are held through the `customer-iam-admin` role. Three more reads follow the same rules (Bearer guard, customer from the token, ADR-029 pages, no request-supplied customer): `GET /admin/memberships` (`bc-iam:membership.read`) lists the customer's memberships as `{user_id, label, status, created_at_ms}` ordered by User id; `GET /admin/tenants/{tenantId}/memberships` (same permission, still decided at customer scope; both accept an optional plain-text `q`, 2–100 characters, matched case- and accent-insensitively as a literal substring of the member's display label — ADR-057; invalid, repeated or wildcard-as-pattern use is impossible: invalid terms are `400` and `%`/`_` are literal) lists a tenant's members as `{user_id, label, created_at_ms}`; `GET /admin/roles/{roleId}/assignments` (`bc-iam:assignment.read`) lists the holders of a role of this customer, at customer or tenant scope, as `{principal_kind: user|machine-principal, principal_id, created_at_ms}` ordered by kind then id; `GET /admin/roles/{roleId}` (`bc-iam:role.read`) returns one role as `{id, name, scope: {kind: customer} | {kind: tenant, tenant_id}, allow_count, deny_count, created_at_ms, updated_at_ms}`, and `GET /admin/roles/{roleId}/permissions` (same permission) lists its exact rules as an ADR-029 page of `{permission_id, effect: allow|deny}` ordered by PermissionId — the rules are a separate page, not an embedded array, so every collection read stays bounded. `PUT /admin/memberships/{userId}/label` (`bc-iam:membership.write`, ADR-056) with body exactly `{"label": string|null}` sets or clears that label: `204` (changed or already equal), one `404 {"error":"not-found"}` for a User who is not a member of the token's customer or a malformed id, `400` for any other body or an invalid label, `415` without `application/json`; a change is audited without the label value. `DELETE /admin/roles/{roleId}/assignments/users/{userId}` (`bc-iam:assignment.write`, ADR-059; requires proof younger than `PT5M`, otherwise `403 {"error":"recent-proof-required"}`) removes one User from a customer- or tenant-owned role of the token's customer: `204`, one `404 {"error":"not-found"}` for a missing, malformed, foreign or platform role or an absent assignment, and `409 {"error":"last-administrator"}` when the role is `customer-iam-admin` and no other active administrator (active User and active membership) would remain. `PUT /admin/roles/{roleId}/assignments/users/{userId}` (same permission and proof requirement, ADR-060; no body) gives that User a customer- or tenant-owned role of the token's customer, idempotently: `204` when added or already held. A missing, malformed, foreign or platform role, and a User who is unknown or not a member of the customer, are one `404 {"error":"not-found"}`; a member who cannot receive the role is `409 {"error":"principal-unavailable"}` (suspended User) or `409 {"error":"scope-unavailable"}` (suspended membership, inactive customer or tenant, no tenant membership for a tenant role). `PUT /admin/memberships/{userId}/status` (`bc-iam:membership.write` with proof younger than `PT5M`, ADR-061) with body exactly `{"status": "active"|"suspended"}` suspends or reactivates a member: `204` (changed or already in that status), one `404 {"error":"not-found"}` for a User who is not a member of the token's customer or a malformed id, `400` for any other body, `415` without `application/json`, `403 recent-proof-required`, and `409 {"error":"last-administrator"}` when suspending the customer's last active administrator. Suspension revokes that User's sessions in this customer only; reactivation never revives them. Users appear by internal id only, never by external issuer/subject. A tenant or role that is missing, malformed or owned by another customer (or the platform) is one and the same `404 {"error":"not-found"}`. Audit reads are not implemented here. The only way to hold these permissions is the internal, non-HTTP use case that makes an existing active member a customer administrator (ADR-058, `PT5M` operator proof, no route yet).

Browser tabs must coordinate one refresh rotation in flight. Server single-consumption is authoritative; replay revokes only the affected family/session, not all User sessions. A lost refresh response may require new OIDC login; no refresh retry idempotency or grace window is approved. The internal non-HTTP customer switch globally revokes all prior sessions/families of the affected User; browser coordination and endpoint integration remain absent.

Business and management endpoints must reject the selection ticket even when it identifies a valid User. It is not accepted by gRPC `IntrospectSession` or permission checks. Never expose it in URLs or generated diagnostic examples.

### Configuration BC boundary

Implementation update: [the local configuration/duration contract](13-configuration-duration-contract.md) freezes the approved exact keys `JWT_LIFETIME`, `REFRESH_LIFETIME`, `SESSION_IDLE_TIMEOUT`, `SESSION_ABSOLUTE_TIMEOUT`, `AUDIT_RETENTION` and the duration grammar/evaluation. Historical references below to illustrative keys or open duration grammar are superseded by that contract. General Config BC namespace/transport and session timing contracts remain open; the local port uses only the two known namespaces.

The logical application port is `getConfig(customerId, namespace, key, defaultValue: string)` with a string result and typed errors. IAM-specific settings, including customer-bound session durations, use default namespace `bc-iam`. Audit retention is a shared global infrastructure parameter using `bc-audit` with explicit `customerId="*"`, not a customer functional setting. Production customer-bound duration defaults are independently `PT1H` for JWT, refresh, idle and absolute session timeout. Key names and the TypeScript port are specified in [the architecture](02-typescript-nestjs-architecture.md#customer-configuration-port-and-defaults-only-adapter) and [the configuration/duration contract](13-configuration-duration-contract.md). This port is neither a public IAM management endpoint nor a domain dependency on another BC's generated DTOs.

The configuration BC's naming conventions are approved: namespaces are **slugs**, including `bc-iam` and shared infrastructure `bc-audit`, and key values are **`UPPER_SNAKE_CASE`**, such as `DEF_MAX_TOTO`. DTO field names and the logical port signature remain unchanged. Callers use the defined key name without business-ID lowercasing. The five exact V1 key names are frozen in the [configuration/duration contract](13-configuration-duration-contract.md); only general namespace slug grammar/length and any future key-prefix convention remain to be frozen against the Config BC contract. The examples do not make `DEF_` mandatory or inherit `TenantId` bounds. The configuration namespace decision does not rename business permission catalogs.

At this configuration boundary, `customerId` accepts either a concrete IAM CustomerId or the literal `"*"` representing common default configuration. This is a configuration-specific scope, not an extension of business CustomerId syntax or a customer usable in sessions, memberships or RBAC. The **Config BC owns** missing-value resolution: requested customer first, then the same namespace/key under `"*"`, then the supplied `defaultValue` when both are absent. IAM makes one call with the requested scope and default; its adapter must not perform a second wildcard lookup or reproduce the fallback. An explicit `"*"` request reads the common value or, if absent, returns the supplied default. Malformed values and infrastructure errors are not automatically classified as missing.

V1 supplies `DefaultConfigAdapter`, always returning the supplied default for concrete or `"*"` configuration scopes; no remote configuration transport/API, common-value store or override implementation is delivered. Session settings use positive integer elapsed-time units only, reject calendar years/months and have an overall `PT720H` ceiling; the stricter per-setting maxima remain JWT/refresh/idle/absolute `PT1H`/`P7D`/`PT24H`/`P7D`. See [the duration policy](03-authentication-security.md#duration-units-calendar-arithmetic-and-bounds). Global operator contexts use the same four `PT1H` defaults and caps without customer lookup; accepting `*` at the configuration boundary does not change this. Global audit retention separately retains UTC calendar arithmetic. Freeze future external transport/authentication/error/cache/update contracts before integration; the missing-value fallback order and its owner are already approved. No setting weakens the administrative floor or session/epoch invariants.

Global infrastructure audit retention uses `getConfig("*", "bc-audit", "AUDIT_RETENTION", "P30D")`, minimum `P1D`, maximum `P1Y` with UTC calendar arithmetic, never fixed 365-day years. This single value is shared by all BCs/customers, with no customer override, and covers all IAM audit events including platform/unauthenticated/no-customer events. It supersedes customer-specific retention and a separate no-customer startup setting. The historical `RETENTION` example is not an alias; V1 always returns the supplied default without real BC/network. With a future real adapter, the Config BC reads `*` directly and returns the supplied default if absent; IAM makes one call, with no business-customer lookup or duplicate fallback. This parameter is not exposed as an IAM business management endpoint, permission, role or customer option. Event customer metadata and authorization filters remain unchanged. Future effects of global policy changes on existing events must be defined before integration, not as a V1 blocker. NATS `P7D` is independent global broker deployment configuration, not this configuration-port contract. Backups remain Ops/Infra scope, without IAM APIs/exports/tools/configuration.

## gRPC service responsibilities

gRPC is not the browser login transport. Browser login and customer selection use HTTP; a BC API verifies the user JWT locally, then uses gRPC to ask IAM for the rights decision on a protected operation.

Minimal V1 methods:

- `IntrospectSession`: validate an application credential and return its safe identity/customer/session context.
- `CheckPermission`: evaluate one action against an explicit platform/customer/tenant scope.
- `CheckPermissions`: bounded evaluation of BC-composed permission alternatives for an explicit scope; alternatives use OR in V1. The existing multi-tenant batch remains all-or-nothing across its tenant targets; AND across permission alternatives is not included in V1.

Authorization evaluation retains default deny. Explicit `Deny` rules attach to roles; an applicable `Deny` from any role assigned to the validated principal overrides matching `Allow` grants from every role. A `Deny` never grants access. Without an applicable `Deny`, at least one applicable role permission is still required. A scope mismatch does not inherit across Platform/Customer/Tenant. In a rule, `tenantId:*` matches all tenants of its explicit `customerId`, never another customer or Platform; this is a scope rule, not a permission selector or a concrete session scope. For permission alternatives, the BC supplies a bounded OR group; IAM infers no implications such as `update` granting `read`. If no branch is denied, at least one allowed branch satisfies the group; an applicable `Deny` on any branch rejects the whole group. AND groups are not included in V1. For `CheckPermissions`, an explicit `Deny` on any tenant rejects the whole tenant batch. BC catalogs define permission-selector path shapes and arity; IAM matches opaque segments without BC-specific business logic. V1 permission selectors require exact catalog matches; whole-segment wildcard and suffix-prefix selector patterns are deferred unless a concrete use case requires them. This does not add resource-object matching, conditions/ABAC, `NotAction` or `NotResource`. Deny rules are managed under existing scoped role authority, and changes require the verified phishing-resistant proof aged less than `PT5M` already required for role-permission changes.

An introspection response is not permission to access any arbitrary tenant. Business BCs must call/check the relevant authorization scope and enforce it in their resource queries.

`IntrospectSession` does not advance activity. Every allowed permission check tied to an actual protected application call records activity durably in a short local transaction, without coalescing; deny, failed all-or-nothing batch, unrelated probes, refresh and health do not count. IAM allow counts even if the business BC later rejects its operation. Validate current unexpired session/epoch before activity; updates are monotonic and preserve absolute expiry. During write failure, reliably verifiable valid access may continue under the accepted exception, but no RAM-only idle extension is allowed: the old durable deadline remains authoritative. Freeze authenticated caller/request binding, timing/linearization and transaction/version fencing; never trust a browser flag to manufacture activity.

### Optional BC authorization cache and per-request IAM validation

A local bounded BC authorization cache is optional per BC/use case, not a universal V1 obligation. Every BC API first verifies the IAM JWT locally: invalid tokens are rejected without an IAM call; valid tokens proceed to IAM over gRPC for the role/right check. IAM validates current context/session/credential expiry/revocation/epoch before durably recording every allow's activity; a separate introspection-only call is not activity. An optional cache cannot authorize offline, bypass a required IAM rights check, or extend idle state in RAM. If a cache is used, deny, unknown scope or current permission-version mismatch invalidates a hit; cached negatives must recheck/report through IAM so processed denials retain required healthy audit without sampling.

Never accept a BC's `allowed=true` declaration as permission authority. **Technical proposal to freeze**, not an approved protocol: an IAM-issued decision receipt or correlated trusted state bound to the authenticated BC, principal credential/session, customer, action, exact target set and relevant versions, revalidated by IAM before allow/activity. Exact TTL, receipt/schema/trust binding and any optional new RPC remain open; do not invent a delivered endpoint. One end-to-end five-second revocation budget covers projection/IAM RAM/BC cache age together, not five seconds per layer.

For a user request, the BC API first verifies the application JWT locally and makes no IAM call for an invalid token. For a valid token, it forwards the application credential and supplies action plus trusted target scope to IAM. IAM verifies the caller's own service identity separately from the User credential.

V1 inter-BC gRPC service authentication is mandatory mTLS: verify per-BC certificate identity and enforce an explicit method/action allowlist. This is separate from forwarded User credentials and customer business-machine OAuth2 `client_credentials`. Ops/Infra supplies production certificates/trust material; no IAM CA automation. Freeze certificate-to-BC trust binding/allowlist representation and test missing/untrusted/wrong-BC certificates and unauthorized methods/actions with the TypeScript client.

For machine requests, IAM validates the external access token against the approved issuer and the resource audience derived from the mTLS-authenticated caller BC, maps the verified OAuth client identity to an active binding, then resolves the bound customer `ServicePrincipal`. The token's scopes are an upper bound that cannot grant permissions: the operation must also pass current IAM RBAC for the principal and exact customer/tenant target. The request's `customer_id` cannot override the principal's customer. See the [approved V1 machine semantics](03-authentication-security.md#v1-machine-client-credentials-semantics-approved-keycloak-profile-pending); exact Keycloak claim and scope mapping remain unqualified.

Response design:

- Explicit allow/deny decision for successfully processed authorization checks.
- Stable reason enum, safe principal/customer/target context, request/decision correlation ID.
- A denial audit event ID only after durable audit commit; it may be absent during the explicitly accepted audit outage.
- No full unrestricted user/tenant/role directory in a verification response.
- Technical failure uses gRPC failure status, not a fabricated `allowed=false` success or `allowed=true` fallback.
- Overload is fast explicit temporary technical rejection at bounded admission before authorization evaluation, with HTTP/gRPC failure status to freeze, not a fabricated authorization deny. No V1 waiting queue is required; numeric limits need qualification and required healthy audit is never silently dropped/sampled.

Version reason enums safely, including unknown future values. Reserve removed Protobuf tags and never reuse them. Use strings for identifiers and explicitly specified timestamps; avoid unsafe JSON numeric transport of 64-bit values.

The customer/tenant attached to a resource must come from the owning business BC's trusted data. Client-provided headers alone do not establish resource ownership.

## Event envelope

Use a small versioned JSON envelope with:

- `event_id`, `event_type`, `schema_version`, `source`.
- `occurred_at` and correlation/causation metadata.
- Canonical customer/tenant context when applicable.
- Organization entity revision/source epoch where applicable.
- Typed payload.

Do not use occurrence timestamps as a substitute for source revision. An audit event and an organization event can share an envelope convention without sharing domain aggregates.

Organization event fixtures must cover creation, lifecycle/label changes, deletion/tombstones, duplicates, older revisions, missing parent and resync watermark behavior. Real-source integration is future work; V1 obtains its directory data from the integrated fake and qualifies these scenarios with controlled fixtures.

Customer/Tenant status values are `active`, `suspended`, `deleted`; only active projections can authorize, and a blocked customer blocks its tenants. V1 has no tenant rename/transfer contract: identifiers and parent attachment are immutable. Snapshot/replay fixtures must include matching slugs in different customers and rejected/quarantined identity mutations. Deletion/recreation and identifier reuse need explicit source identity/revision semantics; statuses alone do not settle that contract.

Audit payloads carry actor/subject/resource references and standardized create/deny/security-mutation action/reason, without raw JWTs, passwords, client secrets, or refresh credentials. Freeze mutation action names and safe change metadata without requiring every allowed request, activity update or ordinary successful refresh to emit an event.

## Canonical ID sharing

Transport customer and tenant identifiers as strings in JSON and Protobuf.

TypeScript uses distinct branded types and Zod v4 parsers. A template-literal or branded TypeScript type alone does not enforce a runtime format; callers must parse before constructing domain values.

The IAM service and its TypeScript business-BC clients run the same checked-in fixtures. Canonicalization is a published contract, not a hidden repository convenience. Emit canonical values, preserve numeric leading zeros, and detect collisions.

Raw CustomerId/TenantId strings must be at most **128 UTF-8 bytes before trim**. Trim only SPACE `U+0020`, TAB `U+0009`, LF `U+000A`, VT `U+000B`, FF `U+000C`, CR `U+000D` at both ends, then lowercase ASCII `A`–`Z` only; unexpected Unicode whitespace fails the valid grammar. CustomerId is a canonical UUID or exactly ten digits as a string without padding, preserving zeros. Canonical TenantId retains 1–63 ASCII characters and `^[a-z0-9]+(?:-[a-z0-9]+)*$`. Identity remains `(CustomerId, TenantId)` in transport/storage/cache, never global slug lookup. These rules are approved and must be encoded in shared fixtures, not left open.

For numeric IDs only, a leading `0` marks a system customer. Normal V1 fake defaults use `1000000001` and `1000000002`; UUIDs beginning with `0` are not classified as system customers by this rule. Prefix classification is not an authority grant or a reason to rewrite leading zeros.

## TypeScript client choice

Use a generated Node gRPC client compatible with the selected NestJS gRPC transport, for example a Protobuf-to-TypeScript generator with `@grpc/grpc-js`, subject to a compatibility spike. Qualify mTLS and method/action allowlists end to end. A browser is not a direct native gRPC client in this topology.

The example Node/TypeScript business client must demonstrate:

1. Mandatory per-BC mTLS service authentication, method/action allowlists and deadline/trace propagation.
2. Receiving a user JWT or external machine token over HTTP.
3. Deriving trusted target scope and calling IAM.
4. Enforcing deny/unavailable safely.
5. Enforcing customer/tenant query filters.
6. Local JWT signature/claim validation at the API boundary, rejecting invalid tokens without an IAM call; valid protected requests call IAM over mandatory mTLS for the rights check. A local bounded BC authorization cache is optional per use case and cannot bypass that required check. No BC-declared-allow or offline bypass. Any receipt/TTL/RPC mechanics follow the frozen technical contract.

Do not assume native gRPC, Connect, and gRPC-Web are interchangeable without compatible server/proxy support.

## Contract lifecycle

Initially keep contracts in this repository and publish generated TypeScript artifacts from a stable package boundary.

CI checks Protobuf and generated OpenAPI/JSON Schema compatibility, Zod v4 runtime validation of representative payloads, and shared TypeScript fixtures. Explicitly label breaking changes and version them.

Later extract the same contract tree and generation pipelines into a separate repository. Consumers pin released contract versions; do not rely on relative paths into the IAM source tree.
