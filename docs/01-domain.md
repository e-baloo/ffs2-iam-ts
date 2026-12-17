# Domain model and invariants

Future repository path: `docs/01-domain.md`.
Scope: R03–R10, R12, R17, R18, R23–R39, R41–R43, R49–R54.

## Ownership

| Owner | Data |
| --- | --- |
| Organization BC | Customer and tenant lifecycle, canonical identifiers, display labels and tenant-to-customer relationship; replaced by an integrated fake source in V1. |
| IAM | Internal Users, external identity bindings, memberships, scoped roles/assignments, sessions, machine principals and IAM administrative permission definitions. |
| Each business BC | Its permission definitions/semantics, resource ownership, resource-to-tenant mapping, business invariants and resource-level decisions. |
| External IdP | Passwords, passkeys/MFA, external identities, OAuth2 credentials and OIDC authentication. |

IAM stores only a local organization projection: canonical ID, display label, parent customer, status, source revision and synchronization metadata. It must not become the owner of customer business data. In V1, an application port supplies this information from an integrated fake adapter with predefined values, not a separate Organization service.

A local account means an account hosted by Keycloak, not password storage in IAM. Keycloak owns password handling, email verification, passkey enrollment and account recovery. IAM binds the validated Keycloak `(issuer, sub)` to a User and separately provisions memberships. Keycloak is selected under ADR-048; an isolated passkey-test realm has a synthetic account/passkey and one positive browser login has been observed, but UV/freshness mapping is not release-qualified. A composed non-HTTP callback/context/confirmation flow can now issue session/JWT for one eligible customer or return refreshed choices for several; no public login/session integration is wired. Entra/Google illustrate future adapters. An account with the same email at another issuer remains a different User; neither email verification nor a Keycloak account alone grants application access. See [the provider decision and proof bridge](19-keycloak-provider-adoption.md).

## Core types

- `UserId`, `SessionId`, `RoleId`, `PermissionId`, `ServicePrincipalId`: distinct branded TypeScript types, even when their wire format is the same. Construct them only from validated values; avoid unchecked casts between brands.
- `CustomerId`: canonical UUID string or exactly ten-digit numeric string. Preserve leading zeroes and never use a JSON number or implicit padding.
- A numeric CustomerId starting with `0` identifies a system customer. This classification does not apply to UUIDs; it neither grants permissions nor creates a global operator context. Normal fake defaults must not use the reserved numeric prefix.
- `TenantSlug` (wire name `TenantId`): normalized ASCII slug of 1–63 characters, matching `^[a-z0-9]+(?:-[a-z0-9]+)*$`. Single hyphens separate nonempty alphanumeric groups; accents, underscores, leading/trailing hyphens and consecutive hyphens are invalid.
- `TenantKey`: `(CustomerId, TenantSlug)`, the approved identity, with uniqueness within a customer. Two customers may both have a tenant `paris`.
- `ExternalIdentityKey`: `(Issuer, Subject)`, with exact OIDC semantics. Never trim or lowercase issuer/sub using the business-ID normalization rule.
- `Scope`: an explicit `Platform`, `Customer(CustomerId)`, or `Tenant(TenantKey)` variant.
- `Actor`: distinguish end-user, platform operator, and machine principal. A machine must not masquerade as a User.

## Proposed aggregates

| Aggregate / model | Responsibilities |
| --- | --- |
| User | Internal identity status and global authentication/session epoch. One external issuer/sub identity per internal User in V1. |
| CustomerMembership | User's active/suspended membership in a customer and customer-scoped role assignments. |
| TenantMembership | Access to a tenant of an active customer membership and tenant-scoped role assignments. |
| Role | Permission set and explicit scope ownership; no inherited permissions between scopes. |
| Session | User, immutable customer, authorized tenant scope, epoch, lifecycle, expiry, refresh family. |
| CustomerSelectionContext | Short-lived post-OIDC context: verified User/connection, security version, ticket digest, expiry and consumption state. Not a business session and grants no business access. |
| OidcConnection / CustomerAuthenticationPolicy | Operator-approved connection metadata and customer eligibility/assurance rules. A customer may accept several connections; approving another connection never links different issuer/sub identities. |
| ServicePrincipal | Exactly one immutable customer binding, active status, explicit customer/tenant role assignments, and at most two active verified OAuth client-identity bindings during rotation. A binding is keyed by approved issuer plus the provider-verified client identifier, not a human `(issuer, sub)` identity. |
| OrganizationProjection | Customer/tenant identifiers and display labels, parent linkage, statuses, source revision and tombstone state. V1 data comes from the approved fake source. |

Use small aggregates. A User must not load every membership, tenant, and session to perform a simple operation. Cross-aggregate rules are enforced by application transactions and database constraints.

### Organization identity and lifecycle

In V1, tenant identifiers and their parent customer are immutable. IAM does not rename slugs or transfer tenants, and the Organization integration must not silently migrate memberships or business references to simulate such a change. Customer and Tenant `label` values are required display information, separate from identity. Do not trim/lowercase labels using the identifier canonicalization rule, derive permissions from them or use them as database/cache identity keys.

Each label contains **1–255 Unicode code points**, not UTF-8 bytes, UTF-16 code units or grapheme clusters. Preserve display case; reject blank/whitespace-only labels and control characters. The exact Unicode whitespace/control sets must be frozen in shared technical fixtures; no broad Unicode normalization is approved.

The fake supplies `1000000001` / `Customer Alpha` with `paris` / `Paris` and `lyon` / `Lyon`, and `1000000002` / `Customer Beta` with `paris` / `Paris` and `marseille` / `Marseille`; all are `active`. These are ordinary fixture customer references, not synthetic fallback contexts. No User, membership, role grant or authentication connection is created merely because the directory contains them. See [the fake source contract](04-storage-consistency.md#v1-integrated-fake-organization-source).

Both customers' default ordinary-human authentication policy requires a verified phishing-resistant passkey. Controlled IAM administration/configuration seeding initializes that policy separately from the fake directory; it does not infer approvals or memberships from `ConfigFakeOrganization`/directory records. Keycloak password/OTP or generic MFA alone cannot make either default customer eligible. Other future customer-policy choices remain conceptual capabilities, not these defaults; the operator/customer-admin floor remains mandatory.

Customer and Tenant projections use `active`, `suspended`, `deleted`; only `active` may authorize after all normal IAM checks. A suspended/deleted customer blocks access to every child tenant, even if that tenant's own status is `active`. Unknown/unusable references never grant access. Deletion tombstones prevent stale replay from restoring access; deliberate recreation and identifier reuse still need a source revision/identity contract.

## Session invariants

1. Opening a session requires an active User, active customer projection, accepted external identity, and active customer membership.
2. A user session has exactly one immutable `customer_id`. There are no customer-less user sessions.
3. Every session tenant belongs to that customer and has an active tenant membership and projection.
4. A session's recorded tenant scope is not a permanent grant. Removed or suspended tenants stop authorizing access even if an older JWT mentions them.
5. Customer switch creates a new session and invalidates all older sessions of the same internal User through a transactional epoch change.
6. Concurrent switch/refresh requests must not resurrect sessions or issue a usable credential for an obsolete epoch.
7. Switching to a customer whose accepted identity is a different issuer/sub cannot silently transform the User. Require a separate external login; do not link accounts by email.
8. An identity from issuer A and an identity from issuer B are separate Users even if they describe the same human. Global logout/switch applies to the affected User, not every account sharing an email address.

Customer-bound lifetime policy is resolved in the application layer before issuing credentials; the domain receives validated typed durations/deadlines, not a configuration client. The independent production defaults for JWT, refresh, idle and absolute session lifetime are each `PT1H`, with existing per-setting maxima `PT1H`, `P7D`, `PT24H`, `P7D`; the stricter per-setting maximum applies beneath the additional overall `PT720H` ceiling. Session durations use elapsed-time units only, not calendar years/months. Durations are positive with whole-second precision. Persist absolute expiry at creation; refresh, activity and restart cannot extend it, and credentials cannot authorize beyond the current session's validity. A long JWT expiry is never a substitute for current session/epoch checks. See [the duration policy](03-authentication-security.md#duration-units-calendar-arithmetic-and-bounds); calendar arithmetic remains applicable to global audit retention.

Every protected application call that IAM authorizes records activity durably in a short local transaction, without coalescing. Automatic refresh, denies, introspection, health/readiness and unrelated probes do not count. IAM observes allow, not eventual business success; no business-result callback is required. Validate current unexpired session and epoch first; concurrent updates must be monotonic and cannot revive expired/revoked sessions or extend absolute expiry. During write failure, reliably verifiable valid access may continue under the accepted exception, but failed persistence grants no RAM-only idle extension: the previous durable deadline remains authoritative. Exact timing/linearization and version-fencing mechanics remain technical contracts.

Platform administration uses a separate global operator context, not a customer-less exception to the user-session aggregate. Its four independent defaults are also `PT1H`, with the same per-setting caps and overall `PT720H` ceiling, resolved globally without the customer port or a fictitious customer. Customer-scoped data access still requires an explicit customer context.

Keycloak outage does not invalidate an otherwise valid reliably verifiable IAM human session or normal durable IAM refresh: current authorization/epoch/storage/deadlines still apply, without absolute/proof extension. New login/reauthentication is unavailable and stale proof cannot authorize sensitive effects. Active detection of Keycloak human-account disablement uses authoritative checks and verified notifications only if Keycloak supports them, targeting end-to-end blocking within five minutes in healthy nominal operation, not during outage. Confirmed disablement remains blocked through later outage; persist session/epoch revocation with required status-mutation audit/outbox, and reenablement never revives old sessions. This is not a machine-disablement promise or the five-second IAM/Organization objective.

## Post-authentication customer selection

After OIDC, a known active User receives an opaque selection ticket before any business session exists. It permits only listing that User's eligible customers, confirming a customer, and cancelling the flow.

Eligibility requires active membership/customer state and an authentication proof satisfying the target customer's approved issuer/client/assurance policy. Sharing an issuer or an email does not automatically satisfy that policy.

At confirmation, recheck eligibility and User security version, then atomically consume the ticket and create the customer-bound session, refresh family, creation audit and outbox. A replay/concurrent confirmation cannot create another session. Where selection changes an existing working customer, apply the same global switch/epoch rules; this route must not bypass revocation.

When exactly one customer is eligible at the start of selection, automatically confirm through this same use case; more than one requires a choice, and zero yields no session. Automatic confirmation is a protected mutation, not session creation from an unsafe list/GET endpoint. Recheck the chosen customer's eligibility and all security state at confirmation. If another customer becomes eligible after the current flow starts, do not interrupt the flow to present it; it can be offered next time. Selection lifetime has global default `PT5M`, minimum `PT1S` and maximum `PT5M` because no working customer exists yet; never invent a customer to query configuration.

The eligible-customer list follows [the approved pagination contract](05-contracts.md#numbered-page-list-contract): positive integer `page`, first/default `1`; integer `page_size`, default `25`, accepted `10`–`100` inclusive with invalid values rejected. Authorized labels are returned for display. The minimum requested size is not a minimum returned count: a short or last page may contain fewer than `10` items. Determine initial zero/one/multiple eligibility across the whole filtered set, not the current page. A one-item last page is not permission to auto-confirm when other eligible customers exist on earlier pages. Each list call rechecks current permissions with coherent items/totals and no cross-page snapshot. Confirmation rechecks the chosen customer and current security state, but a newly eligible customer does not restart the in-progress flow.

An expired/cancelled/stale context never becomes a business session. There is no artificial default customer, no refresh of the selection ticket, and no permission to invoke management or business APIs with it.

After a lost confirmation/switch response, use normal refresh only if the usable new refresh cookie was received; otherwise start a new OIDC login. Never reconsume the old selection ticket, reuse a revoked epoch or revive the old session. No additional recovery credential or retry-idempotency protocol is approved. Refresh replay revokes only the affected family and session; unlike customer switch, it does not revoke all sessions of the User. Browser tabs must coordinate one rotation in flight.

## RBAC decision rules

- Default deny.
- IAM does not infer permission implications such as `update` granting `read`. The BC composes the business alternatives to check; V1 evaluates an alternative group as OR, while AND groups are not included. An applicable explicit `Deny` on any OR branch rejects the whole group. This is distinct from all-or-nothing evaluation across multiple tenant targets.
- Explicit `Deny` rules attach to roles. An applicable `Deny` from any role assigned to a principal overrides matching `Allow` grants from all of that principal's roles; a `Deny` never grants permission. Scopes remain independent: no implicit `Deny` inheritance between Platform, Customer and Tenant is introduced. V1 `Deny` evaluation is not resource-object-level and adds no policy conditions. BC catalogs define permission-selector path shape and arity; IAM matches opaque segments without BC-specific business logic. V1 permission selectors use exact catalog matching; wildcard and prefix selector patterns are deferred unless a concrete use case requires them. In OR groups, an applicable `Deny` on any branch rejects the whole group. The separate `tenantId:*` scope covers only that concrete customer's tenants; it is not a permission selector or a concrete session identifier.
- The caller specifies an action and an explicit scope; the receiving business BC derives target tenant/customer from trusted resource data, not just from browser headers.
- Customer membership alone grants no tenant permission.
- Customer administrator privileges manage memberships and customer roles; they do not automatically allow reading tenant business data.
- A platform role is not a universal tenant-business permission. Operator powers are explicitly enumerated administration capabilities.
- For a multi-tenant request, check the requested action on every target tenant. Reject mixed-customer targets and reject the whole request if any target is unauthorized.
- For an all-or-nothing multi-tenant request, an applicable explicit `Deny` for any target tenant rejects the entire request, just like any other unauthorized target.
- Unknown permissions, inactive memberships, unknown tenants, or inconsistent projection data deny access.
- Reject empty multi-tenant target lists rather than accidentally authorizing through vacuous `all()` evaluation.
- Validate the scope declared by a permission against the scope used in an assignment/check.

Business BCs remain responsible for filtering storage queries by the authorized customer/tenant scope and preventing time-of-check/time-of-use mistakes for sensitive mutations.

Every BC API verifies the IAM JWT locally and rejects an invalid token before calling IAM. For a valid token, the protected-operation role/right check still goes to IAM over gRPC; local signature verification does not decide current authorization. A bounded authorization cache is optional per BC/use case, but cannot bypass a required IAM rights check. No autonomous offline access or BC-declared `allowed=true` authority is allowed; any cache used must preserve denial reporting/audit and the shared end-to-end five-second revocation budget. Overload rejection before authorization evaluation is a temporary technical admission outcome, not an invented authorization deny.

### Permission ownership and initial roles

Each BC defines its own permission semantics and allowed scopes. In V1, catalogs arrive as **versioned JSON manifests imported by an authorized platform operator**; validate BC namespace and allowed scopes. No automatic remote publication/API integration, role creation, assignment or User grant is implied. Manifests cannot overwrite IAM's namespace, predefined administrative-role permissions or grant operator capabilities. The internal exact manifest shape, canonical SHA-256 fingerprint, monotonic version/exact-retry rule, complete-set scope replacement, operator trust anchor, and distinct import/approval audit family are frozen; internal import/approval use cases enforce active-operator/recent-proof and whole-import rejection when a removed PermissionId is still referenced by a customer scope approval; role-reference fencing is implemented for imports. Per-customer catalog revocation is frozen (audit contract in [the audit proposal](16-audit-event-catalog-extension-proposal.md)): it withdraws one customer's availability and scope approvals, is refused whole while any of that customer's roles still allows or denies a catalog PermissionId, and never cascades; global catalog retirement remains undefined.

V1 predefines only platform operator and Customer IAM Admin roles. The Customer IAM Admin role is frozen as the customer-scoped role named `customer-iam-admin` in each customer, holding the built-in `bc-iam` permissions `bc-iam:role.read`, `bc-iam:membership.read`, `bc-iam:assignment.read` (ADR-054) `bc-iam:membership.write` (ADR-056) and `bc-iam:assignment.write` (ADR-059); further mutation permissions and the platform operator role's names/permissions remain to be frozen. A customer's first administrator is assigned by an internal platform-operator use case (ADR-058): with fresh `PT5M` proof it creates the reserved role on first use with exactly that set and assigns it to an existing active member; calling it again adds further administrators. Each customer has its own scoped Admin role and can have several admins. That role manages IAM memberships and permitted roles/assignments only in its customer, not other customers or platform privileges. A User may be an admin in several customers, but each customer-bound session still operates in one customer. Business roles are explicitly composed from BC-defined permissions; no mandatory business-role templates or inherited tenant-business access are introduced.

The platform operator explicitly approves **available catalogs and scopes per customer**. Customer IAM Admin then autonomously composes/assigns business permissions, including permissions not personally held, within that approved own-customer perimeter. Do not substitute a caller-held-business-permission subset rule. Never delegate platform/other-customer permissions; approvals/delegation give no automatic tenant-business access. Explicit self-assignment uses normal authorized/audited flow. Deny rules attached to roles follow this same scoped role-management authority. Exact permission names/approval representation remain technical, not whether operator approval is required.

Permission identifiers retain their meaning across catalog versions; a semantic change requires a new identifier and deprecation of the old one. If a new catalog version removes any permission still referenced by roles, **reject the entire import transaction**. No partial apply, silent disabling or cascade removal is allowed. The operator must first remove affected role references through authorized, audited flows. Scope-change behavior is not settled by this removal rule and must not be invented.

Technical effect-based classification maps catalog imports and per-customer availability/scope approval changes to sensitive permission-configuration effects: require verified phishing-resistant proof aged less than `PT5M` and required security-mutation audit/outbox with local state. This is effect/endpoint mapping, not an additional blanket user decision for every write.

## Administration rules

- No open registration, invitations, or automatic grants from arbitrary OIDC role/group claims in V1.
- A customer administrator can provision known external identities only through an approved connection for their customer. They cannot attach their customer to an arbitrary global User using an unverified email.
- Customer administrators cannot list all platform Users, edit another customer's roles, link external identities, or grant platform privileges.
- Multiple active administrators per customer are supported.
- Platform operators and customer administrators require phishing-resistant authentication, such as a passkey/FIDO2. Password-only, email OTP or a generic unverified MFA claim cannot satisfy this mandatory floor. Customer policy may impose further requirements but cannot remove this floor.
- The most sensitive API operations require actual verified phishing-resistant authentication aged less than `PT5M`: role/role-permission/assignment changes, including creation/modification/deletion of role-attached `Deny` rules; admin removal including effective suspension/demotion; approved authentication connection/policy configuration; and machine credential/client-binding registration/rotation/retirement. Apply this classification to actual effects, including another endpoint that indirectly changes roles, admin status, connections or bindings. Other ordinary management mutations require a valid strong session and RBAC, but no extra five-minute check; reads also have no extra check. A recent JWT `iat`, refresh, generic MFA claim or SSO response alone is not a qualifying ceremony. Stale/missing proof requires bound reauthentication with current scoped permission and valid epoch/session. Provider evidence and the proof-update protocol remain phase-0 contracts, not the operation classes.
- Removing/demoting/suspending the last active customer administrator is rejected for customer administrators (implemented for the removal of the administrator role assignment, ADR-059, and for the suspension of the customer membership, ADR-061, through one shared check: an administrator counts only while the User and the membership are active). A platform operator may still suspend the User of a customer's last administrator through the internal User-status use case (ADR-062), the controlled-recovery exception; suspending the last usable platform operator is refused there. An explicitly authorized platform operator can perform controlled suspension/recovery.
- Checking the last-administrator rule and updating the assignment must share a transaction or concurrency control; two admins cannot concurrently remove each other and bypass the rule.
- Reject API removal, suspension or demotion of the **last active platform operator**, including indirect User/binding/role effects, with transactional concurrency protection and no approved exception. This protects IAM state only; an active binding does not prove usable Keycloak factors and IdP disablement may still lock out. Bootstrap completion never reopens for recovery; no local break-glass/recovery feature is approved. The existing authorized-operator exception for the last customer admin is unchanged.
- The first operator is established through the controlled, configuration-gated Keycloak bootstrap callback after account/passkey creation and authoritative issuer/sub mapping verification. It requires no existing operator, is not ordinary login or public registration, and cannot use a shared default secret. Startup configuration and reruns must not restore a revoked operator; subsequent grants/recovery use separately authorized, audited administration, never automatic bootstrap regrant. See [ADR-048](19-keycloak-provider-adoption.md).
- Required security mutations, including role/membership changes/deletes, status changes, revocations, machine bindings, authentication policy and operator interventions, commit their audit/outbox in the same local business transaction. No success is returned after required audit failure.
- Creation, modification and deletion of explicit role-attached `Deny` rules are security mutations: commit their audit/outbox with the rule change in one local transaction and require the same verified phishing-resistant proof aged less than `PT5M` as role-permission changes. Exact management permission names remain to be frozen; these operations may not bypass applicable security-mutation checks.

## Identifier normalization

The organization BC and IAM must publish the same canonicalization contract:

1. Require string input; reject raw CustomerId or TenantId input exceeding **128 UTF-8 bytes before trimming**.
2. Trim only these six ASCII characters at both ends: SPACE `U+0020`, TAB `U+0009`, LF `U+000A`, VT `U+000B`, FF `U+000C`, CR `U+000D`. Apply ASCII lowercase (`A`–`Z` only) to business identifiers, not Unicode case folding. Unexpected Unicode whitespace remains in the input and is rejected by the valid identifier grammar.
3. Parse `CustomerId` as a UUID or an exactly ten-digit string; system-customer example `0000000042` must remain exactly that string, without numeric conversion or padding. Classify the reserved `0` prefix only for numeric IDs, never for UUIDs.
4. Validate the normalized tenant slug against `^[a-z0-9]+(?:-[a-z0-9]+)*$` and the independent 1–63-character limit. Canonical slugs are ASCII, so byte and character lengths coincide.
5. Enforce uniqueness on canonical values, including the composite `(CustomerId, TenantId)` tenant key. Reject or explicitly reconcile source records that collide within that key's scope after normalization.
6. Emit canonical values in APIs, events, database keys, and cache keys.

Use shared valid/invalid JSON fixtures for the TypeScript implementation: each approved trim character, internal whitespace, rejected Unicode whitespace, ASCII uppercase, accented slugs, leading zeros, raw 128/129-byte boundaries before trim, canonical 63/64-character boundaries, and collisions. Parse wire strings with Zod v4 at transport boundaries, then construct branded domain identifiers. Raw limits, exact trim/lowercase rules, numeric length, slug grammar/length, and customer-scoped uniqueness are approved, not open questions.

## Error categories

Keep separate:

- Domain rejection: inactive membership, insufficient permission, invalid scope, last-admin violation.
- Authentication rejection: invalid credential, wrong issuer/audience, expired/revoked session.
- Infrastructure failure: storage, broker, provider, timeout, or serialization failure.
- Contract validation failure: malformed input or unsupported event/schema version.

An infrastructure failure is never translated into `allowed = true` and never falsely reported as an ordinary successful deny audit.
