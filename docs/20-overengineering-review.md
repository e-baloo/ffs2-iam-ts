# Over-engineering review

Date: 2026-12-14. Reviewed baseline: `97189c7`.
Status: assessment plus approved scope/contract decisions in §7; **not an implementation change or architecture refactor**.

## 1. Executive conclusion

**Yes, there are localized signs of over-engineering and premature investment. The project is not, however, an unnecessarily complicated IAM merely because it uses hexagonal architecture, ports, or many tests.**

The main concern is the gap between a broad, carefully specified target and a still-internal implementation: many components exist, but ordinary browser login, protected business requests, and browser refresh are not delivered end to end. More generic infrastructure would currently increase the amount of code to integrate before producing user-visible value.

My recommendation is to **stop expanding the foundation, complete one secure vertical journey, and simplify only where the evidence is clear**. Do not start a framework rewrite or remove security checks to reduce file counts.

The strongest code-level examples are **two session-creation paths with different guarantees (F7)** and **a single transaction abstraction that reserves the SQLite writer even for reads (F8)**. These deserve attention before cosmetic changes to ports or tokens.

Three different situations must remain separate:

1. **Necessary complexity:** isolation, current session/epoch checks, verified OIDC evidence, single-use credentials, transactional audit/outbox, and rollback safety.
2. **Avoidable implementation complexity:** repeated mechanics, small internal frameworks, speculative components, and duplicated implementation-status documentation.
3. **Product/contract complexity at the reviewed baseline:** calendar session durations, mandatory BC caches, two transports, and advanced permission rules. The follow-up scope decisions in §7 supersede specific V1 details; they are not permission for unilateral refactoring.

## 2. Scope, evidence, and limits

Reviewed: requirements and roadmap, NestJS composition and build, domain/application boundaries, authentication/selection/session slices, SQLite transaction infrastructure, audit/outbox, configuration, cache, and the sample UI. Findings are based on source and usage inspection, not just directory structure.

Baseline observations:

| Observation | Verified result | Interpretation |
| --- | --- | --- |
| IAM source TypeScript | 125 non-test files, 12,042 lines | Includes license headers, comments and blank lines; not a complexity score. |
| IAM tests | 64 spec files, 12,129 lines; 431 tests pass | Substantial automated checks, not proof of a qualified real login journey. |
| Administrator sample | 4 tests pass | Explicitly simulated, not an IAM client. |
| Documentation under `docs/` | 21 tracked Markdown files, 4,118 lines before this review | Includes 1,349 lines of French OIDC/Entra educational material; volume alone is not waste. |
| Application ports directory | 31 non-test TypeScript files | Includes catalogs, token definitions and barrel files, not 31 independent interfaces. |
| Exposed controller composition | Health and bootstrap controllers | No ordinary-login or protected-business controller in the root module. |
| `pnpm check` | Both typechecks, 435 tests in total, both builds pass | Run during this review with Node `v26.12.1`, pnpm `12.15.0`. |

The working tree was clean before this review. No application source or existing requirement was changed. No provider, browser, container, throughput, penetration, or production-readiness qualification was run. Existing live-test claims in the documentation were not independently repeated.

The original PDF referenced by the requirements was not available in this repository. The assessment uses the checked-in requirements as its baseline. Actual request rates, deployment resources, and measured bottlenecks are still unknown; low human concurrency alone does not establish a low request rate.

## 3. What should be kept

| Mechanism | Why it is justified here |
| --- | --- |
| Domain/application/adapters separation | Keeps business rules testable without NestJS and isolates actual SQLite, OIDC, crypto, and transport dependencies. One IAM package is retained; there is no package-per-entity explosion. |
| Transaction-scoped repositories and audit/outbox | R14 requires mutation and evidence to commit together. Removing the shared transaction would weaken an explicit invariant. |
| Keycloak authentication plus IAM authorization | The requirements distinguish upstream identities/factors from customer-bound application sessions, memberships, roles, and revocation. Delegating all of this to Keycloak is not a drop-in simplification. |
| Current persisted session/epoch validation | A signed JWT alone cannot enforce the specified revocation and customer-switch semantics. |
| Short-lived, browser-bound customer selection | Users can belong to multiple customers, while business sessions must have exactly one. A pending context is a real state, not an invented business session. |
| Refresh digests, single consumption, replay revocation | These protect bearer credentials and enforce the approved rotation policy. |
| Signature/network work outside write transactions, state rechecks inside | The pre-read/sign/revalidate structure avoids holding SQLite write locks across asynchronous work without trusting stale state at commit. |
| Versioned migrations and database constraints | They protect durable data and cross-customer relationships. Eleven incremental migrations are not inherently excessive. |
| Deterministic clock/randomness seams and negative tests | Expiry, replay, and race boundaries are core IAM behavior. Tests covering these are not the first place to cut. |

Useful references: [architecture](02-typescript-nestjs-architecture.md), [requirements](00-overview.md), [transaction runtime](../apps/iam/src/adapters/outbound/sqlite/SqliteApplicationRuntime.ts), [token authentication](../apps/iam/src/application/authentication/AuthenticateCustomerAccessTokenService.ts).

## 4. Findings and possible simplifications

Priorities below describe engineering attention, not vulnerability severity. “Confidence” concerns the observation; the best replacement still needs validation.

### F1 — Too much foundation relative to integrated delivery

**Priority: high. Confidence: high. Assessment: sequencing risk, not proof that every existing component is unnecessary.**

Evidence:

- `apps/iam/src/app.module.ts:159–160` registers only health and bootstrap controllers.
- `docs/12-implementation-status.md:24–30` explicitly identifies missing ordinary HTTP login, cookie transport, browser coordination, guards, runtime signing-key configuration and authorization integration.
- `apps/iam/src/application/authentication/CompleteKeycloakHumanLoginFlowService.spec.ts:45–105` tests the top-level orchestration with mocked collaborators. This is useful, but not a test of the actual complete stack.
- `docs/07-roadmap.md:7` already recommends vertical slices; the current integration gap warrants enforcing that rule more strictly.

**Cost:** unvalidated assumptions can survive across multiple independently tested components. New abstractions add integration work before validating the user journey.

**Recommendation:** make the next milestone a controlled ordinary login → customer confirmation → IAM token → authenticated protected action → refresh → revocation journey, using real local adapters and disposable data. Keep public routes closed until their security gates pass. Include multiple-customer and rejection cases, not just the single-customer happy path.

**Do not:** rewrite the architecture first or bypass unfinished authorization merely to expose a route. Existing internal slices are useful starting points.

### F2 — Documentation duplicates changing state and now contradicts itself

**Priority: high. Confidence: high. Assessment: confirmed avoidable maintenance complexity.**

Concrete examples at the reviewed baseline:

- `docs/02-typescript-nestjs-architecture.md:3` says SQLite migrations are not implemented, whereas `:210` describes a transaction spike and the actual runtime applies bundled migrations.
- `docs/04-storage-consistency.md:12` says the HTTP process does not use the SQLite adapter yet; `:14` says NestJS applies bundled migrations before readiness.
- `docs/12-implementation-status.md:16` records one functional bootstrap success on disposable SQLite; `:35` still says the callback has not been qualified against a configured realm. Functional success and full qualification can differ, but these statements do not express that distinction consistently.
- `TODO.md:17` records 320 IAM tests; the status document and this review find 431.
- `README.md:18` presents NATS as available, while `compose.yaml:41–43` places it behind the non-default `nats-integration` profile.

**Cost:** a developer must reconcile several narratives to know what is implemented, historical, or release-gated. This is already observable debt, not hypothetical future complexity.

**Recommendation:** keep one implementation-status authority, keep requirements normative, and link to status rather than repeating changing progress in every architecture document. Preserve provider research as historical evidence with an unambiguous entry point. Keep test-run evidence dated rather than maintaining a global current count in many places.

**Trade-off:** do not delete rationale or negative qualification evidence. Reduce duplicated state, not traceability. This review is a dated assessment, not another live status register.

### F3 — Cache infrastructure precedes a demonstrated need

**Priority: medium. Confidence: high. Assessment: premature optimization risk.**

Evidence:

- `apps/iam/src/adapters/outbound/cache/BoundedVersionedCache.ts` implements a standalone bounded/versioned cache; construction is currently found in its spec, not the application composition.
- `docs/12-implementation-status.md:26` explicitly says integration, TTL and key contracts are unqualified.
- At the reviewed baseline, R51 required a BC cache while still calling IAM on every protected request. The follow-up decision makes BC caches optional per use case; the required IAM rights check remains for a locally valid JWT, so a cache cannot bypass it.

**Recommendation without changing requirements:** freeze the primitive and defer integration until the uncached complete path is measurable. Keep tests; do not introduce Redis/Valkey, distributed invalidation, or a cache-receipt protocol now.

**Decision recorded after this assessment:** BC caches are optional and decided per BC/use case, rather than mandatory in V1. Compare complete request latency and IAM CPU, not isolated `Map` access, when considering a cache.

**Counterargument:** version fencing and bounds are appropriate once caching is actually used. Do not replace them with an unbounded or security-authoritative cache.

### F4 — Some technical generality is cheap individually but has little current payoff

**Priority: low. Confidence: high. Assessment: localized abstraction overhead.**

Evidence:

- `apps/iam/src/types/DiToken.ts:15–42` defines a validated token-part schema, canonical-key builder and generic globally registered symbols. All current token definitions are checked-in constants under `application/ports/di/tokens.ts`.
- `apps/iam/src/app.module.ts:161–334` contains substantial explicit construction/wiring. This keeps NestJS out of use cases, but the custom token layer should not become a second dependency-injection framework.
- `apps/iam/src/adapters/outbound/surrealdb/migrations/002_audit_outbox.surql` supplies a future-engine schema even though SurrealDB delivery is post-V1 (`docs/07-roadmap.md:149–157`). No corresponding runtime adapter is present.

**Recommendation:** use ordinary exported symbols for future local bindings unless canonical cross-package identity has a concrete consumer. Do not grow the token framework. Treat the SurrealDB file as an explicitly unqualified spike, not a migration set to keep synchronized with each V1 schema change.

**Trade-off:** these are small costs compared with completing login and authorization. Replacing working tokens or moving one spike file is not a worthwhile prerequisite to delivery. Do not replace explicit factories with a reflection-heavy generic auto-registration mechanism.

### F5 — The V1 requirement set itself contains expensive generality

**Priority: high for scope decisions. Confidence: high on scope, unmeasured on business value.**

Examples:

| Requirement | Complexity it introduces | Question to decide, not an instruction to remove it |
| --- | --- | --- |
| R27 / ADR-038: calendar years/months and combinable integer ISO durations | Grammar, clamping, overflow, reference-dependent comparisons and expiry tests | Do session settings genuinely need calendar units, or could they use fixed seconds while audit retention retains calendar semantics? |
| R02 / R48: HTTP plus mTLS gRPC | Two contract/tooling paths, certificate identity, allowlists and integration qualification | Does the first business consumer require gRPC now? If yes, retain it; if no, would one transport suffice for an initial milestone? |
| R51 at the reviewed baseline: mandatory BC caches | Version/receipt/invalidation semantics without removing the IAM call | Can caching become evidence-driven after measuring the full path? |
| R54: wildcard selectors, prefix matching, explicit Deny, OR-group Deny precedence | Nontrivial policy semantics and administration/import compatibility | Which concrete V1 business cases require all of these capabilities? |
| R19: eventual multiple storage/cache engines | Future transaction, migration and compatibility commitments | Which backend has an identified adopter and delivery horizon? |

These were **approved requirements at the reviewed baseline, not accidental implementation inventions**. The follow-up decisions in §7 supersede specific V1 scope details; calendar arithmetic remains required for global audit retention.

**Recommendation:** challenge the minimum useful V1 scope with concrete consumers and scenarios. Record any reduction as a superseding decision and align acceptance tests; do not silently replace semantics or delete working code merely because a future feature is deferred.

### F6 — The stateful JWT model deserves a decision record, not an immediate replacement

**Priority: medium for architecture review. Confidence: high on behavior, conditional on benefit.**

`apps/iam/src/application/authentication/AuthenticateCustomerAccessTokenService.ts:55–125` verifies a signed JWT and then reads current session, User epoch, customer and membership state. This is **not a stateless JWT architecture**. Other BCs locally reject invalid JWTs and still depend on IAM over gRPC for every valid protected request's rights check; the follow-up decision makes their local authorization caches optional.

**Possible simpler alternative:** an opaque application credential referencing a persisted IAM session could remove application-JWT claims/signing/key-publication work for consumers that never independently verify it.

**Why not recommend a change now:** JWT issuance and verification are already implemented; changing the browser/inter-BC token contract has a cost. A signed token may have identified interoperability or trust-boundary benefits not established by this review. Keycloak token lifetimes alone also do not replace IAM session/customer invariants.

**Decision recorded after this assessment:** every BC API verifies the JWT locally and rejects an invalid token before calling IAM. For a valid token, the BC calls IAM over gRPC for the role/right check. The signed JWT is therefore retained; this does not remove IAM's current authorization checks.

### F7 — Two session-creation paths maintain overlapping guarantees independently

**Priority: high before HTTP integration. Confidence: high. Assessment: concrete duplication and potential future divergence.**

Evidence:

- `apps/iam/src/application/sessions/CreateCustomerSessionService.ts:110–168` validates the identity mapping, creates a session and refresh family, and constructs the session audit event.
- `apps/iam/src/application/customer-selection/ConfirmCustomerSelectionService.ts:303–372` independently creates the session, refresh family and session audit, alongside selection consumption and its audit.
- The first service remains registered in `app.module.ts:217–231`, but the confirmation does not use it. Its other current references are tests.
- The older service explicitly lacks caller authorization and customer selection (`CreateCustomerSessionService.ts:40–46`); it is not equivalent to the normal confirmation path with connection approval, expected context and fresh proof.

**Cost:** “create a session” has two application entry points with different prerequisite contracts and overlapping persistence mechanics. A future caller could choose the wrong one, or a change could update only one path. No currently exposed bypass is demonstrated.

**Recommendation:** establish one normal human-session entry point. If shared persistence is needed, extract a small internal operation that receives the **existing transaction** and persists the session/family; keep the caller's eligibility checks and audit orchestration explicit. Retire the older service from active composition if it has no distinct consumer, or clearly confine it to fixtures/internal support.

**Do not:** call the old service's transaction-opening `execute()` from confirmation. Consumption, session, refresh and required audit/outbox must remain one atomic unit. Do not turn this into a generic session workflow engine.

### F8 — A uniform transaction abstraction is too broad for read-only work

**Priority: high for integration design. Confidence: high on locking behavior; performance impact unmeasured.**

`apps/iam/src/adapters/outbound/sqlite/SqliteUnitOfWorkAdapter.ts:85–104` always invokes `transaction.immediate()`. Even the read-only token/session cross-check uses that boundary (`AuthenticateCustomerAccessTokenService.ts:62–125`). Identity resolution and refresh pre-reading also use the same unit of work.

**Cost:** read-only work reserves SQLite's writer position unnecessarily. This does not prove a present capacity problem, but a supposedly simplifying abstraction erases a distinction that matters to the actual storage engine. It also deserves testing against the intended availability of reliably verifiable reads during write failures.

**Recommendation:** distinguish coherent read snapshots from mutation transactions with two explicit operations. Preserve a consistent snapshot for multi-read/count-and-page results. Keep `IMMEDIATE` for consumption, creation, activity, rotation and revocation. A denial requiring audit can finish the read and then use the appropriate audited write boundary.

**Trade-off:** do not mechanically change every transaction to deferred, and do not upgrade a stale read into a write without rechecking mutable security state. Test lock contention, rollback and revocation races with separate SQLite connections. No CQRS infrastructure or new datastore is needed to express this distinction.

### F9 — Local protocol and policy construction have unnecessary indirection or duplication

**Priority: medium; after the critical path is protected by integration tests. Confidence: high.**

Two examples are worth targeted cleanup:

1. **OIDC callbacks:** `CompleteKeycloakAuthorizationCallbackService.ts:55–110` and `CompleteKeycloakHumanLoginCallbackService.ts:69–125`, under `application/authentication/`, repeat state/browser-binding consumption, configured issuer/client/redirect checks, PKCE exchange and ID-token verification. The normal callback additionally checks `connectionId`. Consider one internal protocol-completion component, followed by separate bootstrap and ordinary-login effects. Keep their client/configuration/privilege boundaries separate; do not introduce a mode-switched `allowProvisioning` service. Deliberate duplication plus shared protocol tests is also defensible if isolation is judged more valuable.
2. **Audit factories:** `application/ports/*AuditEventFactoryPort.ts` → `adapters/outbound/audit/Catalog*AuditEventFactoryAdapter.ts` → Nest provider is a substantial navigation chain for constructing a local catalog object. Typed application-level factory functions could retain action-specific redaction and injected UUID generation without pretending the catalog policy is an interchangeable external system.

**Do not:** replace action-specific audit factories with generic `emit(action, metadata)`, or merge bootstrap privilege effects with normal login. The simplification target is plumbing, not redaction or security separation. Small duplicated random-generation/hash helpers are lower priority still; preserve distinct selection and refresh digest types.

### Related integration check — Auto-confirmation cardinality across an `await`

This was **a contract/race question discovered during the review, not a confirmed vulnerability**. The follow-up decision is recorded in §7.

`ConfirmCustomerSelectionService.ts:133–160` chooses the sole eligible customer during preflight. Configuration and signing then await (`:189–213`). The final transaction rechecks the selected customer's eligibility (`:251–262`), but not that it is still the only eligible customer.

If customer B becomes eligible while A is being prepared, A can still be confirmed without presenting the now-multiple choices. The follow-up decision in §7 fixes this behavior: do not interrupt the current flow for B, but revalidate A's eligibility and security state. The reviewed implementation still needs to be aligned and tested.

**Decision recorded after this assessment:** if a second customer becomes eligible during the flow, do not interrupt the current flow to present it; it can be offered the next time. Add a deterministic test for this behavior when integrating the journey.

## 5. Minimal architecture that still respects the present requirements

The current shape can remain simple:

```text
Keycloak: identities, authentication ceremonies, factors
                    |
NestJS inbound handlers / guards
                    |
Concrete application use cases + pure domain policies
                    |
One transaction-scoped repository facade
                    |
SQLite: IAM state + sessions/refresh + audit/outbox

External I/O: through ports, outside SQLite write transactions
Optional infrastructure: integrated only when its milestone needs it
```

Keep one IAM deployable and one authoritative database. Keep the integrated Organization fake and defaults-only configuration adapter as documented V1 substitutes. Do not add a generic command bus, event sourcing, repository base classes, automatic provider discovery, extra services, or a full policy language to solve the integration gap.

The local transactional outbox is justified even while NATS integration is deferred. Its durable-publish acknowledgement and lease/retry semantics should not be weakened merely because V1 is single-instance. Conversely, do not expand transport infrastructure before the approved event contracts and milestone require it.

## 6. Suggested order of work

| Order | Action | Approval needed? | Completion evidence |
| --- | --- | --- | --- |
| 1 | Agree the next complete authentication/authorization journey and freeze unrelated foundation growth | Planning agreement; no requirement reduction | A short acceptance scenario with explicit positive/negative outcomes and remaining provider gates. |
| 2 | Reconcile duplicated implementation-status statements | Documentation work; no functional change | One status authority, historical provider records clearly separated, no contradictory current-state claims. |
| 3 | Consolidate session creation, distinguish read/mutation boundaries, and compose the journey with real local adapters and disposable state | Normal implementation/security review; encode the agreed auto-confirmation behavior | Integration tests plus recorded browser/provider qualification, with cookies, CSRF, replay, rollback, count changes, revocation and key configuration covered. |
| 4 | Measure the complete path without introducing extra caching | Qualification planning | Recorded hardware, request mix, latency distribution, SQLite transaction behavior, audit and activity costs. |
| 5 | Implement and qualify the approved scope/contract updates recorded in §7 | Decisions approved; normal implementation/security review | Code and acceptance tests match the updated requirements/ADRs; no hidden semantic weakening. |
| 6 | Refactor proven duplication in small steps | Normal code review | Existing negative/transaction tests preserved; same externally observable behavior. |

Avoid a large “simplification rewrite”. No reliable percentage of removable code, effort saving, or delivery-date gain can be inferred from this review.

## 7. Decisions recorded after the assessment

The following decisions were confirmed on 2026-12-14 and recorded in the normative requirements/ADR documents. Application code was not changed by this review; implementation alignment and qualification remain outstanding where noted in the implementation status and roadmap.

| Area | Decision |
| --- | --- |
| Browser journey and transports | The ordinary browser journey uses HTTP. gRPC is a separate BC-to-IAM capability for checking roles/rights; it is not part of the browser login flow. |
| IAM JWT validation | Every BC API verifies the JWT locally and rejects an invalid JWT without calling IAM. For a valid JWT, the BC calls IAM over gRPC for the role/right check. Keep the signed JWT; IAM remains authoritative for authorization. |
| Customer auto-confirmation | If a second customer becomes eligible during an in-progress flow, do not present it during that flow; it can be offered the next time. |
| R27 — session durations | Configurable elapsed-time units only; no calendar years/months. Overall ceiling `PT720H`, with the existing stricter per-setting maxima retained. Audit retention keeps its calendar rules. |
| R51 — BC caches | Caches are optional and decided per BC/use case, not a universal V1 obligation. A cache must not be assumed to replace the agreed IAM rights-check flow. |
| R54 — selectors and deny rules | V1 starts with exact selectors. Keep explicit Deny and deny-overrides precedence; defer wildcard and prefix selectors unless a concrete use case requires them. |
| R19 — storage/cache engines | SQLite is the only V1 database. PostgreSQL and SurrealDB remain future storage targets; Redis and Valkey remain future cache-engine targets. Cache use by an individual BC is optional. |

## 8. Personal decision checklist

For each abstraction or feature, ask:

- [ ] Can I name the current requirement, consumer, or attack/failure scenario it addresses?
- [ ] Is that scenario part of the next milestone, mandatory V1, or only future support?
- [ ] Does this boundary isolate actual I/O/security policy, or merely wrap another local function?
- [ ] Is the underlying rule defined once, or copied across services/documents?
- [ ] If I remove it, which invariant, test, or user capability fails?
- [ ] Is there a simpler implementation with the same security and failure behavior?
- [ ] Am I optimizing a measured bottleneck, or an imagined one?
- [ ] Would deletion save more than its migration, requalification, and future reintroduction cost?

The scope decisions above are recorded; reopen them only if a concrete consumer or requirement changes.

**Bottom line:** preserve the security invariants, reduce speculative investment and duplicated knowledge, and require the next architectural step to prove a complete usable journey. The largest likely simplification lever is scope and sequencing, not removing hexagonal architecture.
