# Zod v4 validation strategy

Status: **Proposed** (2026-12-16).

This ADR details how to apply the already accepted Zod v4 choice in ADR-001. It does not change any authentication, machine-token, HTTP, event, or business contract. The [TypeScript/NestJS architecture](../02-typescript-nestjs-architecture.md#nestjs-and-zod-v4-boundary-rules) remains the architectural overview; this document records the adoption plan and its validation rules.

## Context

The IAM package pins `zod` to `4.3.6`. Runtime schemas are already used for identifiers, durations, authentication proof, configuration values, and selected Keycloak responses. They currently live alongside their owning code in `types`, `domain`, `application`, and adapters. HTTP business contracts, generated OpenAPI, and versioned event schemas are not yet a complete implemented surface.

TypeScript types do not validate JSON, environment/configuration values, provider responses, persisted documents, or transport metadata at runtime. At the same time, a schema library must not become the domain model, an authorization mechanism, or a source of public error details.

## Decision proposal

1. Keep Zod v4 as the runtime validation library for untrusted data at implemented system boundaries. Keep its exact version pinned in the consuming workspace package and lockfile; upgrade deliberately with the qualification checks below.
2. Parse external values before calling application use cases. Treat decoded JSON and other external payloads as `unknown` until parsed. Derive boundary TypeScript types from the schemas instead of maintaining parallel DTO declarations.
3. Keep schemas close to their contract owner. Use `apps/iam/src/contracts/` for reusable transport and versioned event contracts as those surfaces are implemented; retain small primitive/value parsers with their existing `types` or domain owner where that is the clearer ownership boundary. Do not move working schemas solely to satisfy a folder convention.
4. Use schemas for structural and syntactic validation. Keep authorization, state transitions, persistence invariants, and other business decisions in domain/application logic. Convert parsed wire values to branded domain values through their validated constructors or factories.
5. Treat every schema's unknown-field behavior as an explicit contract choice. Reject unknown fields for security-sensitive commands and versioned event envelopes unless forward compatibility has been deliberately specified. For extensible provider responses or claims, validate the required fields and explicitly document tolerated extensions; do not make strictness an accidental side effect of the chosen Zod constructor.
6. Map validation failures at the owning adapter into stable, safe application/transport errors. Never expose raw Zod error objects or input values, and never log credentials, tokens, provider payloads, or sensitive parse inputs.

## Usage rules

- Export a named schema and its inferred type together. Use `z.infer` for the parsed output type; use `z.input` and `z.output` separately when a schema intentionally transforms data.
- Use TypeScript `type` aliases rather than `interface` declarations. Derive a type from Zod when the schema is the runtime source of truth; use a plain type alias for behavior-only ports and internal compile-time shapes instead of inventing validation schemas for them.
- Prefer `safeParse` at boundaries where invalid data is an expected outcome and must be mapped to a controlled error. Use `parse` only where failure is an internal invariant violation or a deliberately exceptional programmer error. Do not replace parsing with a type assertion or a hand-written type guard that does not validate the full contract.
- Avoid implicit coercion. In particular, query/form values and identifiers must follow their documented wire grammar; use coercion or transforms only when the contract explicitly defines that conversion and tests both its input and output.
- Keep transforms deterministic, local, and free of side effects. Keep canonical identifier normalization in the approved domain constructor/parser so boundary schemas do not silently introduce a competing normalization rule.
- Reuse primitive schemas where semantics are identical, but do not reuse one large schema across unrelated trust boundaries merely because the current object shapes look alike. Do not use database row schemas as public transport DTOs.
- Zod does not authenticate data. Verify signed tokens and protocol evidence with the applicable cryptographic/protocol adapter first, then validate the verified claim projection. Machine-token profiles and provider boundaries remain governed by [ADR-048/049/051](ADR-048-049-051-machine-token-provider-boundary.md).
- Do not couple domain/application behavior to `ZodError` internals. Domain errors and use-case outcomes remain explicit typed values; adapters own Zod-to-transport mapping.
- Do not add a global NestJS validation pipe or an OpenAPI integration until the selected Zod v4-compatible integration has been qualified for the repository's NestJS, Vite, and test transforms.

## Adoption plan

### Step 1 — Establish and preserve the baseline

- Inventory existing schemas and their owning boundaries; record whether each accepts untrusted data, what unknown-field policy it uses, and how failures are handled.
- Keep the current exact dependency pin (`4.3.6` at this proposal date) and ensure the workspace lockfile remains reproducible. Do not add a second Zod version or move the dependency to the workspace root while IAM is the only package using it.
- Preserve existing identifier, duration, proof, configuration, and provider-response behavior with focused valid/invalid tests before reorganizing any schema.

**Exit:** current schemas have clear owners and boundary tests; typecheck, unit tests, and build pass with the pinned v4 release.

### Step 2 — Apply the boundary pattern to new and touched code

- For each implemented HTTP body, query, path parameter, configuration payload, provider response, and event envelope, parse at the inbound adapter before invoking a use case.
- For JSON, keep JSON decoding and schema validation separate: decoded content is `unknown`, then Zod validates it. Handle malformed encoding/JSON and schema-invalid JSON through safe, distinct adapter outcomes where the contract requires it.
- Define the unknown-field and normalization policies alongside each contract. For form-urlencoded requests, validate the actual decoded string representation rather than assuming JSON semantics.
- Convert validated identifiers and transport values to domain types at the boundary. Keep cross-record or authorization checks in the domain/application layer.

**Exit:** every implemented untrusted entry point has runtime parsing, controlled error mapping, and tests for malformed, missing, boundary, and unknown-field cases appropriate to its contract. No unvalidated assertion substitutes for parsing.

### Step 3 — Add versioned contract and generated-artifact support

- When event contracts are implemented, define a canonical Zod schema per event version, keep shared fixtures with the contract, and derive/publish JSON Schema only after qualifying Zod v4 fidelity for the features actually used.
- When HTTP APIs are implemented, select and qualify one Zod v4-compatible NestJS/OpenAPI integration. Generate OpenAPI from the runtime schemas rather than maintaining a second handwritten DTO/schema model.
- Review generated artifacts in CI for unintended changes. Explicitly test refinements, branded identifiers, optional/nullable fields, unknown-field policy, and documented error responses used by the API.
- Keep Protobuf as the canonical gRPC wire-shape definition; use Zod only for semantic validation after decoding where needed.

**Exit:** generated artifacts are reproducible, reviewed for compatibility, and do not silently widen or narrow the runtime contract. No generator or route is implied to exist before its implementation gate.

### Step 4 — Govern upgrades and regressions

- Upgrade Zod v4 through an explicit dependency change; review release notes and generated-contract diffs, then run typecheck, unit/integration tests, and production build.
- Add boundary regression fixtures whenever an approved contract changes. Treat externally observable schema changes as contract changes: review compatibility and version event schemas where required.
- Measure performance only if boundary validation shows up in an actual profile; do not add caching or a validation abstraction pre-emptively.

**Exit:** the proposed checks pass and any generated or externally visible contract change has an explicit review. No minimum performance target is invented by this ADR.

## Security and failure handling

- Validation is fail-closed for malformed security-sensitive input, but it does not grant authorization or prove provider identity.
- Public error bodies use stable application error codes and safe field-level information only. They must not include input values, tokens, provider messages, stack traces, or raw Zod issue serialization.
- Provider/network failures remain distinguishable from a syntactically invalid provider response internally, while public mapping stays generic where revealing provider details would be unsafe.
- Startup configuration is validated before dependent services become ready; invalid security-critical configuration must not be silently defaulted or partially applied.

## Consequences

### Benefits

- Runtime validation and TypeScript boundary types share one source of truth.
- Invalid input is rejected before use cases, with security and transport policy kept in adapters.
- Incremental adoption fits the current partially implemented service and avoids a risky schema-wide rewrite.
- Future OpenAPI/event artifacts can be derived from runtime contracts after compatibility is qualified.

### Costs and limitations

- Schemas and tests add maintenance work; schema reuse must not obscure ownership or versioning.
- Zod validates shape and local constraints, not authorization, cryptographic trust, database consistency, or end-to-end business invariants.
- OpenAPI/JSON Schema fidelity is a separate qualification task; choosing Zod v4 does not prove a generator is compatible.
- Existing runtime use does not mean every boundary or business route is implemented or qualified.

## Acceptance criteria

This proposal is ready to be accepted when the team agrees to the usage rules and incremental plan above. Implementation is considered conformant as applicable when:

1. Every implemented untrusted entry point parses before application use and has a deliberate unknown-field policy.
2. Boundary types are derived from schemas; domain and application decisions do not rely on unchecked transport casts or leaked Zod errors.
3. Invalid-input handling is stable and redacted, with tests for security-sensitive cases and the contract's important boundaries.
4. OpenAPI/JSON Schema are generated from the same schemas only after their Zod v4 toolchain and output fidelity are qualified.
5. Existing tests, typecheck, and production build pass; no unimplemented route, event contract, or end-to-end qualification is claimed as delivered.

## Scope exclusions

This ADR does not approve or implement new routes, event catalogs, a general validation framework, a global NestJS pipe, provider/token profile changes, generated clients, or a Zod package shared with other bounded contexts. Such changes need their own contract and implementation decisions where applicable.
