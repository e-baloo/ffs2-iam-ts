# SQLite trigger policy for business invariants

Status: **Accepted** (2026-12-16).

This ADR records the policy for triggers defined by IAM's SQLite migrations. It distinguishes imperative business/audit rules from declarative SQL constraints such as `PRIMARY KEY`, `UNIQUE`, `CHECK`, and foreign keys. It does not change the business invariants themselves.

## Context

In the current workspace, 30 triggers are defined across 10 of the 17 production migration files (001, 007, 008, 010, 011, 013, 014, 015, 016, and 017). The categories and current application coverage are:

| Area | Triggers | Existing application coverage |
| --- | ---: | --- |
| Customer/tenant projections (001) | 3 | No projection mutation use case or repository exists. Tombstone retention and tenant identity immutability are currently trigger-only IAM enforcement. |
| One-time operator bootstrap (007) | 2 | The bootstrap service/repository check completion and only insert the completion marker; there is no supported update/delete operation. |
| Audit event metadata (008, 013, 015, 017) | 5 | Audit event catalog/factory and `SqliteAuditOutboxAdapter` validate the corresponding scope, action, actor, subject, and metadata before insert. The supported adapter does not update audit rows. |
| Customer selection contexts (010, 011) | 6 | The repository creates contexts from a matching User/external identity and consumes only pending contexts with a conditional update; the application supplies a UUIDv7 context ID. Triggers additionally reject unsupported direct SQL updates. |
| Machine principals and client bindings (014, 015) | 8 | Application services check active customer/principal state, global client identity, the two-active-binding limit, and terminal retirement in the transaction; the repository exposes no identity-update or physical-delete operation. |
| Permission catalog and approvals (016) | 6 | Domain validation and revision planning exist, but there is no persistence mutation use case/importer/approval workflow. The triggers currently guard direct SQL writes to these tables. |

The original migration-001 commit does not record why its triggers were added. Across the schema, the apparent intent is to enforce invariants even if SQL bypasses application code. Some of these checks now duplicate behavior on supported application paths (notably audit validation, selection consumption, and machine-binding lifecycle); others protect tables for which no application write path exists yet.

The SQLite unit of work uses short `BEGIN IMMEDIATE` transactions. For supported mutations, invariant checks that depend on current state can therefore be performed in the application transaction rather than as a second procedural rule in a trigger. Raw connection access is intended for outbound infrastructure adapters and tests; direct/out-of-band SQL mutation is not a supported application write path.

The trigger tests currently exercise several protections by issuing SQL directly. Those tests prove database-level guards, not that the application/domain owns the policy. They must be reviewed along with any trigger-removal migration so application behavior remains covered at its owning layer.

## Decision

1. Keep business lifecycle decisions and audit-event semantics in their owning domain/application path. Do not add new SQLite triggers to duplicate rules already validated by use cases or persistence adapters.
2. Remove the 30 existing migration triggers in a new ordered migration, after updating tests to assert supported application behavior instead of relying on direct-SQL rejection. Keep all existing migrations unchanged because applied migration checksums are immutable.
3. Keep declarative SQL constraints for row shape and referential integrity. Keep state-dependent concurrency decisions inside the transaction that performs the mutation; SQLite's immediate write transaction and conditional updates are the persistence mechanism for those decisions.
4. Do not add or expose write paths for organization projections, catalog/approval state, or other currently unimplemented mutation surfaces until their application/domain owner enforces the applicable invariant. Triggers are not a substitute for an unimplemented use case.
5. Treat privileged or out-of-band SQL writes as unsupported. If operational tooling later needs to mutate IAM state directly, it must use the application contract or receive a separate explicit decision; it must not silently reintroduce business triggers as a second policy implementation.

## Consequences

### Benefits

- Each business rule has one executable application/domain owner instead of a parallel procedural SQL implementation.
- State-dependent rules remain transactionally enforced on supported writes without relying on pre-checks outside the write transaction.
- Existing table-shape, uniqueness, and referential constraints remain in the database.

### Costs and limitations

- Removing triggers eliminates their protection against unsupported direct SQL writes. This is intentional only if all supported mutations go through IAM's application path.
- Projection synchronization and catalog/approval mutation are not implemented. Their future write paths must add domain/application validation and tests before they are exposed.
- Existing SQL-focused trigger assertions need to be moved or rewritten; a drop-trigger migration alone would weaken coverage.
- Existing databases need a new migration to drop triggers. Editing migrations 001–017 would cause the checksum-validating runner to reject the database.

## Implementation requirements

Implementation is conformant when:

1. A new migration drops all 30 named migration triggers without editing prior migration files.
2. Tests cover each implemented invariant at its use-case/repository boundary and retain migration-upgrade coverage.
3. Any currently unimplemented mutation surface remains unwritable through the application until it has an invariant-owning path.
4. The full test suite, typecheck, and migration tests pass on both an empty database and a database upgraded through the new migration.

Migration 018 implements the trigger removal. It leaves existing data and declarative constraints unchanged.
