# Configuration and UTC duration contract

Date: 2026-12-04.
Scope: the P0.7/P0.10/P1.7 foundation; no authenticated session or audit cleanup implementation.

The user approved the five exact key names, ordered integer duration grammar with combinable weeks, UTC calendar-before-time evaluation, same-reference comparisons and overflow rejection during this implementation step. Existing defaults, caps, global audit scope and authentication requirements remain unchanged. Representation details below are local implementation choices, not a complete future Config BC transport contract.

## Configuration boundary

`CustomerConfigPort` is an object-safe asynchronous application port:

```text
get_config(scope, namespace, key, default_value: &str)
    -> Result<String, ConfigurationError>
```

`ConfigScope::Customer(CustomerId)` is a concrete canonical customer; `ConfigScope::Common` maps to the exact literal `"*"`. Only configuration accepts this marker: it remains invalid as a domain customer or tenant, and is never an operator/session/RBAC context. Padded wildcard strings are rejected.

This implementation uses **closed enums** for the two known namespaces and five keys, not a guessed general Config BC slug grammar or a borrowed TenantId length limit. Namespace/key parsing accepts only exact strings; it neither trims nor lowercases them. General namespaces, additional keys and the remote transport remain future contracts.

| Namespace | Exact key | Default | Minimum | Maximum | Lookup |
| --- | --- | --- | --- | --- | --- |
| `bc-iam` | `JWT_LIFETIME` | `PT1H` | `PT1S` | `PT1H` | Concrete customer |
| `bc-iam` | `REFRESH_LIFETIME` | `PT1H` | `PT1S` | `P7D` | Concrete customer |
| `bc-iam` | `SESSION_IDLE_TIMEOUT` | `PT1H` | `PT1S` | `PT24H` | Concrete customer |
| `bc-iam` | `SESSION_ABSOLUTE_TIMEOUT` | `PT1H` | `PT1S` | `P7D` | Concrete customer |
| `bc-audit` | `AUDIT_RETENTION` | `P30D` | `P1D` | `P1Y` | Common `"*"` only |

`ACCESS_TOKEN_LIFETIME` and `RETENTION` were historical illustrations, not aliases. There is no mandatory `DEF_` prefix. One-second session minima follow from the already-approved positive whole-second precision.

`DefaultConfigAdapter` always returns the supplied string unchanged, even an empty or malformed string. It has no network, common-value store, customer-state lookup or override. Application resolution validates durations separately. Each customer profile makes four independent `bc-iam` calls, one per key, before a transaction. Audit resolution has no customer argument and makes exactly one `*`/`bc-audit`/`AUDIT_RETENTION` call for all event scopes.

The future Config BC owns requested-customer → common value → supplied default resolution on absence. IAM never duplicates fallback or substitutes defaults for technical/invalid-value errors. Errors contain setting/key and a typed reason, not the rejected raw value.

Global operator profiles use the same four defaults/caps from explicit global startup inputs, without this port. Selection lifetime is also global startup input, default `PT5M`, inclusive bounds `PT1S`–`PT5M`. Neither is resolved by pretending `*` is a customer. The current migration-only binary does not load session settings or create contexts.

## Integer duration grammar

The supported profile is:

```text
P[nY][nM][nW][nD][T[nH][nM][nS]]
```

- Uppercase ASCII only, no trimming, signs, fractions, decimal commas or subseconds.
- Components occur at most once, in the displayed order; date and time `M` have distinct meanings.
- At least one number/unit is required; if `T` occurs, at least one time component follows it.
- Each number is a checked `u32` value. Leading zeros and zero individual components are accepted; an entirely zero duration is rejected.
- Weeks may combine with other components: `P1W2DT3H` is valid.
- `P1M` is a calendar month; `PT1M` is sixty seconds.
- Unknown/repeated/reordered components, trailing data and numeric overflow fail explicitly.

The parser is single-pass and allocation-free; duration strings do not inherit business identifier normalization or the raw 128-byte identifier limit. Future untrusted inbound/remote boundaries still need their own bounded input contract. Shared fixtures encode invalid `i64`-extreme Unix references as decimal strings to avoid JavaScript JSON precision loss; representable calendar seconds are safe numeric integers. This fixture convention is not a frozen public timestamp DTO.

## UTC reference and evaluation

`UtcInstant` represents checked whole Unix seconds within the calendar library's finite supported range; public application/domain signatures expose no Chrono type. There is no implicit system-clock read, local timezone, daylight-saving interpretation or leap-second encoding. Chrono `0.4.45` was verified as a non-yanked release in crates.io; only `std` is enabled, not clock/timezone features. Compatibility is qualified by the Linux build, not an independent security-advisory review.

Evaluate from the supplied reference in this order:

1. Add calendar **years**, clamping the day if needed.
2. Add calendar **months**, clamping again if needed.
3. Add weeks/days/hours/minutes/seconds with checked arithmetic; UTC days contain 86,400 Unix seconds.

The two calendar stages are distinct: `2024-02-29 + P1Y1M` becomes `2025-03-28`, because the year stage first clamps to February 28. `2024-01-31 + P1M` becomes February 29. Time of day is preserved. Counts are not applied in a loop, and no 30-day month or 365-day year approximation is used.

Minimum/value/maximum are evaluated from **the same reference**, then compared by their resulting deadlines with inclusive bounds. Durations have no context-free ordering: `P366D` can equal `P1Y` across a leap-day window and exceed it in another year. Invalid references, overflow or inverted bounds fail rather than wrap, clamp a security cap or silently fall back.

## Delivered planning behavior, not session lifecycle

`SessionDeadlinePlan` computes immutable **initial** absolute, idle, JWT and refresh deadlines. Every setting is validated independently before clipping. Idle validity is capped by absolute expiry; JWT/refresh deadlines are capped by both idle and absolute validity. A seven-day refresh duration cannot buy another hour after an original one-hour absolute deadline.

The plan creates no identity, session, cookie or token, and is not proof of authentication. There are no refresh/activity methods or absolute-expiry setters. A future authenticated creation use case must resolve configuration before its transaction, then persist these absolute deadlines with session/audit/outbox before emitting credentials. Session timing, request activity, epoch/version fencing and persistence remain open work; this slice does not complete P1.7.

`AuditRetention` only calculates forward age deadlines from event occurrence time; it does not publish/delete evidence or implement cleanup. Calendar-dependent bounds are rechecked at each occurrence reference. A reference-dependent value that no longer fits fails closed; future cleanup must not turn that error into evidence deletion. Eligibility additionally requires actual publication and the existing evidence-safety rules. Audit retention remains a single global infrastructure value, not a customer management feature; NATS deployment `P7D` and Ops/Infra backups remain separate.

## Verification

Tests cover shared duration fixtures, strict syntax, arithmetic/calendar/reference bounds, safe errors, independent lookups/no duplicate fallback, wildcard isolation, opaque defaults, actual adapter resolution and initial credential/session clipping. See [implementation status](12-implementation-status.md#verification-record) for checks actually executed and their results. No authentication, cleanup, production timing or durability guarantee follows from these pure calculations.
