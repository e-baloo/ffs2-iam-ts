# Configuration and UTC duration contract

Date: 2026-12-15.
Scope: the P0.7/P0.10/P1.7 foundation requirements; no authenticated session lifecycle or audit cleanup implementation is claimed.

The five exact key names, ordered integer duration grammar with combinable weeks, UTC calendar-before-time evaluation for calendar settings, same-reference comparisons, and overflow rejection are approved. **Decision update (2026-12-14):** customer and global-operator session durations are configurable elapsed-time values only, with an overall `PT720H` ceiling; the existing stricter per-setting caps remain in force. Session settings reject calendar years/months. Global audit retention continues to use calendar units and UTC calendar arithmetic. The TypeScript representations below are implementation guidance, not a completed Config BC transport contract.

## Configuration boundary

The logical application port is asynchronous:

```ts
type ConfigScope =
  | { kind: "customer"; customerId: CustomerId }
  | { kind: "common" };

type CustomerConfigPort = {
  getConfig(
    scope: ConfigScope,
    namespace: ConfigNamespace,
    key: ConfigKey,
    defaultValue: string,
  ): Promise<string>;
};
```

`ConfigScope` maps `customer` to its canonical ID and `common` to the exact literal `"*"` at the future Config BC boundary. Only configuration accepts this common marker. It is not a domain customer, tenant, session, membership, or RBAC scope; padded wildcard strings are invalid.

Use closed local schema/type definitions for the two known namespaces and five keys. Do not guess the future Config BC's general namespace grammar or reuse the TenantId length bound. Parse exact namespace/key values without trimming or lowercasing. Future namespaces, keys, and remote transport are separate contracts.

| Namespace | Exact key | Default | Minimum | Maximum | Lookup |
| --- | --- | --- | --- | --- | --- |
| `bc-iam` | `JWT_LIFETIME` | `PT1H` | `PT1S` | `PT1H` | Concrete customer |
| `bc-iam` | `REFRESH_LIFETIME` | `PT1H` | `PT1S` | `P7D` | Concrete customer |
| `bc-iam` | `SESSION_IDLE_TIMEOUT` | `PT1H` | `PT1S` | `PT24H` | Concrete customer |
| `bc-iam` | `SESSION_ABSOLUTE_TIMEOUT` | `PT1H` | `PT1S` | `P7D` | Concrete customer |
| `bc-audit` | `AUDIT_RETENTION` | `P30D` | `P1D` | `P1Y` | Common `"*"` only |
| `bc-iam` (startup input, `IAM_SESSION_CLEANUP_RETENTION`, no Config BC lookup) | `SESSION_CLEANUP_RETENTION` | `P7D` | `P1D` | `P30D` | Elapsed time only (no calendar years or months); how long an ended session is kept before the local cleanup removes it (ADR-069) |

All four session settings also have an overall maximum of `PT720H` (720 elapsed hours); this does not relax their stricter per-key maxima in the table. The global operator profile uses the same rule and caps.

`ACCESS_TOKEN_LIFETIME` and `RETENTION` were historical illustrations, not aliases. There is no mandatory `DEF_` prefix. One-second session minima follow from the approved positive whole-second precision.

`DefaultConfigAdapter` returns the supplied string unchanged, including an empty or malformed string. It has no network, common-value store, customer-state lookup, or override. The application validates configured durations separately. Resolve four independent `bc-iam` values for a customer before entering a transaction. Audit retention has no customer argument and uses exactly one common `bc-audit` lookup for every audit scope.

The future Config BC owns requested-customer → common value → supplied-default resolution on absence. IAM makes one call and does not duplicate fallback or substitute a default for a technical/invalid-value error. Errors identify the setting and typed reason, not the rejected raw value.

Global operator profiles use the same four defaults/caps from explicit global startup inputs, without this port. Selection lifetime is also a global startup input, default `PT5M`, inclusive bounds `PT1S`–`PT5M`. Neither uses a fake customer or the common marker as an operator context. No remote Config BC integration is part of V1.

## Integer duration grammar

The duration parser supports this general profile, used by global audit retention:

```text
P[nY][nM][nW][nD][T[nH][nM][nS]]
```

- Uppercase ASCII only; no trimming, signs, fractions, decimal commas, or subseconds.
- Components occur at most once and in the displayed order; date and time `M` have distinct meanings.
- At least one number/unit is required; when `T` occurs, at least one time component follows it.
- Each numeric component is an integer from `0` through `2^32 - 1`; leading zeroes and zero individual components are accepted. An entirely zero duration is rejected.
- Weeks may combine with other components: `P1W2DT3H` is valid.
- `P1M` is a calendar month; `PT1M` is sixty seconds.
- Unknown, repeated, reordered, trailing, or numerically overflowing components fail explicitly.

The four `bc-iam` session keys use a narrower elapsed-time profile: weeks, days, hours, minutes and seconds are accepted; calendar years and date-part months are rejected. Validate the elapsed duration against both its per-key maximum and the overall `PT720H` ceiling. The stricter bound wins. This restriction also applies to the global operator profile. The selection ticket remains a separate fixed global setting, not a customer-configured session duration.

ISO syntax extraction uses `iso8601-duration` behind the application `DurationParserPort`; its outbound adapter requires a full-string match, maps only the seven approved components, and enforces the integer, non-zero, and per-component limits above. The library does not own security policy or calendar evaluation. Validate input length at untrusted boundaries as a separate contract; duration strings do not inherit business-ID normalization or its 128-byte limit. Shared fixtures encode out-of-range Unix-reference examples as decimal strings so JSON parsing cannot silently round them.

## UTC reference and evaluation

Represent an instant as a branded whole Unix-second value after checking it is a safe integer and falls within the supported JavaScript `Date` range. Keep `Date` and millisecond conversion inside the UTC duration evaluator; do not expose mutable `Date` instances as domain values. Reject invalid dates and sub-second references. No local timezone, daylight-saving interpretation, implicit system-clock read, or leap-second encoding is used. Session durations contain no calendar components, so their bounds are elapsed-time comparisons; UTC calendar evaluation remains necessary for audit retention.

Evaluate from the supplied UTC reference in this order:

1. Add calendar **years**, clamping the day to the last valid target-month day.
2. Add calendar **months**, clamping again if needed.
3. Add weeks/days/hours/minutes/seconds with checked integer arithmetic; a UTC day is 86,400 Unix seconds.

The calendar stages are sequential and distinct: `2024-02-29 + P1Y1M` becomes `2025-03-28`, because the year stage first clamps to February 28. `2024-01-31 + P1M` becomes February 29. Preserve the UTC time of day. Do not rely on JavaScript date rollover for month addition, because it may overflow into the following month; compute the target year/month and clamp explicitly. Never substitute thirty-day months or 365-day years.

Use checked arithmetic (for example, `BigInt` for intermediate second counts) and verify the resulting instant is representable before converting back to the public whole-second type. JavaScript `Date` uses milliseconds, so ensure conversion does not lose whole-second precision. Calendar bounds are rechecked at each reference instant.

Minimum, value, and maximum are evaluated from the **same reference**, then compared by their resulting deadlines with inclusive bounds. Durations do not have a context-free total ordering: `P366D` can equal `P1Y` across one leap-year window and exceed it in another. Invalid references, overflow, or inverted bounds fail closed; never wrap, silently clamp a security cap, or fall back.

## Initial deadline planning, not session lifecycle

A pure `SessionDeadlinePlan` calculation may derive initial absolute, idle, JWT, and refresh deadlines. Validate every setting independently before clipping. Idle validity is capped by absolute expiry; JWT and refresh deadlines are capped by both idle and absolute validity. A seven-day refresh duration cannot buy another hour after an original one-hour absolute deadline.

This calculation creates no identity, session, cookie, or token and proves no authentication. It provides no refresh/activity methods and no absolute-expiry setter. A future authenticated creation use case resolves configuration before its transaction, persists these deadlines with session/audit/outbox, and emits credentials only after commit. Session timing, request activity, epoch/version fencing, and persistence remain implementation work.

Audit-retention calculations only derive forward age deadlines from event occurrence time. They do not publish or delete evidence. Calendar-dependent bounds are rechecked at each event's reference time; if a configured value no longer fits, fail closed and do not delete evidence. Cleanup eligibility additionally requires actual publication and the existing evidence-safety rules. Audit retention is one global infrastructure value; NATS deployment `P7D` and Ops/Infra backups remain separate.

## Verification requirements

Tests must cover shared syntax fixtures, invalid and repeated components, integer overflow, session rejection of calendar years/months, elapsed-time `PT720H` ceiling and stricter per-key caps, audit UTC month-end/leap-year clamping, calendar-stage order, same-reference audit bounds, invalid/out-of-range dates, conversion precision, arithmetic overflow, safe error messages, independent configuration lookups, wildcard isolation, defaults-only adapter behavior, and credential/session deadline clipping.

The TypeScript foundation implements the local configuration port/default adapter, a library-backed `DurationParserPort`, strict subset validation, the UTC deadline evaluator, bounded duration policies, a pure initial `SessionDeadlinePlan`, and the core calendar-aware audit-retention cleanup service, with tests. Customer and global-operator session validation now rejects calendar years/months and applies the overall `PT720H` ceiling alongside the stricter per-setting maxima; audit retention continues to use calendar arithmetic. No authentication, session lifecycle, scheduled cleanup, production timing, persistence, or durability guarantee follows from the duration calculations; see [implementation status](12-implementation-status.md).
