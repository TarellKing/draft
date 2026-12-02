# Elastic (ES|QL) notes

Platform knowledge for assessing rules on Elastic. Contributions welcome: this file is where the hard-won
lessons about a SIEM's data and query behavior go.

## Query language

- DRAFT uses **ES|QL**. Every query starts `FROM <index pattern>`; DRAFT inserts the time filter and `LIMIT`.
- Prefer `STATS ... BY ...` over raw rows. Example for `draft explore`:
  `FROM logs-* | WHERE user.name == "svc_backup" | STATS hits = COUNT(*) BY host.name | SORT hits DESC`
- Quote field names that contain special characters with backticks: `` `@timestamp` ``.

## Field mapping quirks

- pySigma's `ecs_windows` pipeline maps Sigma fields to ECS, e.g. `Image` → `process.executable`,
  `CommandLine` → `process.command_line`, `ParentImage` → `process.parent.executable`,
  `User` → `user.name`.
- For case-insensitive matching the ES|QL backend may use `.caseless` sub-fields
  (e.g. `process.executable.caseless`). These exist only if the index template defines them (Elastic
  Defend/endpoint mappings do; plain Winlogbeat may not). If coverage shows a `.caseless` field at 0%,
  the translator maps it to the base field; that loses case-insensitivity, so note it as an evasion
  (`CERTUTIL.EXE` would not match).
- Multi-valued fields (`event.type`, `event.category` in ECS) behave unexpectedly in `==`
  comparisons; profiles should filter log sources on single-valued fields such as `event.code` and
  `event.provider`.

## Case sensitivity (robustness)

- Sigma matching is case-insensitive. ES|QL `LIKE` and `==` are **case-sensitive**. pySigma uses
  `.caseless` sub-fields where it can, but `process.command_line like "*-urlcache*"` will **not** match
  `-URLCache`. Check the converted condition: any `like`/`==` on a field without `.caseless` is a
  case-based evasion. Put it in `evasions` as "Implementation: ..." (see `stp.md`; it doesn't change the
  level).

## Null semantics

- In ES|QL, `NOT (field == "x")` is null when `field` is missing, so the event is dropped. Sigma
  `filter` blocks converted this way silently exclude events with missing fields. Flag this in
  blind spots when a rule has `not` filters on fields with field-events coverage < 100%.

## Performance

- `COUNT_DISTINCT` is approximate above ~3,000 distinct values (HyperLogLog++). Fine for ratios; the card
  reports what Elastic returns.
- `LIKE "*foo*"` with a leading wildcard scans every value. That's why the backtest starts with a 1-day
  probe before widening.
