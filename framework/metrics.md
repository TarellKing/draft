# DRAFT metrics

Every metric is an aggregation the SIEM computes; DRAFT never pulls raw events to count them.
Thresholds live in `thresholds.yaml` so a team can tune them without touching code or prompts.

## Coverage — can this environment run the rule?

| Metric | Definition | Query shape |
|---|---|---|
| Fleet hosts | Distinct hosts sending anything to `fleet_index` in the window | `STATS COUNT_DISTINCT(host)` |
| Log-source hosts % | Distinct hosts sending the rule's log source ÷ fleet hosts | log-source filter, `COUNT_DISTINCT(host)` |
| Field events % | Log-source events where the field is non-empty (not null, not `""`) ÷ all log-source events | `COUNT(*) WHERE field is non-empty` / `COUNT(*)` |
| Field hosts % | Hosts with ≥1 event where the field is non-empty ÷ log-source hosts | `COUNT_DISTINCT(host) WHERE field is non-empty` |

**Score:** `fail` if the log source is absent, log-source hosts % < minimum, or any required field events % <
minimum. `medium` if anything is below the ready threshold. Otherwise `high`.

**No data, stop.** If the rule's log source has **zero events** in the backtest window, coverage is `fail`
(NOT READY) and DRAFT stops for that target: no field mapping (every field would read 0%) and no backtest.

**Sources without hosts** (identity, SaaS, cloud audit logs: Okta, CloudTrail, Entra ID) have events but no
host field. For them, host coverage doesn't apply (the source only has to be present), field coverage still
does, and precision is **hits per day** across the source (`precision.hits_per_day_hostless`), since there is
no fleet to normalize by.

Fields the rule only uses inside a `not` (filters, e.g. `selection and not 1 of filter_*`) are not required: a
missing filter field means those exclusions never apply, and the backtest already counts the extra hits. They
appear as a caveat, not as a coverage failure.

Why field **hosts** % matters too: a field can be 99% populated by event count while half the fleet
(an older Sysmon config, a different agent version) never sends it. That half is a blind spot.

## Precision — what alert load would it create here?

| Metric | Definition |
|---|---|
| Hits | Rule matches in the window (the window may be the 1-day probe; the card says which) |
| Hits / 1k hosts / day | `hits ÷ (fleet_hosts / 1000) ÷ window_days`. Normalizes across fleet sizes |
| Distinct hosts / users | How spread out the hits are |
| Top-10 values | For a chosen tuning field: hits and hosts per value |
| Top-1 / top-3 share | Share of all hits held by the top 1 / top 3 values of that field |

**Score:** `high` ≤ 5, `medium` ≤ 50, `low` > 50 hits per 1k hosts per day.
A field is **dominated** when top-1 ≥ 60% or top-3 ≥ 85%: one or a few sources make most of the
noise, so a narrow exclusion could fix precision. Dominance is reported; it does not change the score.

Zero hits scores `high` precision, but it is not proof the rule works. The card's validation section
must say how to produce a true positive.

## Verdict

| Verdict | When |
|---|---|
| **NOT READY** | Coverage is `fail` |
| **INCONCLUSIVE** | The backtest didn't complete |
| **READY** | Coverage `high` and precision `high` |
| **NEEDS DATA** | Precision `high`, coverage `medium`: collect the missing telemetry; tuning won't help |
| **TUNE FIRST** | Precision `medium` or `low` (the alert load is the problem) |

A **caveat** is added when the log source averages fewer than `min_events_per_host_day` events per host per
day: the backtest is then low-confidence, and zero hits proves little.

Robustness (`stp.md`) is reported beside the verdict, not folded into it: it is model judgment, and a
fragile rule can still be worth deploying as one layer. The card flags levels below
`robustness.minimum_level`.

## Tuning tests

`test_tuning` re-runs the backtest with a null-safe exclusion
(`field IS NULL OR field NOT IN (...)`) and reports hits before and after. Null-safe matters: a plain
`NOT field == "x"` in ES|QL also drops events where the field is missing, which silently hides
real activity.
