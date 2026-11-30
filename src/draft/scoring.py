"""Deterministic scoring and verdict. Thresholds come from framework/thresholds.yaml."""

from __future__ import annotations

from enum import Enum
from pathlib import Path

import yaml
from pydantic import BaseModel

FRAMEWORK_DIR = Path(__file__).resolve().parents[2] / "framework"


class Verdict(str, Enum):
    READY = "READY"
    TUNE_FIRST = "TUNE FIRST"
    NEEDS_DATA = "NEEDS DATA"
    NOT_READY = "NOT READY"
    INCONCLUSIVE = "INCONCLUSIVE"


class Level(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    FAIL = "fail"


class Scores(BaseModel):
    coverage: Level
    coverage_reasons: list[str]
    precision: Level | None
    precision_reasons: list[str]
    dominated_by: list[str]  # fields where one value dominates hits
    verdict: Verdict
    verdict_reasons: list[str]
    caveats: list[str] = []


def load_thresholds(path: Path | None = None) -> dict:
    return yaml.safe_load((path or FRAMEWORK_DIR / "thresholds.yaml").read_text())


def score(
    *,
    logsource_hosts_pct: float | None,
    field_events_pct: dict[str, float],
    hits_per_1k_hosts_per_day: float | None,
    concentration: dict[str, tuple[float, float]],
    backtest_ran: bool,
    field_groups: list[tuple[str, list[str]]] | None = None,
    hits: int | None = None,
    events_per_host_day: float | None = None,
    hostless: bool = False,
    hits_per_day: float | None = None,
    logsource_events: int | None = None,
    t: dict | None = None,
) -> Scores:
    """`field_groups` is [(mode, fields)], mode "all" or "any". Without groups every field is required."""
    t = t or load_thresholds()
    groups = field_groups or [("all", [f]) for f in field_events_pct]
    cov_t, f_t = t["coverage"]["logsource_hosts_pct"], t["coverage"]["field_events_pct"]

    # --- coverage ---
    cov_reasons: list[str] = []
    filter_notes: list[str] = []
    cov = Level.HIGH
    # Identity / SaaS / cloud audit sources (Okta, CloudTrail) have events but no host field, so "% of hosts
    # sending it" doesn't apply: presence is what we can check, and field coverage still counts.
    if logsource_events == 0:
        cov = Level.FAIL
        cov_reasons.append("log source has no events in the backtest window (no data: stopped before mapping and backtest)")
    elif not hostless and (logsource_hosts_pct is None or logsource_hosts_pct == 0):
        cov = Level.FAIL
        cov_reasons.append("log source not found in the backtest window")
    if hostless or logsource_hosts_pct:
        if hostless:
            pass
        elif logsource_hosts_pct < cov_t["minimum"]:
            cov = Level.FAIL
            cov_reasons.append(f"only {logsource_hosts_pct}% of hosts send this log source (< {cov_t['minimum']}%)")
        elif logsource_hosts_pct < cov_t["ready"]:
            cov = Level.MEDIUM
            cov_reasons.append(f"{logsource_hosts_pct}% of hosts send this log source (< {cov_t['ready']}%)")

        def worse(level: Level):
            nonlocal cov
            order = [Level.HIGH, Level.MEDIUM, Level.LOW, Level.FAIL]
            if order.index(level) > order.index(cov):
                cov = level

        for mode, fs in groups:
            vals = {f: field_events_pct.get(f, 0.0) for f in fs}
            if mode == "filter":
                # Not required telemetry; a missing filter field means its exclusions never apply here.
                blind = [f for f, p in vals.items() if p < f_t["minimum"]]
                if blind:
                    filter_notes.append(f"filter field(s) {blind} are missing or sparse here, so those "
                                        "exclusions never apply; the backtest already counts the extra hits")
                continue
            if mode == "any":
                best_f = max(vals, key=vals.get)
                eff = vals[best_f]
                if eff < f_t["minimum"]:
                    worse(Level.FAIL)
                    cov_reasons.append(f"none of the alternatives {list(vals)} is populated enough (best `{best_f}` {eff}%)")
                elif eff < f_t["ready"]:
                    worse(Level.MEDIUM)
                    cov_reasons.append(f"best alternative `{best_f}` populated on {eff}% of events (< {f_t['ready']}%)")
                for f, p in vals.items():
                    if f != best_f and p < f_t["minimum"]:
                        worse(Level.MEDIUM)
                        cov_reasons.append(f"alternative field `{f}` populated on {p}% of events; that branch of the rule is mostly blind")
            else:
                for f, p in vals.items():
                    if p < f_t["minimum"]:
                        worse(Level.FAIL)
                        cov_reasons.append(f"field `{f}` populated on {p}% of events (< {f_t['minimum']}%)")
                    elif p < f_t["ready"]:
                        worse(Level.MEDIUM)
                        cov_reasons.append(f"field `{f}` populated on {p}% of events (< {f_t['ready']}%)")

    # --- precision ---
    prec: Level | None = None
    prec_reasons: list[str] = []
    dominated: list[str] = []
    if backtest_ran and hostless and hits_per_day is not None:
        p_t = t["precision"]["hits_per_day_hostless"]
        v = hits_per_day
        prec = Level.HIGH if v <= p_t["high"] else Level.MEDIUM if v <= p_t["medium"] else Level.LOW
        prec_reasons.append(f"{v} hits / day (source has no hosts, so not normalized per 1k hosts)")
    elif backtest_ran and hits_per_1k_hosts_per_day is not None:
        p_t = t["precision"]["hits_per_1k_hosts_per_day"]
        v = hits_per_1k_hosts_per_day
        prec = Level.HIGH if v <= p_t["high"] else Level.MEDIUM if v <= p_t["medium"] else Level.LOW
        prec_reasons.append(f"{v} hits / 1k hosts / day")
        c_t = t["concentration"]
        if hits is not None and hits < c_t.get("min_hits", 0):
            concentration = {}  # too few hits for "one value dominates" to mean anything
        for f, (top1, top3) in concentration.items():
            if top1 >= c_t["top1_share"]:
                dominated.append(f)
                prec_reasons.append(f"top value of `{f}` holds {round(top1 * 100)}% of hits")
            elif top3 >= c_t["top3_share"]:
                dominated.append(f)
                prec_reasons.append(f"top 3 values of `{f}` hold {round(top3 * 100)}% of hits")

    # --- verdict ---
    reasons: list[str] = []
    if cov == Level.FAIL:
        verdict = Verdict.NOT_READY
        reasons += cov_reasons
    elif prec is None:
        verdict = Verdict.INCONCLUSIVE
        reasons.append("backtest did not complete")
    elif prec == Level.HIGH and cov == Level.HIGH:
        verdict = Verdict.READY
        reasons.append("coverage and precision both meet the ready thresholds")
    elif prec == Level.HIGH:
        # Alert load is fine; what's missing is telemetry. Tuning won't help.
        verdict = Verdict.NEEDS_DATA
        reasons.append(f"precision is high but coverage is {cov.value}: collect the missing data; tuning won't help")
        reasons += cov_reasons
    else:
        verdict = Verdict.TUNE_FIRST
        reasons.append(f"precision is {prec.value}")
        if cov != Level.HIGH:
            reasons.append(f"coverage is also {cov.value}")
        if dominated:
            reasons.append(f"a few values dominate `{'`, `'.join(dominated)}`, so tuning should help")

    caveats: list[str] = list(filter_notes)
    low = t["coverage"].get("min_events_per_host_day")
    if low and events_per_host_day is not None and events_per_host_day < low:
        caveats.append(f"only {events_per_host_day:.1f} log-source events per host per day (< {low}); "
                       "the backtest carries little weight and zero hits proves little")

    return Scores(
        coverage=cov, coverage_reasons=cov_reasons, precision=prec,
        precision_reasons=prec_reasons, dominated_by=dominated,
        verdict=verdict, verdict_reasons=reasons, caveats=caveats,
    )
