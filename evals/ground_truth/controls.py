"""Verdict-level controls: DRAFT's full measurement path, no model, against known answers.

Each control runs exactly what `draft assess` runs in code (probe, translate, schema, coverage, backtest with
widening, top values) and then the deterministic scorer. Two things are checked:

  1. every number the verdict depends on equals an independent computation (Elasticsearch query DSL
     aggregations and the oracle over raw documents, not ES|QL and not DRAFT's metric code)
  2. the verdict equals the one a reviewer expects for that control

    python evals/ground_truth/controls.py --sigma ~/draft-gt-sources/sigma
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timedelta
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
from oracle import SIGMA_TO_LAB, compile_rule, get  # noqa: E402

from draft.adapters import make_adapter  # noqa: E402
from draft.config import load_profile  # noqa: E402
from draft.metrics import pct, per_1k_hosts_per_day  # noqa: E402
from draft.session import TargetRun  # noqa: E402

# (rule, field for top values, expected verdict, why a reviewer expects it)
CONTROLS = [
    ("sigma:rules/windows/process_creation/proc_creation_win_certutil_download.yml", "process.parent.executable",
     "TUNE FIRST", "2 planted certutil hits on a 50-host fleet in 7 days = 5.7 / 1k hosts / day, over the 5.0 "
                   "'high precision' line; OriginalFileName branch blind (coverage medium)"),
    ("sigma:rules/windows/powershell/powershell_script/posh_ps_web_request_cmd_and_cmdlets.yml", "user.name",
     "TUNE FIRST", "fires ~219 times on 43 hosts: the lab's sanctioned inventory script uses Invoke-WebRequest"),
    ("sigma:rules/windows/process_creation/proc_creation_win_renamed_binary.yml", "process.executable",
     "NOT READY", "keys only on OriginalFileName, which this lab doesn't collect"),
    ("sigma:rules/windows/driver_load/driver_load_win_vuln_drivers_names.yml", None,
     "unsupported", "driver_load: the profile maps no index for this log source"),
    ("repo:rules/windows/process_creation/certutil_remote_download.yml", "process.parent.executable",
     "NEEDS DATA", "1 case-matching hit = 2.9 / 1k hosts / day (high precision); OriginalFileName branch blind"),
    ("repo:rules/windows/process_creation/powershell_encoded_command.yml", "user.name",
     None, "measured only: checks numbers, no expected verdict"),
    ("repo:rules/windows/ps_script/download_cradle_scriptblock.yml", "user.name",
     None, "measured only: never assessed before this eval"),
]


def independent(es, target, rule: dict, docs: dict) -> dict:
    """The numbers DRAFT's verdict uses, computed without ES|QL or DRAFT's metric code."""
    end = datetime.fromisoformat(target.as_of_iso().replace("Z", "+00:00"))
    start = end - timedelta(days=target.backtest_days)
    rng = {"range": {"@timestamp": {"gte": start.isoformat(), "lt": end.isoformat()}}}
    fleet = es.post(f"/{target.fleet_source}/_search", json={
        "size": 0, "query": {"bool": {"filter": [rng, {"term": {"host.os.family": "windows"}}]}},
        "aggs": {"h": {"cardinality": {"field": "host.name"}}}}).raise_for_status().json()["aggregations"]["h"]["value"]
    kind, code, pred = compile_rule(rule, case_sensitive=True)  # what the (case-sensitive) translation can match
    src = [d for d in docs[kind] if d["event"]["code"] == code
           and start <= datetime.fromisoformat(d["@timestamp"].replace("Z", "+00:00")) < end]
    hits = [d for d in src if pred(d)]
    sigma_hits = [d for d in src if compile_rule(rule)[2](d)]  # what Sigma's case-insensitive semantics match
    fields = {}
    for sigma_field in _fields(rule["detection"]):
        lab = SIGMA_TO_LAB.get(sigma_field)
        n = sum(1 for d in src if lab and get(d, lab) not in (None, "", []))
        fields[sigma_field] = pct(n, len(src))
    return {"fleet_hosts": fleet, "logsource_events": len(src), "logsource_hosts": len({d["host"]["name"] for d in src}),
            "hits": len(hits), "hit_hosts": len({d["host"]["name"] for d in hits}),
            "sigma_hits": len(sigma_hits),
            "missed_by_case": sorted({d.get("lab", {}).get("scenario") or d["process"].get("command_line", "")[:80]
                                     for d in sigma_hits if d not in hits}),
            "hits_per_1k_hosts_per_day": per_1k_hosts_per_day(len(hits), fleet, target.backtest_days),
            "field_events_pct": fields}


def _fields(det) -> set[str]:
    out = set()
    for k, v in det.items():
        if k == "condition":
            continue
        for item in (v if isinstance(v, list) else [v]):
            if isinstance(item, dict):
                out |= {f.split("|")[0] for f in item}
    return out


def run_draft(target, adapter, text: str, top_field: str | None) -> dict:
    r = TargetRun(target, adapter, text)
    r.do_probe()
    tr = r.do_translate()
    if not tr.supported:
        return {"verdict": "unsupported", "error": tr.unsupported_reason}
    r.measure_coverage()
    out = r.execute(r.plan_backtest("probe"))
    if out.get("widen"):
        r.execute(r.plan_backtest("full"))
    if top_field and r.backtest["hits"]:
        r.execute(r.plan_top(top_field))
    s = r.scores()
    return {"verdict": s.verdict.value, "reasons": s.verdict_reasons, "coverage": s.coverage.value,
            "precision": s.precision.value if s.precision else None,
            "fleet_hosts": r.fleet_hosts, "logsource_events": r.logsource_events, "logsource_hosts": r.logsource_hosts,
            "hits": r.backtest["hits"], "hit_hosts": r.backtest["distinct_hosts"],
            "hits_per_1k_hosts_per_day": r.backtest["hits_per_1k_hosts_per_day"], "window_days": r.window_days,
            "field_events_pct": {f: c.events_pct for f, c in r.coverage.items()},
            "absent_fields": tr.absent_fields}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sigma", type=Path, required=True)
    ap.add_argument("--profile", default=str(ROOT / "profiles/ai-soc-lab-gt.yaml"))
    a = ap.parse_args()
    target = load_profile(a.profile).targets[0]
    adapter = make_adapter(target)
    docs = {k: [h["_source"] for h in adapter.http.post(f"/{ix}/_search", json={"size": 10000}).raise_for_status()
                .json()["hits"]["hits"]] for k, ix in {"sysmon": "soclab-gt-sysmon", "powershell": "soclab-gt-powershell"}.items()}
    report, failures = [], 0
    for ref, top, expected, why in CONTROLS:
        origin, _, rel = ref.partition(":")
        path = (a.sigma.expanduser() if origin == "sigma" else ROOT) / rel
        text = path.read_text()
        d = run_draft(target, adapter, text, top)
        checks, ind = {}, {}
        if d["verdict"] != "unsupported":
            ind = independent(adapter.http, target, yaml.safe_load(text), docs)
            for k in ("fleet_hosts", "logsource_events", "logsource_hosts", "hits", "hit_hosts", "hits_per_1k_hosts_per_day"):
                checks[k] = (d[k], ind[k])
        if expected is not None:
            checks["verdict"] = (d["verdict"], expected)
        bad = {k: v for k, v in checks.items() if v[0] != v[1]}
        failures += bool(bad)
        report.append({"rule": ref, "why": why, "draft": d, "independent": ind,
                       "checks": {k: {"draft": v[0], "expected": v[1]} for k, v in checks.items()}, "pass": not bad})
        mark = "PASS" if not bad else "FAIL"
        gap = ind.get("sigma_hits", 0) - ind.get("hits", 0)
        print(f"{mark}  {rel.split('/')[-1]:50} verdict={d['verdict']:<12} hits={d.get('hits')}"
              + (f"  (Sigma semantics: {ind['sigma_hits']}; {gap} lost to case-sensitive matching)" if gap else "")
              + (f"  MISMATCH {bad}" if bad else ""))
    (HERE / "results").mkdir(exist_ok=True)
    (HERE / "results" / "controls.json").write_text(json.dumps(report, indent=1, default=str))
    print(f"\n{len(CONTROLS) - failures}/{len(CONTROLS)} controls pass")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
