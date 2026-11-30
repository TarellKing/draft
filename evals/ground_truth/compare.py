"""Score DRAFT's measurements against ground truth, rule by rule.

For every SigmaHQ rule the oracle can evaluate, compare
    truth   oracle.py over every document in the ground-truth indices (independent of pySigma and DRAFT)
    DRAFT   the exact guarded backtest query DRAFT issues, executed by Elasticsearch
on hits and distinct hosts, and on which planted attacks each one catches.

    python evals/ground_truth/compare.py --sigma ~/draft-gt-sources/sigma [--profile profiles/ai-soc-lab-gt.yaml]

Writes results/compare.json (every rule) and prints the summary. Read-only against Elasticsearch.
"""

from __future__ import annotations

import argparse
import collections
import glob
import json
import sys
from datetime import datetime, timedelta
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from oracle import Unsupported, compile_rule  # noqa: E402

from draft.adapters import make_adapter  # noqa: E402
from draft.config import load_profile  # noqa: E402
from draft.guardrails import GuardrailViolation  # noqa: E402
from draft.session import QueryError, TargetRun  # noqa: E402

INDEX = {"sysmon": "soclab-gt-sysmon", "powershell": "soclab-gt-powershell"}


def fetch_docs(adapter_http, index: str) -> list[dict]:
    r = adapter_http.post(f"/{index}/_search", json={"size": 10000, "query": {"match_all": {}}})
    r.raise_for_status()
    body = r.json()
    if body["hits"]["total"]["value"] > 10000:
        sys.exit(f"{index} has more than 10000 docs; paginate")
    return [h["_source"] for h in body["hits"]["hits"]]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sigma", type=Path, required=True, help="a SigmaHQ checkout")
    ap.add_argument("--profile", default="profiles/ai-soc-lab-gt.yaml")
    ap.add_argument("--out", type=Path, default=HERE / "results" / "compare.json")
    a = ap.parse_args()

    profile = load_profile(a.profile)
    target = profile.targets[0]
    adapter = make_adapter(target)
    end = datetime.fromisoformat(target.as_of_iso().replace("Z", "+00:00"))
    start = end - timedelta(days=target.backtest_days)

    def in_window(d):
        ts = datetime.fromisoformat(d["@timestamp"].replace("Z", "+00:00"))
        return start <= ts < end

    docs = {k: [d for d in fetch_docs(adapter.http, ix) if in_window(d)] for k, ix in INDEX.items()}
    sigma = a.sigma.expanduser()
    rules = sorted(glob.glob(str(sigma / "rules/windows/process_creation/*.yml")) +
                   glob.glob(str(sigma / "rules/windows/powershell/powershell_script/*.yml")))

    results, skipped = [], collections.Counter()
    for path in rules:
        text = Path(path).read_text()
        rule = yaml.safe_load(text)
        rec = {"rule": str(Path(path).relative_to(sigma)), "title": rule.get("title"), "level": rule.get("level")}
        try:
            kind, code, pred = compile_rule(rule)
        except Unsupported as e:
            skipped[f"oracle: {str(e).split(' ')[0]}"] += 1
            continue
        except Exception as e:  # malformed rule
            skipped["oracle: error"] += 1
            continue
        matched = [d for d in docs[kind] if d.get("event", {}).get("code") == code and pred(d)]
        rec["truth"] = {"hits": len(matched), "hosts": len({d["host"]["name"] for d in matched}),
                        "planted": sorted({d["lab"]["scenario"] for d in matched if d.get("lab", {}).get("scenario")})}

        run = TargetRun(target, adapter, text)
        run.guard.max_queries = 10**6
        try:
            tr = run.do_translate()
        except Exception as e:
            rec["draft"] = {"status": "translate_error", "error": str(e)[:200]}
            results.append(rec); continue
        if not tr.supported:
            rec["draft"] = {"status": "unsupported", "error": (tr.error or "")[:200]}
            results.append(rec); continue
        p = run.platform
        try:
            if (sp := run.plan_schema()) is not None:  # as DRAFT does: learn the schema, mark missing fields absent
                run.execute(sp)
            tr = run.translation
            q = run.guard.check(p.backtest(tr.source, tr.condition, tr.absent_fields), window_days=target.backtest_days)
            row = adapter.run(q, 60).first()
            if row.get("hits") is None or (row["hits"] and row.get("hosts") is None):
                raise RuntimeError(f"null aggregate {row} for query {q[:400]}")
            row["hosts"] = row["hosts"] or 0  # ES|QL returns null, not 0, for COUNT_DISTINCT over no rows
            planted_q = run.guard.check(
                p.top_values(tr.source, tr.condition, "lab.scenario", n=500, absent=tr.absent_fields),
                window_days=target.backtest_days, max_rows=500)
            planted = sorted(str(r["value"]) for r in adapter.run(planted_q, 60).records() if r.get("value"))
            rec["draft"] = {"status": "ok", "hits": int(row["hits"]), "hosts": int(row["hosts"]),
                            "planted": planted, "absent_fields": tr.absent_fields, "query": tr.condition[:2000]}
        except (GuardrailViolation, RuntimeError, QueryError) as e:
            rec["draft"] = {"status": "query_error", "error": str(e)[:300]}
        results.append(rec)

    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps({"as_of": target.as_of_iso(), "window_days": target.backtest_days,
                                 "skipped": skipped, "results": results}, indent=1))
    summarize(results, skipped)


def classify(r) -> str:
    d, t = r["draft"], r["truth"]
    if d["status"] != "ok":
        return d["status"]
    if d["hits"] == t["hits"] and d["hosts"] == t["hosts"] and d["planted"] == t["planted"]:
        return "exact"
    if d["hits"] < t["hits"]:
        return "under (DRAFT misses events)"
    if d["hits"] > t["hits"]:
        return "over (DRAFT counts extra events)"
    return "same count, different events"


def summarize(results, skipped):
    by = collections.Counter(classify(r) for r in results)
    firing = [r for r in results if r["truth"]["hits"]]
    by_firing = collections.Counter(classify(r) for r in firing)
    print(f"rules evaluated: {len(results)}   skipped by oracle: {sum(skipped.values())} {dict(skipped)}")
    print("all rules:        ", dict(by.most_common()))
    print(f"rules that fire in truth ({len(firing)}):", dict(by_firing.most_common()))
    planted_truth = {s for r in results for s in r["truth"]["planted"]}
    planted_draft = {s for r in results if r["draft"].get("status") == "ok" for s in r["draft"]["planted"]}
    print(f"planted scenarios caught by >=1 rule: truth {len(planted_truth)}, DRAFT {len(planted_draft)}; "
          f"missed by DRAFT: {sorted(planted_truth - planted_draft)}")


if __name__ == "__main__":
    main()
