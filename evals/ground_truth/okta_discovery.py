"""Log-source discovery on live data: Okta rules on a target whose profile maps no Okta source.

The tool calls below are the ones a model made, step by step, on the ai-soc-lab ground-truth cluster
(2026-11-28), replayed against DRAFT's real tools. DRAFT must verify each proposal on the data and measure
exactly the planted attacks.

    python evals/ground_truth/okta_discovery.py --sigma ~/draft-gt-sources/sigma
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from draft.adapters import make_adapter
from draft.config import load_profile
from draft.session import TargetRun, analyst_tools, translator_tools

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ("propose_logsource", {"index": "soclab-gt-okta", "filter": "",
                                "reason": "only index named for Okta; events but no hosts, as the Okta System Log has"})
EVENT_TYPE = ("propose_mapping", {"source_field": "eventType", "target_field": "okta.event_type",
                                  "reason": "Elastic's Okta integration stores eventType as okta.event_type; "
                                            "sample_values shows the rule's values in the same format",
                                  "side_effect": "none"})
CASES = [
    ("rules/identity/okta/okta_mfa_reset_or_deactivated.yml",
     [("list_sources", {}), SOURCE, ("sample_values", {"field_name": "okta.event_type"}), EVENT_TYPE],
     {"hits": 3, "verdict": "READY"}),          # 2x user.mfa.factor.deactivate + 1x reset_all planted
    ("rules/identity/okta/okta_admin_role_assigned_to_user_or_group.yml",
     [SOURCE, EVENT_TYPE], {"hits": 2, "verdict": "READY"}),
    ("rules/identity/okta/okta_user_session_start_via_anonymised_proxy.yml",
     [SOURCE, ("sample_values", {"field_name": "okta.security_context.is_proxy"}), EVENT_TYPE,
      ("propose_mapping", {"source_field": "securityContext.isProxy", "target_field": "okta.security_context.is_proxy",
                           "reason": "Okta securityContext.isProxy", "side_effect": "boolean field; rule compares to 'true'"})],
     {"hits": 2, "verdict": "READY"}),
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sigma", type=Path, required=True)
    a = ap.parse_args()
    target = load_profile(ROOT / "profiles/ai-soc-lab-gt.yaml").targets[0]
    assert not target.logsource_for("okta", None, "okta"), "the profile must not map Okta for this eval"
    adapter, failed = make_adapter(target), 0
    for rel, steps, want in CASES:
        r = TargetRun(target, adapter, (a.sigma.expanduser() / rel).read_text())
        r.do_probe()
        assert r.do_translate().needs_logsource, "expected an unmapped logsource"
        tools = {t.tool_name: t for t in translator_tools(r) + analyst_tools(r)}
        for name, args in steps:
            tools[name](**args)
        r.execute(r.plan_backtest("full"))
        got = {"hits": r.backtest["hits"], "verdict": r.scores().verdict.value}
        ok = got == want and r.proposed_logsource["status"] == "verified" and r.hostless()
        failed += not ok
        print(f"{'PASS' if ok else 'FAIL'}  {rel.split('/')[-1]:52} {got}  (expected {want})")
        print(f"      {r.platform.deploy_query(r.translation.source, r.translation.condition)}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
