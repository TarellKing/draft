"""pySigma translates; DRAFT runs pySigma's query as-is. The model may intervene only when that query fails."""

import json

from conftest import CERTUTIL, FakeTarget
from draft.agent import _translation_out
from draft.session import TargetRun, analyst_tools


def run_for(profile, **fake):
    t = profile.targets[0]
    r = TargetRun(t, FakeTarget(**fake), open(CERTUTIL).read())
    r.do_probe()
    r.do_translate()
    r.measure_coverage()
    return r, {x.tool_name: x for x in analyst_tools(r)}


def test_no_intervention_while_pysigma_query_runs(profile):
    r, tools = run_for(profile)
    json.loads(tools["run_backtest"]())
    out = json.loads(tools["propose_query_fix"](condition="true", reason="x"))
    assert "has not failed" in out["error"]
    assert r.condition() == r.translation.condition


def test_model_fixes_a_failing_pysigma_query_and_card_shows_both(profile):
    r, tools = run_for(profile, fail_on="urlcache")
    out = json.loads(tools["run_backtest"]())
    assert "error" in out and "propose_query_fix" in out["next"] and r.pysigma_error
    fixed = r.translation.condition.replace("urlcache", "URLCACHE_FIXED")
    out = json.loads(tools["propose_query_fix"](condition=fixed, reason="escape the backslash for LIKE"))
    assert out["hits"] == 4200 and out["query_fix"]["status"] == "ran"
    assert r.condition() == fixed and "URLCACHE_FIXED" in r.guard.log[-1]["query"]
    t = _translation_out(r)
    assert t.query_fix["pysigma_error"] and "urlcache" in t.pysigma_query and "URLCACHE_FIXED" in t.query


def test_fix_must_be_a_condition_and_is_dropped_on_retranslation(profile):
    r, tools = run_for(profile, fail_on="urlcache")
    tools["run_backtest"]()
    assert "error" in json.loads(tools["propose_query_fix"](condition="a == 1 | DROP b", reason="x"))
    tools["propose_query_fix"](condition="true", reason="x")
    r.do_translate()
    assert r.query_fix is None and r.pysigma_error is None
