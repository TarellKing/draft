"""pySigma translates; DRAFT runs pySigma's query as-is. The model may intervene only when that query fails."""

import json

from conftest import CERTUTIL, FakeTarget


def started(cli, **fake):
    draft = cli({"elastic": FakeTarget(**fake), "defender": FakeTarget()})
    draft.start(CERTUTIL, "--target", "elastic")
    if draft("status")["targets"][0]["status"] == "needs_translator":
        draft("translator-done", "--notes", "nothing to map")
    return draft


def test_no_intervention_while_pysigma_query_runs(cli):
    draft = started(cli)
    draft("backtest")
    out = draft("fix-query", "--condition", "true", "--reason", "x", ok=False)
    assert "has not failed" in out["error"]
    t = draft("show")["translation"]
    assert t["query_fix"] is None


def test_model_fixes_a_failing_pysigma_query_and_card_shows_both(cli):
    draft = started(cli, fail_on="urlcache")
    out = draft("backtest")
    assert "error" in out and "fix-query" in out["next"]
    cond = draft("show")["translation"]["condition"]
    fixed = cond.replace("urlcache", "URLCACHE_FIXED")
    out = draft("fix-query", "--condition", fixed, "--reason", "escape the backslash for LIKE")
    assert out["hits"] == 4200 and out["query_fix"]["status"] == "ran"
    draft("findings", "--level", "3", "--rationale", "r", "--notes", "n")
    run = draft("status")["run"]
    t = json.loads(open(f"{run}/targets/elastic.json").read())
    assert t["query_fix"]["pysigma_error"] and "URLCACHE_FIXED" in t["guard"]["log"][-1]["query"]
    facts = draft("facts")
    assert "URLCACHE_FIXED" in facts and "pysigma_query" in facts


def test_fix_must_be_a_condition_and_is_dropped_on_retranslation(profile):
    from draft.session import TargetRun
    r = TargetRun(profile.targets[0], FakeTarget(fail_on="urlcache"), open(CERTUTIL).read())
    r.do_probe(); r.do_translate(); r.measure_coverage()
    try:
        r.execute(r.plan_backtest("probe"))
    except Exception:
        pass
    try:
        r.plan_query_fix("a == 1 | DROP b", "x")
        raise AssertionError("a piped query must be refused")
    except ValueError:
        pass
    r.execute(r.plan_query_fix("true", "x"))
    r.do_translate()
    assert r.query_fix is None and r.pysigma_error is None
