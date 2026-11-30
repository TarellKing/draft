"""End-to-end orchestration with scripted 'agents' instead of an LLM.

`_run_agent` is replaced by a script that calls the real tools in order, so everything
except the model runs: probe, pySigma translation, coverage, translator, analyst, card."""

import json

import pytest
from conftest import CERTUTIL, CRADLE, FakeTarget

import draft.agent as agent_mod
from draft.agent import assess
from draft.card import render_markdown
from draft.scoring import Verdict


def scripted_agents(monkeypatch, calls):
    def fake_run(model_cfg, system, tools, task, done, nudge, log, label):
        t = {x.tool_name: x for x in tools}
        calls.append(label)
        if label.endswith("/translator"):
            view = json.loads(t["get_translation"]())
            for f in (view["fields_not_in_schema"] or []) + (view["empty_fields"] or []):
                if f.endswith(".caseless"):
                    t["propose_mapping"](source_field=f, target_field=f.removesuffix(".caseless"),
                                         reason="no caseless subfield", side_effect="case-sensitive")
            t["finish_translation"](notes="mapped caseless to base field")
        elif label.endswith("/analyst"):
            t["get_context"]()
            bt = json.loads(t["run_backtest"]())
            if bt["hits"]:
                field = "process.parent.executable" if "elastic" in label else "InitiatingProcessFolderPath"
                t["top_values"](field_name=field)
                t["test_tuning"](field_name=field, exclude_values=["C:\\Program Files\\Backup\\agent.exe"],
                                 rationale="backup agent", robustness_tradeoff="attacker could spawn from it")
            t["submit_findings"](robustness_level=3, robustness_rationale="LOLBin flag match",
                                 evasions=["rename binary"], notes="n")
        elif label == "writer":
            t["finalize_card"](summary="s", goal="g", categorization="T1105", strategy_abstract="a",
                               technical_context="t", blind_spots=["b"], false_positives=["fp"],
                               validation="v", priority="p", response=["r"])
    monkeypatch.setattr(agent_mod, "_run_agent", fake_run)


def test_siem_and_edr(monkeypatch, profile):
    calls = []
    scripted_agents(monkeypatch, calls)
    elastic = FakeTarget(field_pct={"process.executable.caseless": 0.0}, hits=4200)
    defender = FakeTarget(hits=20, ls_hosts=990)
    card = assess(CERTUTIL, profile, {"elastic": elastic, "defender": defender}, log=lambda *_: None)

    # translator ran only where pySigma's mapping left a gap
    assert calls == ["elastic/translator", "elastic/analyst", "defender/analyst", "writer"]
    e, d = card.targets
    assert [m.origin for m in e.translation.mappings] == ["translator"]
    assert "process.executable.caseless" not in e.translation.condition
    assert e.verdict == Verdict.TUNE_FIRST and e.hits_per_1k_hosts_per_day == 600.0
    assert d.verdict == Verdict.READY and d.translation.mappings == []
    assert card.deployment.recommended == ["defender"]

    # every query on every target got a window and a cap
    assert all(("NOW() -" in q and "LIMIT" in q) for q in elastic.seen)
    assert all(("ago(" in q and "take" in q) for q in defender.seen)

    md = render_markdown(card)
    assert "Deploy on: defender" in md and "needs approval" in md


def test_unsupported_on_edr_still_assessed_on_siem(monkeypatch, profile):
    calls = []
    scripted_agents(monkeypatch, calls)
    card = assess(CRADLE, profile, {"elastic": FakeTarget(hits=0), "defender": FakeTarget()}, log=lambda *_: None)
    e, d = card.targets
    assert d.status == "unsupported" and d.verdict == Verdict.NOT_READY
    assert e.verdict == Verdict.READY
    assert "defender/analyst" not in calls
    assert card.deployment.recommended == ["elastic"]


def test_unreachable_target(monkeypatch, profile):
    scripted_agents(monkeypatch, [])

    class Down(FakeTarget):
        def run(self, q, t):
            raise RuntimeError("connection refused")

    card = assess(CERTUTIL, profile, {"elastic": FakeTarget(hits=0), "defender": Down()}, log=lambda *_: None)
    assert card.targets[1].status == "unreachable"
    assert card.deployment.recommended == ["elastic"]


def test_tool_errors_are_returned_not_raised(profile):
    from draft.session import TargetRun, analyst_tools
    r = TargetRun(profile.target("defender"), FakeTarget(), open(CERTUTIL).read())
    t = {x.tool_name: x for x in analyst_tools(r)}
    assert "error" in json.loads(t["run_backtest"]())
    r.do_translate()
    assert "error" in json.loads(t["explore"](query=".drop table x", purpose="x"))


@pytest.mark.parametrize("name", ["elastic", "defender"])
def test_tool_specs(profile, name):
    from draft.session import TargetRun, analyst_tools, translator_tools
    r = TargetRun(profile.target(name), FakeTarget(), "")
    names = {x.tool_name for x in analyst_tools(r) + translator_tools(r)}
    assert {"run_backtest", "submit_findings", "propose_mapping", "search_schema"} <= names


def test_tuning_rejects_values_not_seen_in_top_values(profile):
    from draft.session import TargetRun
    r = TargetRun(profile.target("elastic"), FakeTarget(), open(CERTUTIL).read())
    r.do_translate(); r.measure_coverage(); r.execute(r.plan_backtest("probe"))
    with pytest.raises(Exception, match="top_values"):
        r.plan_tuning("process.parent.executable", ["x"], "r", "t")
    r.execute(r.plan_top("process.parent.executable"))
    with pytest.raises(ValueError, match="backslash"):
        r.plan_tuning("process.parent.executable", ["C:\\\\Program Files\\\\Backup\\\\agent.exe"], "r", "t")
    assert r.plan_tuning("process.parent.executable", ["C:\\Program Files\\Backup\\agent.exe"], "r", "t")


def test_empty_log_source_stops_before_translator_and_backtest(monkeypatch, profile):
    calls = []
    scripted_agents(monkeypatch, calls)
    elastic = FakeTarget(ls_events=0, ls_hosts=0, field_pct={"process.executable.caseless": 0.0})
    defender = FakeTarget(hits=20, ls_hosts=990)
    card = assess(CERTUTIL, profile, {"elastic": elastic, "defender": defender}, log=lambda *_: None)

    # no translator or analyst on the empty source, and no backtest query was sent
    assert calls == ["defender/analyst", "writer"]
    assert not any("hits = COUNT(*)" in q for q in elastic.seen)
    e, d = card.targets
    assert e.verdict == Verdict.NOT_READY and e.hits is None
    assert any("no events" in r for r in e.scores.verdict_reasons)
    assert card.deployment.recommended == ["defender"]
