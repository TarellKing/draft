"""End-to-end assessments driven through `draft` step commands, the way the DRAFT agents drive them.

Everything except the model runs: probe, pySigma translation, coverage, translator and analyst steps, the
recommendation and the card, with state carried between commands in the run directory."""

import json

import pytest
from conftest import CERTUTIL, CRADLE, FakeTarget

from draft.scoring import Verdict

NARRATIVE = {"summary": "s", "goal": "g", "categorization": "T1105", "strategy_abstract": "a",
             "technical_context": "t", "blind_spots": ["b"], "false_positives": ["fp"], "validation": "v",
             "priority": "p", "response": ["r"]}


def translator(draft, target):
    view = draft("show", "--target", target)["translation"]
    for f in dict.fromkeys((view["fields_not_in_schema"] or []) + (view["empty_fields"] or [])):
        if f.endswith(".caseless"):
            draft("map", f, f.removesuffix(".caseless"), "--target", target,
                  "--reason", "no caseless subfield", "--side-effect", "case-sensitive")
    return draft("translator-done", "--target", target, "--notes", "mapped caseless to base field")


def analyst(draft, target, field):
    bt = draft("backtest", "--target", target)
    if bt["hits"]:
        draft("top", field, "--target", target)
        draft("tune", field, "--target", target, "--exclude", "C:\\Program Files\\Backup\\agent.exe",
              "--rationale", "backup agent", "--tradeoff", "attacker could spawn from it")
    return draft("findings", "--target", target, "--level", "3", "--rationale", "LOLBin flag match",
                 "--evasion", "rename binary", "--notes", "n")


def finish(draft, tmp_path):
    (tmp_path / "n.json").write_text(json.dumps(NARRATIVE))
    out = draft("card", "--narrative", str(tmp_path / "n.json"), "--out", str(tmp_path / "cards"), "--model", "test")
    return json.loads((tmp_path / "cards" / "certutil_remote_download.json").read_text()
                      if "certutil" in out["card"] else open(out["json"]).read()), out


def test_siem_and_edr(cli, tmp_path):
    elastic = FakeTarget(field_pct={"process.executable.caseless": 0.0}, hits=4200)
    defender = FakeTarget(hits=20, ls_hosts=990)
    draft = cli({"elastic": elastic, "defender": defender})

    started = draft.start(CERTUTIL)
    st = {t["target"]: t["status"] for t in started["targets"]}
    # the translator is needed only where pySigma's mapping left a gap
    assert st == {"elastic": "needs_translator", "defender": "needs_analyst"}

    # steps out of order are refused, and say what to do instead
    refused = draft("backtest", "--target", "elastic", ok=False)
    assert "needs_translator" in refused["error"] and "translator" in refused["error"]
    assert draft("recommend", ok=False)["error"].startswith("targets not finished")

    assert translator(draft, "elastic")["status"] == "needs_analyst"
    assert analyst(draft, "elastic", "process.parent.executable")["verdict"] == "TUNE FIRST"
    assert analyst(draft, "defender", "InitiatingProcessFolderPath")["verdict"] == "READY"
    assert draft("recommend")["deployment"]["recommended"] == ["defender"]
    assert "<untrusted_log_data>" in draft("facts")

    card, out = finish(draft, tmp_path)
    assert out["headline"] == "Deploy on: defender"
    e, d = card["targets"]
    assert [m["origin"] for m in e["translation"]["mappings"]] == ["translator"]
    assert "process.executable.caseless" not in e["translation"]["condition"]
    assert e["scores"]["verdict"] == Verdict.TUNE_FIRST.value and e["hits_per_1k_hosts_per_day"] == 600.0
    assert e["tuning_tests"][0]["hits_after"] == 300
    assert d["scores"]["verdict"] == Verdict.READY.value and d["translation"]["mappings"] == []
    assert card["model"] == "test"

    # every query on every target got a window and a cap, across separate commands
    assert all(("NOW() -" in q and "LIMIT" in q) for q in elastic.seen)
    assert all(("ago(" in q and "take" in q) for q in defender.seen)
    md = (tmp_path / "cards" / "certutil_remote_download.md").read_text()
    assert "Deploy on: defender" in md and "needs approval" in md


def test_unsupported_on_edr_still_assessed_on_siem(cli, tmp_path):
    draft = cli({"elastic": FakeTarget(hits=0), "defender": FakeTarget()})
    st = {t["target"]: t["status"] for t in draft.start(CRADLE)["targets"]}
    assert st == {"elastic": "needs_translator", "defender": "unsupported"}
    translator(draft, "elastic")
    draft("backtest", "--target", "elastic")
    draft("findings", "--target", "elastic", "--level", "2", "--rationale", "r", "--notes", "n")
    rec = draft("recommend")
    assert rec["deployment"]["recommended"] == ["elastic"]
    assert {t["target"]: t["verdict"] for t in rec["targets"]} == {"elastic": "READY", "defender": "NOT READY"}


def test_unreachable_target(cli):
    class Down(FakeTarget):
        def run(self, q, t):
            raise RuntimeError("connection refused")

    draft = cli({"elastic": FakeTarget(hits=0), "defender": Down()})
    st = {t["target"]: t for t in draft.start(CERTUTIL)["targets"]}
    assert st["defender"]["status"] == "unreachable" and "connection refused" in st["defender"]["reason"]


def test_state_survives_between_commands(cli):
    """Budget, query log and measurements persist; the translation is recomputed, never loaded."""
    elastic = FakeTarget(field_pct={"process.executable.caseless": 0.0})
    draft = cli({"elastic": elastic, "defender": FakeTarget()})
    run = draft.start(CERTUTIL, "--target", "elastic")["run"]
    before = draft("show")["manifest"]["query_budget_remaining"]
    draft("population", "process.executable", "process.command_line")
    after = draft("show")
    assert after["manifest"]["query_budget_remaining"] == before - 1
    snap = json.loads(open(f"{run}/targets/elastic.json").read())
    assert "translation" not in snap and snap["translated"] and snap["guard"]["log"][-1]["status"] == "done"
    assert all(k not in json.dumps(snap) for k in ("client_secret", "api_key"))


def test_errors_are_json_not_tracebacks(cli):
    draft = cli({"elastic": FakeTarget(), "defender": FakeTarget()})
    draft.start(CERTUTIL)
    out = draft("explore", "--target", "defender", "--query", ".drop table x", "--purpose", "x", ok=False)
    assert "error" in out
    assert "error" in draft("top", "x;y", "--target", "defender", ok=False)
    assert "several targets" in draft("show", ok=False)["error"]


def test_tuning_rejects_values_not_seen_in_top_values(cli):
    draft = cli({"elastic": FakeTarget(), "defender": FakeTarget()})
    draft.start(CERTUTIL, "--target", "elastic")
    if draft("status")["targets"][0]["status"] == "needs_translator":
        translator(draft, "elastic")
    draft("backtest")
    f = "process.parent.executable"
    assert "top" in draft("tune", f, "--exclude", "x", "--rationale", "r", "--tradeoff", "t", ok=False)["error"]
    draft("top", f)
    err = draft("tune", f, "--exclude", "C:\\\\Program Files\\\\Backup\\\\agent.exe",
                "--rationale", "r", "--tradeoff", "t", ok=False)["error"]
    assert "backslash" in err
    assert draft("tune", f, "--exclude", "C:\\Program Files\\Backup\\agent.exe",
                 "--rationale", "r", "--tradeoff", "t")["hits_after"] == 300


def test_empty_log_source_stops_before_translator_and_backtest(cli, tmp_path):
    elastic = FakeTarget(ls_events=0, ls_hosts=0, field_pct={"process.executable.caseless": 0.0})
    defender = FakeTarget(hits=20, ls_hosts=990)
    draft = cli({"elastic": elastic, "defender": defender})
    st = {t["target"]: t for t in draft.start(CERTUTIL)["targets"]}
    assert st["elastic"]["status"] == "assessed" and "no events" in st["elastic"]["reason"]
    analyst(draft, "defender", "InitiatingProcessFolderPath")
    assert not any("hits = COUNT(*)" in q for q in elastic.seen)
    card, _ = finish(draft, tmp_path)
    e = card["targets"][0]
    assert e["scores"]["verdict"] == Verdict.NOT_READY.value and e["hits"] is None
    assert card["deployment"]["recommended"] == ["defender"]


def test_bad_narrative_is_refused(cli, tmp_path):
    draft = cli({"elastic": FakeTarget(hits=0), "defender": FakeTarget()})
    draft.start(CRADLE)
    translator(draft, "elastic")
    draft("backtest", "--target", "elastic")
    draft("findings", "--target", "elastic", "--level", "2", "--rationale", "r", "--notes", "n")
    (tmp_path / "n.json").write_text(json.dumps({"summary": "only"}))
    assert "schema" in draft("card", "--narrative", str(tmp_path / "n.json"), ok=False)["error"]
    assert "properties" in draft("card", "--schema")


@pytest.mark.parametrize("cmd", ["schema", "population", "map", "translator-done"])
def test_translator_steps_need_the_translator_state(cli, cmd):
    draft = cli({"elastic": FakeTarget(), "defender": FakeTarget()})
    draft.start(CERTUTIL, "--target", "defender")
    args = {"schema": ["x"], "population": ["x"], "map": ["a", "b", "--reason", "r", "--side-effect", "s"],
            "translator-done": ["--notes", "n"]}[cmd]
    assert "needs_translator" in draft(cmd, *args, ok=False)["error"]
