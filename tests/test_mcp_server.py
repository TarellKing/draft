"""Drive `draft mcp` the way a coding agent would: relay mode, connected mode, and mixed."""

import asyncio
import json

import pytest
import yaml
from conftest import CERTUTIL, FakeTarget

import draft.mcp_server as ms

FINDING = dict(robustness_level=3, robustness_rationale="LOLBin flag", evasions=["rename"], notes="n")
ADS = dict(goal="g", categorization="T1105", strategy_abstract="a", technical_context="t", blind_spots=["b"],
           false_positives=["fp"], validation="v", priority="p", response=["r"])


def raw(server, name, **args):
    return asyncio.run(server.call_tool(name, args)).content[0].text


def call(server, name, **args):
    return json.loads(raw(server, name, **args))


def as_tool_output(table):
    """What an agent's SIEM MCP tool would hand back: ES|QL-style JSON text."""
    return json.dumps({"columns": [{"name": c} for c in table.columns], "values": table.rows})


@pytest.fixture
def make_profile(tmp_path):
    def _make(elastic_conn="relay", defender_conn="relay"):
        def tgt(name, role, platform, conn, extra):
            t = {"name": name, "role": role, "platform": platform, "connection": conn, **extra}
            if conn == "direct":
                t["direct"] = {"url": "http://fake", "tenant_id": "t", "client_id": "c", "client_secret": "s"}
            return t
        prof = {"targets": [
            tgt("elastic", "siem", "elastic", elastic_conn,
                {"relay_hint": "elastic MCP: platform.core.execute_esql",
                 "logsources": {"windows/process_creation": {"index": "logs-*", "filter": 'event.code == "1"'}}}),
            tgt("defender", "edr", "defender_xdr", defender_conn, {}),
        ]}
        p = tmp_path / "profile.yaml"
        p.write_text(yaml.safe_dump(prof))
        return str(p)
    return _make


def relay_all(server, aid, payload, siems):
    """Run every query DRAFT handed out on the matching fake SIEM and submit the raw output."""
    queue = list(payload.get("run_these", []))
    last = None
    while queue:
        item = queue.pop(0)
        table = siems[item["target"]].run(item["query"], 30)
        last = call(server, "draft_submit", assessment_id=aid, query_id=item["query_id"],
                    result=as_tool_output(table), elapsed_s=0.2)
        queue += last.get("run_these", [])
    return last


def test_relay_mode_end_to_end(make_profile, tmp_path):
    server = ms.build_server(make_profile(), cards_dir=str(tmp_path / "cards"))
    siems = {"elastic": FakeTarget(field_pct={"process.executable.caseless": 0.0}, hits=4200),
             "defender": FakeTarget(hits=20, ls_hosts=990)}
    start = call(server, "draft_start", rule_path=CERTUTIL)
    aid = start["assessment_id"]
    assert start["targets"]["elastic"]["mode"] == "relay"
    for name in siems:
        relay_all(server, aid, start["targets"][name], siems)

    st = call(server, "draft_status", assessment_id=aid)
    assert "translator step" in st["elastic"]["next"]

    # translator, as the coding agent
    found = raw(server, "draft_search_schema", assessment_id=aid, target="elastic", contains="executable")
    assert found.startswith("<untrusted_log_data>") and '"process.executable"' in found
    m = call(server, "draft_propose_mapping", assessment_id=aid, target="elastic",
             source_field="process.executable.caseless", target_field="process.executable",
             reason="no caseless subfield", side_effect="case-sensitive")
    relay_all(server, aid, m, siems)

    for name in siems:
        bt = call(server, "draft_backtest", assessment_id=aid, target=name)
        last = relay_all(server, aid, bt, siems)
        assert "draft_top_values" in last["next"]  # widened to the full window, then done

    tv = call(server, "draft_top_values", assessment_id=aid, target="elastic", field_name="process.parent.executable")
    last = relay_all(server, aid, tv, siems)
    assert last["result"].startswith("<untrusted_log_data>")

    fin = call(server, "draft_finalize", assessment_id=aid,
               findings=[{"target": "elastic", **FINDING}, {"target": "defender", **FINDING}], summary="s", ads=ADS)
    assert fin["best_target"] == ["defender"] and fin["ready_to_deploy"]
    assert fin["verdicts"] == {"elastic": "TUNE FIRST", "defender": "READY"}
    assert "Relay mode" in fin["card"] and "needs approval" in fin["card"]
    assert (tmp_path / "cards" / "certutil_remote_download.md").exists()
    # every relayed query carried DRAFT's window and cap
    assert all("NOW() -" in q and "LIMIT" in q for q in siems["elastic"].seen)
    assert all("ago(" in q and "take" in q for q in siems["defender"].seen)


def test_relay_rejects_unissued_and_duplicate_results(make_profile, tmp_path):
    server = ms.build_server(make_profile(), cards_dir=str(tmp_path))
    start = call(server, "draft_start", rule_path=CERTUTIL)
    aid = start["assessment_id"]
    fake = json.dumps({"columns": [{"name": "hits"}], "values": [[0]]})
    assert "not issued" in call(server, "draft_submit", assessment_id=aid, query_id="elastic:q99", result=fake)["error"]
    item = start["targets"]["elastic"]["run_these"][0]
    ok = call(server, "draft_submit", assessment_id=aid, query_id=item["query_id"],
              result=as_tool_output(FakeTarget().run(item["query"], 1)))
    assert "error" not in ok
    assert "error" in call(server, "draft_submit", assessment_id=aid, query_id=item["query_id"], result=fake)


def test_relay_explore_is_guarded(make_profile, tmp_path):
    server = ms.build_server(make_profile(), cards_dir=str(tmp_path))
    aid = call(server, "draft_start", rule_path=CERTUTIL)["assessment_id"]
    assert "error" in call(server, "draft_explore", assessment_id=aid, target="defender",
                           query="DeviceProcessEvents | join (DeviceInfo) on DeviceId", purpose="x")
    ok = call(server, "draft_explore", assessment_id=aid, target="defender",
              query="DeviceProcessEvents | summarize n = count() by AccountName", purpose="who")
    q = ok["run_these"][0]["query"]
    assert "ago(7d)" in q and q.endswith("take 50")


def test_finalize_refuses_while_queries_pending(make_profile, tmp_path):
    server = ms.build_server(make_profile(), cards_dir=str(tmp_path))
    aid = call(server, "draft_start", rule_path=CERTUTIL)["assessment_id"]
    out = call(server, "draft_finalize", assessment_id=aid, findings=[], summary="s", ads=ADS)
    assert "still waiting" in out["error"]


def test_mixed_connected_and_relay(make_profile, tmp_path, monkeypatch):
    connected = FakeTarget(hits=0)
    monkeypatch.setattr(ms, "make_adapter", lambda t: connected if t.connection == "direct" else None)
    server = ms.build_server(make_profile(elastic_conn="direct", defender_conn="relay"), cards_dir=str(tmp_path))
    start = call(server, "draft_start", rule_path=CERTUTIL)
    aid = start["assessment_id"]
    e, d = start["targets"]["elastic"], start["targets"]["defender"]
    assert e["mode"] == "executed by DRAFT" and "results" in e and "run_these" not in e
    assert d["mode"] == "relay" and d["run_these"]

    siems = {"defender": FakeTarget(hits=20)}
    relay_all(server, aid, d, siems)
    call(server, "draft_backtest", assessment_id=aid, target="elastic")
    relay_all(server, aid, call(server, "draft_backtest", assessment_id=aid, target="defender"), siems)
    fin = call(server, "draft_finalize", assessment_id=aid,
               findings=[{"target": "elastic", **FINDING}, {"target": "defender", **FINDING}], summary="s", ads=ADS)
    assert fin["verdicts"] == {"elastic": "READY", "defender": "READY"}
    assert "Queries executed by DRAFT" in fin["card"] and "Relay mode" in fin["card"]


def test_server_lists_read_only_tools(make_profile):
    server = ms.build_server(make_profile())
    tools = asyncio.run(server.list_tools())
    names = {t.name for t in tools}
    assert {"draft_start", "draft_submit", "draft_finalize", "draft_propose_mapping", "draft_framework"} <= names
    assert all(t.annotations and t.annotations.read_only_hint for t in tools)


def test_parses_elastic_mcp_output_and_mappings():
    content = {"content": [{"type": "text", "text": "Results"},
                           {"type": "text", "text": '[{"hosts":46,"n":257,"user.name":"SYSTEM"}]'}]}
    t = ms.parse_result(content)
    assert t.records() == [{"hosts": 46, "n": 257, "user.name": "SYSTEM"}]
    assert ms.parse_result('Results\n[{"n": 1}]').records() == [{"n": 1}]
    mapping = 'Mappings for soclab-sysmon\n{"soclab-sysmon":{"mappings":{"properties":{"@timestamp":{"type":"date"},' \
              '"process":{"properties":{"executable":{"type":"keyword"},"command_line":{"type":"text",' \
              '"fields":{"keyword":{"type":"keyword"}}}}}}}}}'
    assert ms.parse_schema(mapping).columns == ["@timestamp", "process.command_line",
                                                "process.command_line.keyword", "process.executable"]
    with pytest.raises(ValueError, match="mapping"):
        ms.parse_schema({"content": [{"type": "text", "text": "Results"}, {"type": "text", "text": "[]"}]})


def test_relay_logsource_discovery_end_to_end(tmp_path):
    """An Okta rule on a target with no Okta mapping: discover, verify, map fields, backtest, all relayed."""
    from test_discovery import OKTA_RULE
    rule = tmp_path / "okta.yml"
    rule.write_text(OKTA_RULE)
    prof = tmp_path / "p.yaml"
    prof.write_text(yaml.safe_dump({"targets": [{"name": "elastic", "role": "siem", "platform": "elastic",
                                                 "fleet_source": "logs-*", "logsources": {}}]}))
    fake = FakeTarget(sources={"logs-okta.system-default": (480, 0)}, ls_events=480, ls_hosts=0, hits=2,
                      columns=["@timestamp", "okta.event_type", "event.dataset"])
    server = ms.build_server(str(prof), cards_dir=str(tmp_path / "cards"))
    start = call(server, "draft_start", rule_path=str(rule))
    aid, t = start["assessment_id"], start["targets"]["elastic"]
    assert t["status"] == "needs_logsource" and "draft_list_sources" in t["next"]

    relay_all(server, aid, call(server, "draft_list_sources", assessment_id=aid, target="elastic"), {"elastic": fake})
    out = relay_all(server, aid, call(server, "draft_propose_logsource", assessment_id=aid, target="elastic",
                                      index="logs-okta.system-default", filter="", reason="Okta System Log"),
                    {"elastic": fake})
    assert "translator step" in out["next"] and "eventType" in out["next"]   # schema + coverage ran on their own
    relay_all(server, aid, call(server, "draft_propose_mapping", assessment_id=aid, target="elastic",
                                source_field="eventType", target_field="okta.event_type", reason="r",
                                side_effect="none"), {"elastic": fake})
    out = relay_all(server, aid, call(server, "draft_backtest", assessment_id=aid, target="elastic"), {"elastic": fake})
    fin = call(server, "draft_finalize", assessment_id=aid, summary="s", ads=ADS,
               findings=[{"target": "elastic", **FINDING}])
    md = (tmp_path / "cards" / "okta.md").read_text()
    assert "Log source `okta/okta` → `logs-okta.system-default`" in md and "needs approval" in md
    assert "Original Sigma rule" in md and "FROM logs-okta.system-default" in md
    assert "no host field" in md and "per day" in md


def test_relay_empty_log_source_says_stop(make_profile, tmp_path):
    server = ms.build_server(make_profile(), cards_dir=str(tmp_path / "cards"))
    siems = {"elastic": FakeTarget(ls_events=0, ls_hosts=0), "defender": FakeTarget(hits=20, ls_hosts=990)}
    start = call(server, "draft_start", rule_path=CERTUTIL)
    aid = start["assessment_id"]
    for name in siems:
        relay_all(server, aid, start["targets"][name], siems)

    st = call(server, "draft_status", assessment_id=aid)["elastic"]
    assert st["next"].startswith("stop:") and st["coverage"]["fields_needing_translation"] == []
    assert st["verdict_so_far"] == "NOT READY"
    assert "no events" in call(server, "draft_backtest", assessment_id=aid, target="elastic")["error"]

    bt = call(server, "draft_backtest", assessment_id=aid, target="defender")
    relay_all(server, aid, bt, siems)
    fin = call(server, "draft_finalize", assessment_id=aid, findings=[{"target": "defender", **FINDING}],
               summary="s", ads=ADS)
    assert fin["verdicts"] == {"elastic": "NOT READY", "defender": "READY"}
