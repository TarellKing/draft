"""`draft init` with scripted answers and a fake SIEM: what it asks, checks and writes."""

import os
import stat

import pytest
from conftest import FakeTarget

from draft.config import load_profile
from draft.init import Init, Prompter, suggest_query_tool, suggest_time_args


class Script(Prompter):
    def __init__(self, answers):
        self.answers, self.out = list(answers), []

    def say(self, msg=""):
        self.out.append(msg)

    def ask(self, q, default=""):
        if not self.answers:
            raise AssertionError(f"unexpected question: {q}")
        v = self.answers.pop(0)
        return v if v != "" else default

    secret = lambda self, q: self.ask(q)  # noqa: E731


def choice(name, options):
    order = ["elastic", "defender_xdr", "splunk", "datadog"]  # stable first, then experimental, conversion-only
    return str(order.index(name) + 1)


def test_elastic_direct_end_to_end(tmp_path, monkeypatch):
    for v in ("ELASTIC_URL", "ELASTIC_API_KEY", "ANTHROPIC_API_KEY"):
        monkeypatch.delenv(v, raising=False)
    fake = FakeTarget(sources={"logs-sysmon-*": (900_000, 50)})
    io = Script([
        "lab", "1",                            # profile name, connect now
        choice("elastic", "packs"), "", "",    # pack, target name (default), role (default siem)
        "2",                                   # connection: 1 preset, 2 another MCP, 3 direct -> pick direct
    ])
    io.answers = io.answers[:-1] + ["3", "http://es:9200", "sekrit-es",   # direct: url, api key
              "logs-sysmon-*", 'event.code == "1"',                     # windows/process_creation
              *[""] * 7,                                                # skip the other log sources
              "n",                                                      # no more targets
              "1", "", "sk-ant-test"]                                   # anthropic, default model, key
    out = Init(io, make_adapter=lambda t: fake, root=tmp_path).run()

    text = out.read_text()
    assert "sekrit-es" not in text and "sk-ant-test" not in text            # no secrets in the profile
    env = tmp_path / ".env"
    assert "ELASTIC_API_KEY=sekrit-es" in env.read_text()
    assert stat.S_IMODE(os.stat(env).st_mode) == 0o600
    p = load_profile(out)
    t = p.targets[0]
    assert t.connection == "direct" and t.direct.api_key == "sekrit-es"
    assert t.logsources["windows/process_creation"].index == "logs-sysmon-*"
    assert p.model.api_key == "sk-ant-test"
    assert any("✓ connected" in m for m in io.out) and any("logs-sysmon-* (900000)" in m for m in io.out)


def test_empty_log_source_is_flagged_and_dropped(tmp_path):
    fake = FakeTarget(sources={"empty-*": (0, 0)})
    io = Script(["x", "1", choice("elastic", "packs"), "", "", "3", "http://es", "k",
                 "empty-*", "", "n",     # no events -> don't keep it
                 *[""] * 7, "n", "5", ""])  # skip others, no more targets, ollama, default model
    out = Init(io, make_adapter=lambda t: fake, root=tmp_path).run()
    assert any("no events" in m for m in io.out)
    assert load_profile(out).targets[0].logsources == {}


def test_custom_mcp_finds_the_query_tool_and_time_args(tmp_path):
    tools = [{"name": "search_datadog_logs", "args": ["filter", "from", "to"], "required": ["filter"]},
             {"name": "analyze_datadog_logs", "args": ["sql_query", "from", "to"], "required": ["sql_query"]}]
    io = Script(["dd", "1", choice("datadog", "packs"), "", "",
                 "", "", "https://mcp.example", "y", "DD-API-KEY", "ddkey", "n",  # custom MCP over HTTP, one header
                 "", "", "y",          # suggested tool, suggested arg, let DRAFT fill time args
                 "source:sysmon", "@EventID:1", *[""] * 7, "n", "5", ""])
    out = Init(io, list_tools=lambda cfg: tools, root=tmp_path).run()
    m = load_profile(out).targets[0].mcp
    assert (m.query_tool, m.query_arg) == ("analyze_datadog_logs", "sql_query")
    assert m.extra_args == {"from": "{start}", "to": "{end}"}
    assert m.headers == {"DD-API-KEY": "ddkey"}


def test_mcp_without_a_query_tool_is_refused(tmp_path):
    tools = [{"name": "get_alerts", "args": ["limit"], "required": []}]
    io = Script(["x", "1", choice("datadog", "packs"), "", "", "", "", "https://mcp.example", "n", "n", "n", "n"])
    with pytest.raises(SystemExit, match="no SIEM/EDR"):
        Init(io, list_tools=lambda cfg: tools, root=tmp_path).run()
    assert any("none of its tools takes a query" in m for m in io.out)


def test_suggestions():
    assert suggest_query_tool([{"name": "a", "args": ["q2"], "required": []}]) is None
    assert suggest_query_tool([{"name": "esql", "args": ["query"], "required": ["query"]}]) == ("esql", "query")
    assert suggest_time_args({"args": ["query", "start_time", "end_time", "limit"]}) == \
        {"start_time": "{start}", "end_time": "{end}"}


def test_bare_draft_prints_help_and_points_to_init(capsys):
    from draft.cli import main
    assert main([]) == 0
    assert "draft init" in capsys.readouterr().out


def test_connection_failure_shows_the_cause_and_offers_a_retry(tmp_path):
    calls = []

    def flaky(cfg):
        calls.append(cfg.url)
        if len(calls) == 1:
            raise ExceptionGroup("unhandled errors in a TaskGroup", [RuntimeError("401 Unauthorized")])
        return [{"name": "run_query", "args": ["query"], "required": ["query"]}]

    io = Script(["x", "1", choice("datadog", "packs"), "", "", "", "", "https://bad.example", "n",
                 "y", "", "n", "https://good.example", "n",   # retry: don't reuse the old URL, enter a new one
                 "", "", *[""] * 8, "n", "5", ""])
    out = Init(io, list_tools=flaky, root=tmp_path).run()
    assert any("401 Unauthorized" in m and "auth header" in m for m in io.out)
    assert not any("TaskGroup" in m for m in io.out)
    assert load_profile(out).targets[0].mcp.query_tool == "run_query"


def test_offline_writes_config_with_blank_keys_to_fill_in(tmp_path, monkeypatch):
    for v in ("DATADOG_MCP_URL", "ANTHROPIC_API_KEY"):
        monkeypatch.delenv(v, raising=False)
    def no_network(*a, **k):
        raise AssertionError("offline setup must not connect")
    io = Script(["work", "2",                                  # profile name, offline
                 choice("datadog", "packs"), "", "", "", "",    # pack, name, role, another MCP, HTTP
                 "",                                            # URL left blank
                 "n",                                           # no auth headers (the default)
                 "analyze_datadog_logs", "", "from,to",         # tool, query arg (default), time args
                 "source:sysmon", "@EventID:1", *[""] * 7,
                 "n", "1", ""])                                 # no more targets, anthropic, default model
    out = Init(io, list_tools=no_network, make_adapter=no_network, root=tmp_path).run()
    env = (tmp_path / ".env").read_text()
    assert "DATADOG_MCP_URL=\n" in env and "ANTHROPIC_API_KEY=\n" in env and "<- fill in" in env
    m = load_profile(out).targets[0].mcp
    assert (m.query_tool, m.query_arg, m.headers) == ("analyze_datadog_logs", "query", {})
    assert m.extra_args == {"from": "{start}", "to": "{end}"}
    assert any("Fill in these blank values" in x and "DATADOG_MCP_URL" in x for x in io.out)

    # later: the user fills .env in by hand and the profile picks it up
    (tmp_path / ".env").write_text(env.replace("DATADOG_MCP_URL=", "DATADOG_MCP_URL=https://mcp.example"))
    assert load_profile(out).targets[0].mcp.url == "https://mcp.example"
