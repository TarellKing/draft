"""`draft init` with scripted answers: it asks only which SIEM, how to reach it, the keys and the model."""

import os
import stat

from conftest import FakeTarget

from draft.adapters.mcp import McpAdapter, pick_query_tool, time_args_of
from draft.config import McpConfig, load_profile
from draft.init import Init, Prompter

ORDER = ["elastic", "defender_xdr", "splunk", "datadog"]  # menu order: stable first, then experimental, conversion-only


def pack(name):
    return str(ORDER.index(name) + 1)


class Script(Prompter):
    def __init__(self, answers):
        self.answers, self.out, self.asked = list(answers), [], []

    def say(self, msg=""):
        self.out.append(msg)

    def ask(self, q, default=""):
        self.asked.append(q)
        if not self.answers:
            raise AssertionError(f"unexpected question: {q}")
        v = self.answers.pop(0)
        return v if v != "" else default

    def secret(self, q):
        return self.ask(q)


def clean_env(monkeypatch):
    for v in ("DD_MCP_URL", "DD_API_KEY", "DD_APPLICATION_KEY", "ANTHROPIC_API_KEY", "ELASTIC_URL",
              "ELASTIC_API_KEY", "KIBANA_URL"):
        monkeypatch.delenv(v, raising=False)


def test_offline_datadog_writes_named_blank_keys(tmp_path, monkeypatch):
    clean_env(monkeypatch)
    io = Script(["work", "2",              # profile name; don't connect now
                 pack("datadog"), "1",     # Datadog, its MCP preset
                 "",                       # MCP URL: keep the default
                 "n", "1"])                # no more targets; anthropic
    out = Init(io, make_adapter=lambda t: (_ for _ in ()).throw(AssertionError("must not connect")),
               root=tmp_path).run()
    env = (tmp_path / ".env").read_text()
    for line in ("DD_MCP_URL=https://mcp.datadoghq.com/api/unstable/mcp-server/mcp", "DD_API_KEY=\n",
                 "DD_APPLICATION_KEY=\n", "ANTHROPIC_API_KEY=\n", "# Datadog API key  <- fill in"):
        assert line in env
    assert stat.S_IMODE(os.stat(tmp_path / ".env").st_mode) == 0o600
    assert not any("tool" in q.lower() or "log source" in q.lower() or "index" in q.lower() for q in io.asked)
    assert any("DD_API_KEY  (Datadog API key)" in m for m in io.out)

    # later: fill .env in by hand; the profile picks the keys up under those names
    (tmp_path / ".env").write_text(env.replace("DD_API_KEY=\n", "DD_API_KEY=abc\n"))
    t = load_profile(out).targets[0]
    assert t.mcp.headers["DD_API_KEY"] == "abc" and t.mcp.query_tool == "analyze_datadog_logs"
    assert t.logsources == {}


def test_live_elastic_direct_connects_and_checks(tmp_path, monkeypatch):
    clean_env(monkeypatch)
    io = Script(["lab", "1", pack("elastic"), "2",       # connect now; Elastic; its API directly
                 "http://es:9200", "sekrit",              # URL, key
                 "n", "1", "sk-ant"])                     # no more; anthropic + key
    out = Init(io, make_adapter=lambda t: FakeTarget(), root=tmp_path).run()
    assert any("✓ test query ran: 1000 hosts" in m for m in io.out)
    assert "sekrit" not in out.read_text() and "ELASTIC_API_KEY=sekrit" in (tmp_path / ".env").read_text()
    assert load_profile(out).targets[0].direct.api_key == "sekrit"


def test_live_failure_keeps_the_target_and_says_what_to_fix(tmp_path, monkeypatch):
    clean_env(monkeypatch)

    def refuse(t):
        raise ExceptionGroup("unhandled errors in a TaskGroup", [RuntimeError("401 Unauthorized")])
    io = Script(["x", "1", pack("splunk"), "1", "https://splunk:8089/mcp", "Authorization", "Bearer t", "n", "5"])
    out = Init(io, make_adapter=refuse, root=tmp_path).run()
    assert any("401 Unauthorized" in m and "check the keys" in m and "draft probe" in m for m in io.out)
    assert not any("TaskGroup" in m for m in io.out)
    m = load_profile(out).targets[0].mcp
    assert m.query_tool is None and m.headers == {"Authorization": "Bearer t"}  # DRAFT picks the tool on connect


def test_bare_draft_prints_help_and_points_to_init(capsys):
    from draft.cli import main
    assert main([]) == 0
    assert "draft init" in capsys.readouterr().out


# ------------------------------------------------------------- the MCP adapter picks the tool itself
TOOLS = [
    {"name": "delete_logs", "args": ["query"], "required": ["query"], "read_only": False, "destructive": True},
    {"name": "search_datadog_logs", "args": ["filter", "from", "to"], "required": [], "read_only": True,
     "destructive": False},
    {"name": "analyze_datadog_logs", "args": ["sql_query", "from", "to"], "required": ["sql_query"],
     "read_only": True, "destructive": False},
    {"name": "get_alerts", "args": ["limit"], "required": [], "read_only": True, "destructive": False},
]


def test_picks_the_read_only_query_tool_never_a_destructive_one():
    assert pick_query_tool(TOOLS) == ("analyze_datadog_logs", "sql_query")
    assert pick_query_tool([TOOLS[0], TOOLS[3]]) is None
    assert time_args_of(TOOLS[2]) == {"from": "{start}", "to": "{end}"}


def test_adapter_resolves_tool_argument_and_time_args():
    cfg = McpAdapter._resolve(McpConfig(url="http://x"), TOOLS)
    assert (cfg.query_tool, cfg.query_arg, cfg.extra_args) == ("analyze_datadog_logs", "sql_query",
                                                               {"from": "{start}", "to": "{end}"})
    pinned = McpAdapter._resolve(McpConfig(url="http://x", query_tool="analyze_datadog_logs", extra_args={}), TOOLS)
    assert pinned.extra_args == {}  # explicitly set: kept as is
    import pytest
    with pytest.raises(RuntimeError, match="has no tool"):
        McpAdapter._resolve(McpConfig(url="http://x", query_tool="nope"), TOOLS)
    with pytest.raises(RuntimeError, match="takes a query"):
        McpAdapter._resolve(McpConfig(url="http://x"), [TOOLS[3]])
