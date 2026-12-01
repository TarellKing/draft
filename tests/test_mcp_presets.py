"""MCP presets fill a target's MCP connection; tools that take the time range get DRAFT's window."""

import json

import pytest
import yaml

from draft.adapters.mcp import McpAdapter
from draft.config import McpConfig, load_profile, mcp_presets


def test_preset_fills_connection_and_explicit_settings_win(tmp_path, monkeypatch):
    monkeypatch.setenv("KIBANA_URL", "https://kb.example")
    monkeypatch.setenv("ELASTIC_API_KEY", "k")
    p = tmp_path / "p.yaml"
    p.write_text(yaml.safe_dump({"targets": [{"name": "e", "role": "siem", "platform": "elastic",
                                              "mcp": {"preset": "agent_builder", "query_arg": "esql"}}]}))
    m = load_profile(p).targets[0].mcp
    assert m.url == "https://kb.example/api/agent_builder/mcp" and m.headers == {"Authorization": "ApiKey k"}
    assert m.query_tool == "platform.core.execute_esql" and m.query_arg == "esql"


def test_unknown_preset_lists_the_available_ones(tmp_path):
    p = tmp_path / "p.yaml"
    p.write_text(yaml.safe_dump({"targets": [{"name": "e", "role": "siem", "platform": "elastic",
                                              "mcp": {"preset": "nope"}}]}))
    with pytest.raises(ValueError, match="agent_builder"):
        load_profile(p)
    assert "agent_builder" in mcp_presets("elastic")


class FakeClient:
    def __init__(self):
        self.calls = []

    def call(self, make_coro, timeout_s):
        from types import SimpleNamespace as NS

        class Session:
            def call_tool(_, name, arguments, read_timeout_seconds=None):
                self.calls.append(arguments)
                return NS(is_error=False, structured_content=None,
                          content=[NS(text=json.dumps({"columns": ["n"], "values": [[1]]}))])
        return make_coro(Session())


def adapter(extra):
    a = object.__new__(McpAdapter)  # skip connecting; the client is faked
    a.cfg = McpConfig(url="http://x", query_tool="analyze", query_arg="sql", extra_args=extra)
    a.client = FakeClient()
    return a


def test_time_range_arguments_are_filled_from_the_window():
    a = adapter({"from": "{start}", "to": "{end}", "limit": 10})
    assert a.wants_window
    a.run("SELECT 1", 5, window={"start": "2026-07-21T00:00:00Z", "end": "2026-07-28T00:00:00Z", "days": 7,
                                  "start_epoch": 0, "end_epoch": 1})
    assert a.client.calls == [{"from": "2026-07-21T00:00:00Z", "to": "2026-07-28T00:00:00Z", "limit": 10,
                               "sql": "SELECT 1"}]
    assert not adapter({"limit": 10}).wants_window


def test_session_passes_the_queries_window_to_tools_that_want_it():
    from conftest import CERTUTIL, FakeTarget
    from draft.config import Profile
    from draft.session import TargetRun

    class Windowed(FakeTarget):
        wants_window = True

        def run(self, query, timeout_s, window=None):
            self.windows = getattr(self, "windows", []) + [window]
            return super().run(query, timeout_s)

    t = Profile.model_validate({"targets": [{"name": "e", "role": "siem", "platform": "elastic",
                                             "connection": "direct", "direct": {"url": "http://x"},
                                             "as_of": "2026-07-28T00:00:00Z"}]}).targets[0]
    r = TargetRun(t, Windowed(), open(CERTUTIL).read())
    r.do_probe()
    assert r.adapter.windows == [{"start": "2026-07-27T00:00:00Z", "end": "2026-07-28T00:00:00Z", "days": 1,
                                  "start_epoch": 1785110400, "end_epoch": 1785196800}]


def test_tabular_results_returned_as_json_text_are_decoded():
    from draft.adapters.base import parse_tabular
    t = parse_tabular({"result": json.dumps({"columns": ["hits"], "values": [[3]]})})
    assert t.records() == [{"hits": 3}]
    with pytest.raises(ValueError, match="text, not a table"):
        parse_tabular({"result": "Found 3 matching logs"})
