"""SIEM packs: schema, the template guard, the isolated converter, and a Splunk run end to end."""

import re

import pytest
from conftest import CERTUTIL, FakeTarget

import draft.platforms.isolated as iso
from draft.adapters.base import SiemAdapter, Table
from draft.config import Profile
from draft.guardrails import GuardrailViolation, TemplateGuard
from draft.platforms.pack import Isolated, PackPlatform, available_packs, load_pack
from draft.session import TargetRun
from draft.translate import Mapping, translate


def target(platform, **kw):
    base = {"name": platform, "role": "siem", "platform": platform, "connection": "direct",
            "direct": {"url": "http://fake"},
            "logsources": {"windows/process_creation": {"index": "wineventlog", "filter": "EventCode=1"}}}
    return Profile.model_validate({"targets": [{**base, **kw}]}).targets[0]


def test_every_shipped_pack_loads():
    assert {"elastic", "defender_xdr", "splunk", "datadog"} <= set(available_packs())
    for name in available_packs():
        p = load_pack(name)
        assert p.measurable() or p.status == "conversion-only", name


def test_unknown_platform_is_rejected_with_the_installed_packs():
    with pytest.raises(ValueError, match="installed"):
        target("qradar")


def test_conversion_only_pack_explains_itself():
    pl = PackPlatform(target("splunk"), load_pack("datadog"))
    with pytest.raises(ValueError, match="no counting queries yet"):
        pl.fleet_hosts()


# ------------------------------------------------------------- template guard
def test_template_guard_runs_only_rendered_queries_with_one_window():
    g = TemplateGuard(10, 100, "_time", now_filter="earliest=-{days}d latest=now", as_of_filter="")
    q = f"search index=x {TemplateGuard.MARKER} | stats count as hits"
    with pytest.raises(GuardrailViolation, match="templated"):
        g.check(q, window_days=7)
    g.allow(q)
    assert g.check(q, window_days=7) == "search index=x earliest=-7d latest=now | stats count as hits"
    two = q + " " + TemplateGuard.MARKER
    g.allow(two)
    with pytest.raises(GuardrailViolation, match="exactly one"):
        g.check(two, window_days=7)


def test_template_guard_pins_as_of_window():
    g = TemplateGuard(10, 100, "_time", as_of="2026-07-28T00:00:00Z",
                      now_filter="", as_of_filter="earliest={start_epoch} latest={end_epoch}")
    assert g.window(1) == "earliest=1785110400 latest=1785196800"


# ------------------------------------------------------------- isolated converter
def test_isolated_converter_protocol(monkeypatch):
    """Runs the isolated script with DRAFT's own interpreter (no download) on the Splunk backend."""
    monkeypatch.setattr(iso, "command", iso.current_python_command)
    pack = load_pack("splunk").model_copy(deep=True)
    pack.converter.isolated = Isolated(packages=["unused-in-test"])
    pl = PackPlatform(target("splunk"), pack)
    x = translate(open(CERTUTIL).read(), pl, proposed=[Mapping("Image", "process_path", "translator")])
    assert x.supported, x.unsupported_reason
    assert x.fields == ["process_path", "OriginalFileName", "CommandLine"]
    assert 'process_path="*\\\\certutil.exe"' in x.condition
    assert {g.selection: g.mode for g in x.field_groups} == {"selection_img": "any", "selection_cli": "all"}


# ------------------------------------------------------------- Splunk end to end
class FakeSplunk(SiemAdapter):
    """Answers DRAFT's SPL template shapes with canned aggregates."""

    def __init__(self, events=200_000, hits=120):
        self.events, self.hits, self.seen = events, hits, []

    def run(self, query, timeout_s, window=None):
        self.seen.append(query)
        if "as fleet_hosts" in query:
            return Table(["fleet_hosts"], [[500]])
        if "as events" in query and "f0_events" in query:
            n = len(re.findall(r"as f\d+_events", query))
            cols = ["events", "hosts"] + [c for i in range(n) for c in (f"f{i}_events", f"f{i}_hosts")]
            return Table(cols, [[self.events, 480] + [self.events, 480] * n])
        if "by value" in query or "as value" in query:
            return Table(["value", "hits", "hosts"], [["C:\\Tools\\updater.exe", 100, 3], ["cmd.exe", 20, 9]])
        if "as hits" in query:
            excluded = "NOT " in query
            return Table(["hits", "hosts", "users", "first_seen", "last_seen"],
                         [[20 if excluded else self.hits, 12, 4, 1785110400, 1785196800]])
        if "| head 1" in query:
            return Table(["_time", "host", "user", "Image", "OriginalFileName", "CommandLine",
                          "ParentImage"], [])
        return Table(["n"], [[1]])


def test_splunk_pack_runs_the_whole_measurement():
    r = TargetRun(target("splunk"), FakeSplunk(), open(CERTUTIL).read())
    assert r.do_probe()["tier"] == 1
    r.do_translate()
    cov = r.measure_coverage()
    assert cov["logsource_events"] == 200_000 and cov["fields_needing_translation"] == []
    bt = r.execute(r.plan_backtest("full"))
    assert bt["hits"] == 120 and bt["hits_per_1k_hosts_per_day"] == round(120 / 500 * 1000 / 7, 2)
    r.execute(r.plan_top("ParentImage"))
    t = r.execute(r.plan_tuning("ParentImage", ["C:\\Tools\\updater.exe"], "updater", "attacker could abuse it"))
    assert t["hits_after"] == 20
    assert all("earliest=-" in q for q in r.adapter.seen)  # every query carried the forced window
    with pytest.raises(GuardrailViolation):
        r.plan_explore("search index=* | delete", "nope")


def test_existing_fake_still_drives_elastic_pack():
    t = Profile.model_validate({"targets": [{"name": "e", "role": "siem", "platform": "elastic",
                                             "connection": "direct", "direct": {"url": "http://x"},
                                             "logsources": {"windows/process_creation": {"index": "logs-*"}}}]}).targets[0]
    r = TargetRun(t, FakeTarget(), open(CERTUTIL).read())
    r.do_translate()
    assert r.measure_coverage()["logsource_events"] == 500_000
