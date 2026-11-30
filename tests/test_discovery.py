"""Log-source discovery: the translator proposes where a rule's logsource lives; DRAFT verifies it on data."""

import json

from conftest import FakeTarget
from draft.config import Profile
from draft.session import TargetRun, translator_tools

OKTA_RULE = """
title: Okta MFA Reset or Deactivated
id: 50e068d7-1e6b-4054-87e5-0a592c40c7e0
logsource: {product: okta, service: okta}
detection:
  selection:
    eventType: [user.mfa.factor.deactivate, user.mfa.factor.reset_all]
  condition: selection
level: medium
"""


def okta_run(**fake):
    t = Profile.model_validate({"targets": [{
        "name": "elastic", "role": "siem", "platform": "elastic", "connection": "direct",
        "direct": {"url": "http://fake"}, "fleet_source": "logs-*",
        "logsources": {"windows/process_creation": {"index": "logs-windows-*"}}}]}).targets[0]
    adapter = FakeTarget(sources={"logs-okta.system-default": (480, 0), "logs-empty-default": (0, 0)},
                         columns=["@timestamp", "okta.event_type", "okta.actor.alternate_id", "event.dataset"],
                         hits=2, top=[["user.session.start", 400, 0], ["user.mfa.factor.deactivate", 2, 0]], **fake)
    return TargetRun(t, adapter, OKTA_RULE), t


def tools(r):
    return {t.tool_name: t for t in translator_tools(r)}


def test_unmapped_logsource_is_discoverable_not_a_dead_end():
    r, _ = okta_run()
    tr = r.do_translate()
    assert not tr.supported and tr.needs_logsource["key"] == "okta/okta"
    out = tools(r)["list_sources"]()
    assert "logs-okta.system-default" in out and "<untrusted_log_data>" in out


def test_proposal_is_verified_on_data_then_translated():
    r, shared = okta_run()
    r.do_translate()
    out = json.loads(tools(r)["propose_logsource"](index="logs-okta.system-default", filter="",
                                                    reason="Okta System Log integration index"))
    assert out["accepted"]["status"] == "verified" and out["accepted"]["verification"]["events"] == 480
    assert r.translation.supported and r.translation.source.name == "logs-okta.system-default"
    assert "eventType" in r.translation.fields            # no Okta pipeline: fields still need mapping
    assert "okta/okta" not in shared.logsources            # the shared profile is untouched
    out = json.loads(tools(r)["propose_mapping"](source_field="eventType", target_field="okta.event_type",
                                                 reason="Okta eventType", side_effect="none"))
    assert "okta.event_type" in r.translation.condition


def test_proposal_with_no_events_is_rejected():
    r, _ = okta_run()
    r.do_translate()
    out = json.loads(tools(r)["propose_logsource"](index="logs-empty-default", filter="", reason="guess"))
    assert "rejected" in out and not r.translation.supported


def test_proposal_outside_the_targets_indices_is_refused():
    r, _ = okta_run()
    r.do_translate()
    out = json.loads(tools(r)["propose_logsource"](index=".security-7", filter="", reason="x"))
    assert "error" in out
    out = json.loads(tools(r)["propose_logsource"](index="logs-okta.system-default",
                                                    filter='a == 1 | DROP b', reason="x"))
    assert "error" in out


def test_hostless_source_is_scored_without_host_coverage():
    r, _ = okta_run(ls_events=480, ls_hosts=0)
    r.do_translate()
    tools(r)["propose_logsource"](index="logs-okta.system-default", filter="", reason="Okta")
    tools(r)["propose_mapping"](source_field="eventType", target_field="okta.event_type", reason="r", side_effect="none")
    r.execute(r.plan_backtest("full"))
    assert r.hostless()
    s = r.scores()
    assert not any("hosts send" in x or "not found" in x for x in s.verdict_reasons + s.coverage_reasons)
    assert any("hits / day" in x for x in s.precision_reasons)
