"""Log-source discovery: the translator proposes where a rule's logsource lives; DRAFT verifies it on data."""

from conftest import FakeTarget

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


OKTA_PROFILE = {"targets": [{
    "name": "elastic", "role": "siem", "platform": "elastic", "connection": "direct",
    "direct": {"url": "http://fake"}, "fleet_source": "logs-*",
    "logsources": {"windows/process_creation": {"index": "logs-windows-*"}}}]}


def okta(cli, tmp_path, **fake):
    adapter = FakeTarget(sources={"logs-okta.system-default": (480, 0), "logs-empty-default": (0, 0)},
                         columns=["@timestamp", "okta.event_type", "okta.actor.alternate_id", "event.dataset"],
                         hits=2, top=[["user.session.start", 400, 0], ["user.mfa.factor.deactivate", 2, 0]], **fake)
    draft = cli({"elastic": adapter}, OKTA_PROFILE)
    (tmp_path / "okta.yml").write_text(OKTA_RULE)
    return draft, draft.start(str(tmp_path / "okta.yml"))["targets"][0]


def test_unmapped_logsource_is_discoverable_not_a_dead_end(cli, tmp_path):
    draft, t = okta(cli, tmp_path)
    assert t["status"] == "needs_translator" and "okta/okta" in t["reason"] and "draft sources" in t["next"]
    out = draft("sources")
    assert "logs-okta.system-default" in out and "<untrusted_log_data>" in out


def test_proposal_is_verified_on_data_then_translated(cli, tmp_path):
    draft, _ = okta(cli, tmp_path)
    out = draft("logsource", "logs-okta.system-default", "--reason", "Okta System Log integration index")
    assert out["accepted"]["status"] == "verified" and out["accepted"]["verification"]["events"] == 480
    tr = draft("show")["translation"]
    assert tr["supported"] and tr["source"] == "logs-okta.system-default"
    assert "eventType" in tr["fields"]                     # no Okta pipeline: fields still need mapping
    assert "okta/okta" not in (draft.profile.read_text())  # the shared profile is untouched
    out = draft("map", "eventType", "okta.event_type", "--reason", "Okta eventType", "--side-effect", "none")
    assert "okta.event_type" in out["translation"]["condition"]
    # the verified source survives into later commands (recomputed translation, same source)
    assert draft("translator-done", "--notes", "mapped")["status"] == "needs_analyst"
    assert draft("show")["translation"]["source"] == "logs-okta.system-default"


def test_proposal_with_no_events_is_rejected(cli, tmp_path):
    draft, _ = okta(cli, tmp_path)
    out = draft("logsource", "logs-empty-default", "--reason", "guess")
    assert "rejected" in out and not draft("show")["translation"]["supported"]


def test_proposal_outside_the_targets_indices_is_refused(cli, tmp_path):
    draft, _ = okta(cli, tmp_path)
    assert "error" in draft("logsource", ".security-7", "--reason", "x", ok=False)
    assert "error" in draft("logsource", "logs-okta.system-default", "--filter", "a == 1 | DROP b",
                            "--reason", "x", ok=False)


def test_hostless_source_is_scored_without_host_coverage(cli, tmp_path):
    draft, _ = okta(cli, tmp_path, ls_events=480, ls_hosts=0)
    draft("logsource", "logs-okta.system-default", "--reason", "Okta")
    draft("map", "eventType", "okta.event_type", "--reason", "r", "--side-effect", "none")
    draft("translator-done", "--notes", "n")
    draft("backtest")
    out = draft("findings", "--level", "3", "--rationale", "r", "--notes", "n")
    assert not any("hosts send" in x or "not found" in x for x in out["reasons"])
    rec = draft("recommend")
    assert rec["targets"][0]["status"] == "assessed"
