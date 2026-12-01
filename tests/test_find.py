"""The defender's path: point at a rule (a local file or a GitHub URL), get an assessment. No profile flag."""

import json

import httpx
import pytest
import yaml
from conftest import FakeTarget
from test_discovery import OKTA_PROFILE, OKTA_RULE

from draft.find import RuleNotFound, find_rule, raw_url

BLOB = "https://github.com/SigmaHQ/sigma/blob/master/rules/identity/okta/okta_mfa_reset_or_deactivated.yml"


def test_github_urls_become_raw_and_other_hosts_are_refused():
    assert raw_url(BLOB) == ("https://raw.githubusercontent.com/SigmaHQ/sigma/master/"
                             "rules/identity/okta/okta_mfa_reset_or_deactivated.yml")
    assert raw_url(BLOB + "?plain=1#L5").endswith(".yml")
    with pytest.raises(RuleNotFound, match="only GitHub"):
        raw_url("https://evil.example/rule.yml")


def test_url_is_fetched_into_draft_home(monkeypatch, draft_home):
    seen = []

    def get(url, **kw):
        seen.append(url)
        return httpx.Response(200, text=OKTA_RULE, request=httpx.Request("GET", url))
    monkeypatch.setattr(httpx, "get", get)
    path, src = find_rule(BLOB)
    assert src == BLOB and seen[0].startswith("https://raw.githubusercontent.com/")
    assert path == draft_home / "rules" / "okta_mfa_reset_or_deactivated.yml" and "Okta" in path.read_text()


def test_a_name_is_not_a_path():
    with pytest.raises(RuleNotFound, match="GitHub URL"):
        find_rule("okta mfa")


def test_defender_flow_from_a_sigma_checkout(cli, tmp_path, draft_home, monkeypatch):
    sigma = tmp_path / "sigma"
    rule = sigma / "rules/identity/okta/okta_mfa_reset_or_deactivated.yml"
    rule.parent.mkdir(parents=True)
    rule.write_text(OKTA_RULE)
    adapter = FakeTarget(sources={"logs-okta.system-default": (480, 0)}, columns=["@timestamp", "okta.event_type"],
                         hits=2, top=[["user.mfa.factor.deactivate", 2, 0]])
    draft = cli({"elastic": adapter}, OKTA_PROFILE)
    draft.profile.write_text(yaml.safe_dump(OKTA_PROFILE))
    monkeypatch.chdir(sigma)
    rel = "rules/identity/okta/okta_mfa_reset_or_deactivated.yml"
    assert "draft init" in draft("start", rel, ok=False)["error"]     # no profile remembered yet
    draft("config", "--profile", str(draft.profile))

    out = draft("start", rel)
    assert out["title"] == "Okta MFA Reset or Deactivated" and out["logsource"] == {"product": "okta", "service": "okta"}
    assert out["run"].startswith(str(draft_home / "runs")) and out["targets"][0]["status"] == "needs_translator"
    assert not (sigma / "runs").exists()                          # nothing written into the checkout

    draft("logsource", "logs-okta.system-default", "--reason", "Okta System Log")
    draft("map", "eventType", "okta.event_type", "--reason", "r", "--side-effect", "none")
    draft("translator-done", "--notes", "n")
    draft("backtest")
    draft("findings", "--level", "3", "--rationale", "r", "--notes", "n")
    from test_flow import NARRATIVE
    run = draft("status")["run"]
    with open(f"{run}/narrative.json", "w") as fh:
        json.dump(NARRATIVE, fh)
    assert draft("card")["card"] == str(draft_home / "cards" / "okta_mfa_reset_or_deactivated.md")
    assert not (sigma / "cards").exists()
