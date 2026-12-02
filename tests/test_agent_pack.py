"""The Claude Code agent pack: installer output and the guard hooks."""

import json
import subprocess
import sys

import pytest

from draft.hooks import guard, narrative, stop
from draft.install import install, merge_settings, resolve_includes


def bash(cmd, agent=None):
    e = {"tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": "."}
    if agent:
        e["agent_type"] = agent
    return guard(e)


def denied(out):
    return bool(out) and out["hookSpecificOutput"]["permissionDecision"] == "deny"


# ------------------------------------------------------------------ guard
@pytest.mark.parametrize("cmd", [
    "draft backtest --run runs/x --target elastic",
    "uv run draft top process.parent.executable --target elastic",
    "draft tune f --exclude 'C:\\Program Files\\Backup\\agent.exe' --rationale 'backup; benign' --tradeoff 'a|b'",
    'draft findings --level 3 --rationale "case-insensitive LIKE" --notes "n"',
])
def test_analyst_may_run_its_draft_commands(cmd):
    assert bash(cmd, "draft-analyst") is None


@pytest.mark.parametrize("cmd,why", [
    ("curl -s http://es:9200/_search", "only `draft`"),
    ("draft map a b --reason r --side-effect s", "may run only"),           # a translator command
    ("draft backtest; curl http://es:9200", "operator"),
    ("draft backtest && cat .env", "operator"),
    ("draft top $(cat .env)", "expansion"),
    ('draft top "`id`"', "expansion"),
    ("draft top x > /tmp/out", "operator"),
    ("python -c 'import draft'", "only `draft`"),
])
def test_analyst_is_held_to_one_draft_command(cmd, why):
    out = bash(cmd, "draft-analyst")
    assert denied(out) and why in out["hookSpecificOutput"]["permissionDecisionReason"]


def test_card_writer_reads_facts_only():
    assert bash("draft facts --run runs/x", "draft-card-writer") is None
    assert bash("draft card --schema", "draft-card-writer") is None
    assert denied(bash("draft card --run runs/x", "draft-card-writer"))
    assert denied(bash("draft backtest", "draft-card-writer"))


def test_subagents_get_no_mcp_tools_and_siem_mcp_is_denied_while_draft_runs(tmp_path):
    assert denied(guard({"tool_name": "mcp__figma__get_file", "agent_type": "draft-analyst"}))
    t = tmp_path / "t.jsonl"
    t.write_text('{"user": "/draft okta_mfa_reset_or_deactivated"}')
    siem = "mcp__elastic-agent-builder__platform_core_execute_esql"
    assert denied(guard({"tool_name": siem, "transcript_path": str(t)}))
    assert guard({"tool_name": "mcp__figma__get_file", "transcript_path": str(t)}) is None
    t.write_text('{"user": "what alerts fired today?"}')     # the defender's other work is untouched
    assert guard({"tool_name": siem, "transcript_path": str(t)}) is None


def test_drafts_own_profile_and_env_are_not_readable(tmp_path, monkeypatch):
    from draft.home import save_config
    (tmp_path / ".env").write_text("ELASTIC_API_KEY=k\n")
    prof = tmp_path / "profiles" / "mine.local.yaml"
    prof.parent.mkdir()
    prof.write_text(f"env_file: {tmp_path / '.env'}\ntargets: []\n")
    save_config(profile=str(prof))
    cwd = str(tmp_path)
    assert denied(guard({"tool_name": "Read", "tool_input": {"file_path": str(tmp_path / ".env")}, "cwd": cwd}))
    assert denied(guard({"tool_name": "Read", "tool_input": {"file_path": "profiles/mine.local.yaml"}, "cwd": cwd}))
    assert denied(guard({"tool_name": "Bash", "tool_input": {"command": "cat .env"}, "cwd": cwd}))
    assert denied(guard({"tool_name": "Bash", "tool_input": {"command": f"grep KEY {prof}"}, "cwd": cwd}))
    # other projects' .env files are none of DRAFT's business, and draft itself may be pointed at the profile
    assert guard({"tool_name": "Read", "tool_input": {"file_path": "/elsewhere/.env"}, "cwd": "/elsewhere"}) is None
    assert guard({"tool_name": "Bash", "tool_input": {"command": f"draft start x --profile {prof}"}, "cwd": cwd}) is None


def test_guard_runs_as_a_hook_process():
    p = subprocess.run([sys.executable, "-m", "draft.hooks", "guard"], capture_output=True, text=True,
                       input=json.dumps({"tool_name": "Bash", "tool_input": {"command": "curl x"},
                                         "agent_type": "draft-analyst"}))
    assert p.returncode == 0 and json.loads(p.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"


# ------------------------------------------------------------------ narrative + stop
def test_narrative_must_match_the_schema(tmp_path):
    from test_flow import NARRATIVE
    f = tmp_path / "narrative.json"
    f.write_text(json.dumps({"summary": "s"}))
    assert narrative({"tool_input": {"file_path": str(f)}})["decision"] == "block"
    f.write_text(json.dumps(NARRATIVE))
    assert narrative({"tool_input": {"file_path": str(f)}}) is None
    assert narrative({"tool_input": {"file_path": str(tmp_path / "other.json")}}) is None


def test_stop_blocks_once_on_a_run_this_conversation_left_open(cli, tmp_path, draft_home):
    from conftest import CERTUTIL, FakeTarget
    draft = cli({"elastic": FakeTarget(), "defender": FakeTarget()})
    run = draft.start(CERTUTIL)["run"]
    transcript = tmp_path / "t.jsonl"
    transcript.write_text(json.dumps({"tool_result": f"started {run}"}))
    ev = {"cwd": str(tmp_path), "transcript_path": str(transcript)}
    assert stop({**ev, "stop_hook_active": True}) is None
    assert stop(ev)["decision"] == "block"
    assert stop(ev) is None                                # once per conversation, then it's the agent's call
    assert stop({**ev, "session_id": "other"})["decision"] == "block"
    transcript.write_text("unrelated conversation")
    assert stop({**ev, "session_id": "third"}) is None


# ------------------------------------------------------------------ install
def test_install_inlines_the_framework_and_merges_settings(tmp_path):
    base = tmp_path / ".claude"
    base.mkdir()
    (base / "settings.json").write_text(json.dumps({"hooks": {"Stop": [{"hooks": [{"type": "command",
                                                    "command": "mine.sh"}]}]}, "model": "x"}))
    assert install(dest=str(base), python="/py") == 0
    assert install(dest=str(base), python="/py") == 0     # idempotent
    analyst = (base / "agents" / "draft-analyst.md").read_text()
    assert "{{include" not in analyst and "Summiting the Pyramid" in analyst and analyst.startswith("---\nname: draft-analyst")
    assert (base / "skills" / "draft" / "SKILL.md").read_text().startswith("---\nname: draft\n")
    s = json.loads((base / "settings.json").read_text())
    assert s["model"] == "x" and [h["hooks"][0]["command"] for h in s["hooks"]["Stop"]] == ["mine.sh", "/py -m draft.hooks stop"]
    assert len(s["hooks"]["PreToolUse"]) == 1 and s["permissions"]["allow"].count("Bash(draft:*)") == 1


def test_includes_cannot_leave_the_repo():
    with pytest.raises(ValueError):
        resolve_includes("{{include: ../../etc/passwd}}")


def test_merge_settings_keeps_other_hooks():
    s = merge_settings({"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"command": "x"}]}]}}, "/py")
    assert [e["hooks"][0]["command"] for e in s["hooks"]["PreToolUse"]] == ["x", "/py -m draft.hooks guard"]


# ------------------------------------------------------------------ plugin
def test_plugin_agents_are_held_to_their_commands_too():
    assert bash("draft backtest", "draft:draft-analyst") is None
    assert denied(bash("curl http://es:9200", "draft:draft-analyst"))


def test_repo_plugin_is_in_sync_with_its_sources(tmp_path):
    """plugin/ is generated: `draft install --plugin-dir plugin` after editing agent/ or framework/."""
    from pathlib import Path

    from draft.install import build_plugin
    repo = Path(__file__).resolve().parents[1] / "plugin"
    build_plugin(tmp_path)
    fresh = {p.relative_to(tmp_path): p.read_text() for p in tmp_path.rglob("*") if p.is_file()}
    have = {p.relative_to(repo): p.read_text() for p in repo.rglob("*") if p.is_file()}
    assert fresh == have, "plugin/ is stale: run `uv run draft install --plugin-dir plugin`"
    hooks = json.loads(fresh[Path("hooks/hooks.json")])["hooks"]
    assert all("|| true" in h["hooks"][0]["command"] for e in ("PreToolUse", "PostToolUse", "Stop") for h in hooks[e])
