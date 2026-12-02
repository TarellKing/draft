"""End-to-end: a defender in a Sigma checkout types `/draft certutil remote download`; Claude Code finds the rule
and assesses it against two fake SIEMs over MCP. DRAFT is added the way the README says: the plugin from this
repo's marketplace (in an isolated Claude Code config), and the `draft` command on PATH.

Needs the `claude` CLI, logged in. Uses your Claude Code account (one assessment, a few minutes).

    uv run python evals/agent_e2e/run.py [--keep]

Checks: every target finished, a card was rendered, no `draft` command was refused by the guard,
and the recommendation is the one the fake data implies (defender: 99% host coverage).
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
RULE = ROOT / "rules/windows/process_creation/certutil_remote_download.yml"
PROMPT = ("/draft certutil remote download\n\n"
          "This is a non-interactive test run: at the mapping approval gate, treat the operator as having approved "
          "and continue.")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true", help="keep the project directory")
    a = ap.parse_args()
    proj = Path(tempfile.mkdtemp(prefix="draft-agent-e2e-"))
    sigma = proj / "rules/windows/process_creation"          # laid out like a SigmaHQ checkout
    sigma.mkdir(parents=True)
    shutil.copy(RULE, sigma)
    (proj / "deprecated").mkdir()
    shutil.copy(RULE, proj / "deprecated")                   # the agent should prefer the live copy
    setup = proj.parent / f"{proj.name}-setup"                # the profile lives with DRAFT, not in the checkout
    setup.mkdir()
    py, srv = sys.executable, str(HERE / "fake_siem_mcp.py")
    profile = {"targets": [
        {"name": "elastic", "role": "siem", "platform": "elastic",
         "mcp": {"transport": "stdio", "command": py, "args": [srv, "esql"]},
         "logsources": {"windows/process_creation": {"index": "logs-*", "filter": 'event.code == "1"'}}},
        {"name": "defender", "role": "edr", "platform": "defender_xdr",
         "mcp": {"transport": "stdio", "command": py, "args": [srv, "kql"]}}]}
    (setup / "lab.local.yaml").write_text(json.dumps(profile))
    draft_home = setup / "draft-home"
    env = {**os.environ, "PATH": f"{Path(py).parent}{os.pathsep}{os.environ['PATH']}",
           "DRAFT_HOOK_LOG": str(setup / "hooks.log"), "DRAFT_HOME": str(draft_home)}
    subprocess.run([py, "-m", "draft.cli", "config", "--profile", str(setup / "lab.local.yaml")], env=env,
                   check=True, stdout=subprocess.DEVNULL)
    subprocess.run(["git", "init", "-q"], cwd=proj, check=True)
    env["CLAUDE_CONFIG_DIR"] = str(setup / "claude-config")
    for cmd in (["marketplace", "add", str(ROOT)], ["install", "draft@draft"]):
        subprocess.run(["claude", "plugin", *cmd], env=env, check=True, stdout=subprocess.DEVNULL)
    out = subprocess.run(["claude", "-p", PROMPT, "--permission-mode", "acceptEdits",
                          "--allowedTools", "Bash(draft:*)", "Agent", "Read", "Write"],
                         cwd=proj, env=env, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=1800)
    print(out.stdout)

    log = setup / "hooks.log"
    hooks = [json.loads(x) for x in log.read_text().splitlines()] if log.exists() else []
    refused = [h for h in hooks if h["hook"] == "guard" and h["decision"]]
    card = draft_home / "cards/certutil_remote_download.json"
    runs = list((draft_home / "runs").glob("*/run.json"))
    checks = {
        "card rendered": card.exists(),
        "found the live rule by name": bool(runs) and "/rules/" in json.loads(runs[0].read_text())["rule_path"],
        "nothing written into the checkout": not (proj / "runs").exists() and not (proj / "cards").exists(),
        # plugin subagents arrive as "draft:draft-analyst"
        "guard saw subagents": {(h["agent_type"] or "").rsplit(":", 1)[-1] for h in hooks}
                               >= {"draft-translator", "draft-analyst"},
        "no command refused": not refused,
    }
    if card.exists():
        c = json.loads(card.read_text())
        checks["every target assessed"] = all(t["status"] == "assessed" for t in c["targets"])
        checks["recommends defender"] = c["deployment"]["recommended"] == ["defender"]
    for k, v in checks.items():
        print(f"{'PASS' if v else 'FAIL'}  {k}")
    for h in refused:
        print("  refused:", h["agent_type"], h["input"])
    print(f"project: {proj}  setup: {setup}" if a.keep else "", end="")
    if not a.keep:
        shutil.rmtree(proj, ignore_errors=True)
        shutil.rmtree(setup, ignore_errors=True)
    return 0 if all(checks.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
