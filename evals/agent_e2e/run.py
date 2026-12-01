"""End-to-end: Claude Code runs /draft-assess against two fake SIEMs over MCP, through the installed agent pack.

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
PROMPT = ("/draft-assess rules/certutil_remote_download.yml profiles/lab.local.yaml\n\n"
          "This is a non-interactive test run: at the mapping approval gate, treat the operator as having approved "
          "and continue.")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true", help="keep the project directory")
    a = ap.parse_args()
    proj = Path(tempfile.mkdtemp(prefix="draft-agent-e2e-"))
    (proj / "rules").mkdir()
    (proj / "profiles").mkdir()
    shutil.copy(RULE, proj / "rules")
    py, srv = sys.executable, str(HERE / "fake_siem_mcp.py")
    profile = {"targets": [
        {"name": "elastic", "role": "siem", "platform": "elastic",
         "mcp": {"transport": "stdio", "command": py, "args": [srv, "esql"]},
         "logsources": {"windows/process_creation": {"index": "logs-*", "filter": 'event.code == "1"'}}},
        {"name": "defender", "role": "edr", "platform": "defender_xdr",
         "mcp": {"transport": "stdio", "command": py, "args": [srv, "kql"]}}]}
    (proj / "profiles/lab.local.yaml").write_text(json.dumps(profile))
    env = {**os.environ, "PATH": f"{Path(py).parent}{os.pathsep}{os.environ['PATH']}",
           "DRAFT_HOOK_LOG": str(proj / "hooks.log")}
    subprocess.run(["git", "init", "-q"], cwd=proj, check=True)
    subprocess.run([py, "-m", "draft.cli", "install", "--dest", str(proj / ".claude")], env=env, check=True,
                   stdout=subprocess.DEVNULL)
    out = subprocess.run(["claude", "-p", PROMPT, "--permission-mode", "acceptEdits",
                          "--allowedTools", "Bash(draft:*)", "Agent", "Read", "Write"],
                         cwd=proj, env=env, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=1800)
    print(out.stdout)

    hooks = [json.loads(x) for x in (proj / "hooks.log").read_text().splitlines()] if (proj / "hooks.log").exists() else []
    refused = [h for h in hooks if h["hook"] == "guard" and h["decision"]]
    card = proj / "cards/certutil_remote_download.json"
    checks = {
        "card rendered": card.exists(),
        "guard saw subagents": {h["agent_type"] for h in hooks} >= {"draft-translator", "draft-analyst"},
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
    print(f"project: {proj}" if a.keep else "", end="")
    if not a.keep:
        shutil.rmtree(proj, ignore_errors=True)
    return 0 if all(checks.values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
