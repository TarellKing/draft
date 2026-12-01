"""Claude Code hooks for the DRAFT agents: `python -m draft.hooks guard|narrative|stop`.

These hooks add defence in depth; they are not the main boundary. That boundary is that only the `draft` process
holds the SIEM credentials and runs queries, through QueryGuard. The hooks keep the agents on that path:

  guard      PreToolUse. In DRAFT subagents: only `draft <allowed subcommands>`, with no shell operators and no
             MCP tools. Everywhere: no reading `.env` / `*.local.yaml`, and no SIEM MCP tools.
  narrative  PostToolUse on Write/Edit. narrative.json must match the card schema.
  stop       Stop. A DRAFT run this conversation started can't be left half-done without saying so.

Each reads the hook's JSON on stdin and prints a decision as JSON (or nothing, which allows the action).
"""

from __future__ import annotations

import fnmatch
import json
import os
import re
import sys
import time
from pathlib import Path

# Least privilege per subagent: the draft subcommands each one may run.
AGENT_COMMANDS = {
    "draft-translator": {"show", "status", "sources", "logsource", "sample", "schema", "population", "map",
                         "translator-done"},
    "draft-analyst": {"show", "status", "backtest", "top", "tune", "fix-query", "explore", "findings"},
    "draft-card-writer": {"facts", "card"},
}
# MCP servers whose tools no DRAFT agent (orchestrator included) may call: queries go through `draft` only.
DEFAULT_SIEM_MCP = ["*elastic*", "*kibana*", "*splunk*", "*datadog*", "*defender*", "*sentinel*", "*security*",
                    "*siem*", "*edr*", "*crowdstrike*", "*chronicle*", "*secops*"]
SECRET_FILE = re.compile(r"(^|[\s/'\"=<])\.env(\b|$)|\.local\.ya?ml\b")


def _deny(reason: str) -> dict:
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                   "permissionDecisionReason": f"DRAFT guard: {reason}"}}


def _unsafe_shell(cmd: str) -> str | None:
    """A shell operator or expansion outside single quotes: the command would do more than run `draft`."""
    q = None
    for i, ch in enumerate(cmd):
        if q == "'":
            if ch == "'":
                q = None
            continue
        if ch == "\\" and q is None:
            return "backslash escapes outside quotes (single-quote the argument instead)"
        if ch in "'\"":
            q = None if q == ch else (ch if q is None else q)
            continue
        if ch == "$" or ch == "`":
            return "shell expansion ($, backticks)"
        if q is None and ch in ";&|<>()\n":
            return f"shell operator {ch!r}"
    return "unterminated quote" if q else None


def _draft_subcommand(cmd: str) -> str | None:
    """The subcommand if `cmd` runs draft (`draft x …`, `uv run draft x …`), else None."""
    m = re.match(r"\s*(?:uv\s+run\s+(?:--\S+\s+)*)?draft\s+([a-z][a-z-]*)", cmd)
    return m.group(1) if m else None


def _config(cwd: str) -> dict:
    p = Path(cwd or ".") / ".claude" / "draft-guard.json"
    try:
        return json.loads(p.read_text())
    except (OSError, ValueError):
        return {}


def guard(event: dict) -> dict | None:
    tool, inp = event.get("tool_name", ""), event.get("tool_input") or {}
    agent = event.get("agent_type") or ""
    strict = agent in AGENT_COMMANDS
    cfg = _config(event.get("cwd", ""))

    if tool.startswith("mcp__"):
        server = tool.split("__")[1] if tool.count("__") >= 2 else tool
        if strict:
            return _deny(f"{agent} may not call MCP tools; use `draft` commands")
        pats = cfg.get("deny_mcp_servers", DEFAULT_SIEM_MCP)
        if any(fnmatch.fnmatch(server.lower(), p.lower()) for p in pats):
            return _deny(f"MCP server {server!r} looks like a SIEM/EDR; DRAFT queries go through `draft` commands "
                         "(edit deny_mcp_servers in .claude/draft-guard.json if this is wrong)")
        return None

    if tool in ("Read", "Grep", "Glob", "Edit", "Write"):
        path = str(inp.get("file_path") or inp.get("path") or inp.get("pattern") or "")
        if SECRET_FILE.search(path) or Path(path).name == ".env":
            return _deny("keys live in .env / *.local.yaml and stay with the draft process")
        return None

    if tool != "Bash":
        return None
    cmd = str(inp.get("command", ""))
    sub = _draft_subcommand(cmd)
    if strict:
        if sub is None:
            return _deny(f"{agent} may run only `draft` commands")
        if sub not in AGENT_COMMANDS[agent]:
            return _deny(f"{agent} may run only: draft {', draft '.join(sorted(AGENT_COMMANDS[agent]))}")
        if agent == "draft-card-writer" and sub == "card" and "--schema" not in cmd:
            return _deny("the orchestrator renders the card; you may run `draft card --schema` only")
        if why := _unsafe_shell(cmd):
            return _deny(f"{why}; run exactly one draft command")
        return None
    if sub is None and SECRET_FILE.search(cmd):
        return _deny("keys live in .env / *.local.yaml and stay with the draft process")
    return None


def narrative(event: dict) -> dict | None:
    inp = event.get("tool_input") or {}
    path = Path(str(inp.get("file_path", "")))
    if path.name != "narrative.json" or not path.exists():
        return None
    from pydantic import ValidationError

    from .commands import Narrative
    try:
        Narrative.model_validate_json(path.read_text())
    except (ValidationError, ValueError) as e:
        return {"decision": "block",
                "reason": f"narrative.json does not match the card schema (`draft card --schema`): {e}"}
    return None


def stop(event: dict, max_age_s: float = 6 * 3600) -> dict | None:
    """Block once per conversation and run if a run this conversation started has open targets or no card."""
    if event.get("stop_hook_active"):
        return None
    runs = Path(event.get("cwd") or ".") / "runs"
    transcript = event.get("transcript_path")
    if not runs.is_dir() or not transcript:
        return None
    try:
        text = Path(transcript).read_text(errors="ignore")
    except OSError:
        return None
    from .run import DONE, Run
    for meta in runs.glob("*/run.json"):
        d = meta.parent
        if time.time() - meta.stat().st_mtime > max_age_s or d.name not in text:
            continue
        run = Run.open(str(d))
        open_ = [n for n, s in run.statuses().items() if s["status"] not in DONE]
        marker = d / f".stop-checked-{re.sub(r'[^A-Za-z0-9_-]', '', str(event.get('session_id') or 'x'))}"
        if (open_ or not (d / "card.json").exists()) and not marker.exists():
            marker.touch()
            what = f"targets not finished: {open_}" if open_ else "no card rendered yet"
            return {"decision": "block",
                    "reason": f"DRAFT run {d.name} is incomplete ({what}). Finish it (`draft status --run {d}`), "
                              "or tell the operator why it stops here."}
    return None


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    fn = {"guard": guard, "narrative": narrative, "stop": stop}.get(argv[0] if argv else "")
    if fn is None:
        print("usage: python -m draft.hooks guard|narrative|stop", file=sys.stderr)
        return 2
    try:
        event = json.loads(sys.stdin.read() or "{}")
    except ValueError:
        return 0
    out = fn(event)
    if log := os.environ.get("DRAFT_HOOK_LOG"):  # for debugging an install: what each hook saw and decided
        with open(log, "a") as fh:
            fh.write(json.dumps({"hook": argv[0], "agent_type": event.get("agent_type"),
                                 "tool": event.get("tool_name"), "input": event.get("tool_input"),
                                 "decision": out}, default=str) + "\n")
    if out:
        print(json.dumps(out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
