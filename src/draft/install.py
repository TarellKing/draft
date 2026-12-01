"""`draft install`: put the DRAFT agents, skill and hooks into Claude Code, for every project (~/.claude) by
default, so `/draft <rule>` works from a SigmaHQ checkout or anywhere else. `--project` installs into ./.claude.

    .claude/agents/draft-{translator,analyst,card-writer}.md   subagents (framework docs inlined)
    .claude/skills/draft/SKILL.md                              the orchestrator, run as /draft <rule>
    .claude/settings.json                                      hooks (python -m draft.hooks …) + `draft` allowed
    .claude/draft-guard.json                                   MCP servers the guard treats as SIEMs (editable)

`framework/*.md` stays the single source of truth: `{{include: framework/x.md}}` lines are replaced with the
file's text at install time, so re-run `draft install` after changing the framework. Re-running is safe: DRAFT's
own entries are replaced, everything else in settings.json is kept.
"""

from __future__ import annotations

import json
import re
import shlex
import shutil
import sys
from pathlib import Path

from .hooks import DEFAULT_SIEM_MCP
from .scoring import FRAMEWORK_DIR

ROOT = FRAMEWORK_DIR.parent
PACK = ROOT / "agent"
_INCLUDE = re.compile(r"^\{\{include:\s*([^}]+?)\s*\}\}\s*$", re.MULTILINE)
ALLOW = ["Bash(draft:*)", "Bash(uv run draft:*)"]


def resolve_includes(text: str, root: Path = ROOT) -> str:
    def sub(m: re.Match) -> str:
        path = (root / m.group(1)).resolve()
        if root.resolve() not in path.parents:
            raise ValueError(f"include outside the repository: {m.group(1)}")
        return path.read_text().strip()
    return _INCLUDE.sub(sub, text)


def _hook(python: str, name: str) -> dict:
    return {"type": "command", "command": f"{shlex.quote(python)} -m draft.hooks {name}"}


def _is_ours(entry: dict) -> bool:
    return any("draft.hooks" in h.get("command", "") for h in entry.get("hooks", []))


def merge_settings(settings: dict, python: str) -> dict:
    hooks = settings.setdefault("hooks", {})
    wanted = {
        "PreToolUse": {"matcher": "Bash|Read|Grep|Glob|Edit|Write|mcp__.*", "hooks": [_hook(python, "guard")]},
        "PostToolUse": {"matcher": "Write|Edit", "hooks": [_hook(python, "narrative")]},
        "Stop": {"hooks": [_hook(python, "stop")]},
    }
    for event, entry in wanted.items():
        hooks[event] = [e for e in hooks.get(event, []) if not _is_ours(e)] + [entry]
    allow = settings.setdefault("permissions", {}).setdefault("allow", [])
    allow += [a for a in ALLOW if a not in allow]
    return settings


def install(global_: bool = False, dest: str | None = None, python: str | None = None) -> int:
    base = Path(dest) if dest else (Path.home() / ".claude" if global_ else Path.cwd() / ".claude")
    python = python or sys.executable
    written = []
    for src in sorted((PACK / "agents").glob("*.md")):
        out = base / "agents" / src.name
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(resolve_includes(src.read_text()))
        written.append(out)
    for skill in sorted(p for p in (PACK / "skills").iterdir() if p.is_dir()):
        out_dir = base / "skills" / skill.name
        out_dir.mkdir(parents=True, exist_ok=True)
        for f in skill.iterdir():
            if f.suffix == ".md":
                (out_dir / f.name).write_text(resolve_includes(f.read_text()))
            else:
                shutil.copy2(f, out_dir / f.name)
            written.append(out_dir / f.name)

    settings_path = base / "settings.json"
    settings = json.loads(settings_path.read_text()) if settings_path.exists() else {}
    settings_path.write_text(json.dumps(merge_settings(settings, python), indent=2) + "\n")
    written.append(settings_path)
    guard_cfg = base / "draft-guard.json"
    if not guard_cfg.exists():
        guard_cfg.write_text(json.dumps({"deny_mcp_servers": DEFAULT_SIEM_MCP}, indent=2) + "\n")
        written.append(guard_cfg)

    print("Installed DRAFT for Claude Code:\n  " + "\n  ".join(str(p) for p in written))
    if shutil.which("draft") is None:
        print("\nwarning: `draft` is not on PATH. Run `uv tool install --editable .` in the DRAFT repo, "
              "or the agents will need `uv run draft`.")
    print("\nNext, in Claude Code (restart it if it is open), from your Sigma checkout or anywhere:\n"
          "  /draft <rule name, path or GitHub URL>")
    return 0
