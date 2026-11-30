"""`draft init`: interactive setup. Writes a profile (no secrets) and a .env (the secrets, chmod 600).

For each SIEM/EDR: pick its pack, connect (a shipped MCP preset, any MCP server, or a direct API), check DRAFT
can query it, and map the Sigma log sources to where the data lives (each mapping is checked for events).
Then pick the model. Nothing here writes to the SIEM: every query goes through the same guard as an assessment.
"""

from __future__ import annotations

import getpass
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

import yaml

from .config import Profile, _apply_presets, mcp_presets

# Sigma logsources most rules use. Users can add any other key by hand later.
COMMON_LOGSOURCES = [
    "windows/process_creation", "windows/ps_script", "windows/network_connection", "windows/registry_set",
    "windows/file_event", "windows/image_load", "windows/security", "linux/process_creation",
]
DIRECT = {"elastic": [("url", "ELASTIC_URL", False), ("api_key", "ELASTIC_API_KEY", True)],
          "defender_xdr": [("tenant_id", "AZURE_TENANT_ID", False), ("client_id", "AZURE_CLIENT_ID", False),
                           ("client_secret", "AZURE_CLIENT_SECRET", True)]}
MODELS = {"anthropic": ("claude-opus-5-5", "ANTHROPIC_API_KEY"), "openai": ("gpt-5", "OPENAI_API_KEY"),
          "openrouter": ("anthropic/claude-opus-5-5", "OPENROUTER_API_KEY"), "bedrock": ("", None),
          "ollama": ("qwen3", None), "litellm": ("", None)}
QUERY_ARGS = ("query", "sql", "spl", "esql", "kql", "q", "search")
TIME_ARGS = {"from": "{start}", "to": "{end}", "start": "{start}", "end": "{end}", "start_time": "{start}",
             "end_time": "{end}", "earliest": "{start}", "latest": "{end}"}


class Prompter:
    """Terminal I/O. Tests replace it with a scripted one."""

    def say(self, msg: str = "") -> None:
        print(msg)

    def ask(self, q: str, default: str = "") -> str:
        v = input(f"? {q}{f' [{default}]' if default else ''}: ").strip()
        return v or default

    def secret(self, q: str) -> str:
        return getpass.getpass(f"? {q} (hidden): ").strip()

    def choose(self, q: str, options: list[tuple[str, str]], default: int = 0) -> str:
        self.say(f"? {q}")
        for i, (_, label) in enumerate(options, 1):
            self.say(f"  {i}) {label}")
        while True:
            v = self.ask("choice", str(default + 1))
            if v.isdigit() and 1 <= int(v) <= len(options):
                return options[int(v) - 1][0]
            self.say("  enter one of the numbers above")

    def confirm(self, q: str, default: bool = True) -> bool:
        return self.ask(f"{q} (y/n)", "y" if default else "n").lower().startswith("y")


@dataclass
class Setup:
    targets: list[dict] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)
    labels: dict[str, str] = field(default_factory=dict)   # var -> what it is, written as a comment in .env
    model: dict = field(default_factory=dict)


def explain(e: BaseException) -> str:
    """The root cause of a connection failure, not the async wrapper around it."""
    while True:
        inner = getattr(e, "exceptions", None)
        if inner:
            e = inner[0]
        elif e.__cause__ is not None:
            e = e.__cause__
        else:
            break
    msg = str(e) or type(e).__name__
    data = getattr(e, "data", None) or getattr(getattr(e, "error", None), "data", None)
    status = getattr(getattr(e, "response", None), "status_code", None)
    hint = ""
    if status in (401, 403) or any(w in msg.lower() for w in ("unauthor", "forbidden", "401", "403")):
        hint = " (check the auth header names and keys)"
    elif status == 404 or "404" in msg:
        hint = " (check the URL path)"
    return f"{type(e).__name__}: {msg}{f' — {data}' if data else ''}{f' [HTTP {status}]' if status else ''}{hint}"[:400]


def _quiet_libraries() -> None:
    """MCP/HTTP libraries log full tracebacks on a failed connection; init reports the cause itself."""
    import logging
    for name in ("strands", "mcp", "httpx", "httpcore", "anyio"):
        logging.getLogger(name).setLevel(logging.CRITICAL)


def _env_name(*parts: str) -> str:
    return re.sub(r"[^A-Z0-9]+", "_", "_".join(parts).upper()).strip("_")


def _is_secret(name: str) -> bool:
    return any(w in name.upper() for w in ("KEY", "SECRET", "TOKEN", "PASSWORD", "AUTH"))


def suggest_query_tool(tools: list[dict]) -> tuple[str, str] | None:
    """The tool whose input looks like a query: (tool name, query argument)."""
    best = None
    for t in tools:
        for a in t["args"]:
            words = re.split(r"[_\-\s]+", a.lower())
            hits = [QUERY_ARGS.index(w) for w in words if w in QUERY_ARGS]
            if hits:  # exact names first, then names containing a query word (sql_query), required first
                score = min(hits) + (0 if a.lower() in QUERY_ARGS else 10) - (5 if a in t["required"] else 0)
                if best is None or score < best[0]:
                    best = (score, t["name"], a)
    return (best[1], best[2]) if best else None


def suggest_time_args(tool: dict) -> dict:
    return {a: TIME_ARGS[a.lower()] for a in tool["args"] if a.lower() in TIME_ARGS}


class Init:
    def __init__(self, io: Prompter | None = None, *, list_tools: Callable | None = None,
                 make_adapter: Callable | None = None, root: Path = Path(".")):
        from .adapters import make_adapter as _make
        from .adapters.mcp import list_tools as _list
        self.io, self.root = io or Prompter(), root
        _quiet_libraries()
        self.list_tools, self.make_adapter = list_tools or _list, make_adapter or _make
        self.s = Setup()
        self.offline = False   # write the config only: no connections, keys left blank in .env

    # ---------------------------------------------------------------- secrets
    def _value(self, var: str, label: str, secret: bool | None = None) -> str:
        """Ask for a value, store it in .env, return the ${VAR} reference for the profile.
        Offline: secrets aren't asked at all, and anything left blank is written to .env to fill in later."""
        self.s.labels[var] = label
        have = os.environ.get(var) or self.s.env.get(var)
        hidden = _is_secret(var) if secret is None else secret
        if self.offline:
            self.s.env[var] = "" if hidden else self.io.ask(f"{label} ({var}) — blank to fill in later in .env")
            return f"${{{var}}}"
        if have and self.io.confirm(f"{label}: use the {var} already set", True):
            self.s.env.setdefault(var, have)
            return f"${{{var}}}"
        v = self.io.secret(f"{label} ({var})") if hidden else self.io.ask(f"{label} ({var})")
        self.s.env[var] = v
        return f"${{{var}}}"

    def _expand(self, obj):
        def sub(s):
            return re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}", lambda m: self.s.env.get(m.group(1),
                          os.environ.get(m.group(1), m.group(0))), s)
        if isinstance(obj, str):
            return sub(obj)
        if isinstance(obj, dict):
            return {k: self._expand(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self._expand(v) for v in obj]
        return obj

    # ---------------------------------------------------------------- one target
    def add_target(self) -> dict | None:
        from .platforms.pack import available_packs, load_pack
        rank = {"stable": 0, "experimental": 1, "conversion-only": 2}
        packs = sorted(((n, load_pack(n)) for n in available_packs()), key=lambda x: (rank.get(x[1].status, 3), x[1].title))
        opts = [(n, p.title + ("" if p.status == "stable" else f"  ({p.status})")) for n, p in packs]
        name = self.io.choose("SIEM/EDR to add", opts)
        pack = load_pack(name)
        if pack.status == "conversion-only":
            self.io.say(f"  note: the {pack.title} pack converts rules but can't measure yet; "
                        "`draft translate` works, `draft assess` will say so.")
        t: dict = {"name": self.io.ask("Name for this target", name),
                   "role": self.io.choose("Role", [("siem", "SIEM"), ("edr", "EDR")],
                                          1 if name == "defender_xdr" else 0),
                   "platform": name}
        if not self._connect(t):
            return None
        run = self._probe(t, pack)
        t["logsources"] = self._logsources(t, run, pack)
        return t

    def _connect(self, t: dict) -> bool:
        presets = mcp_presets(t["platform"])
        opts = [(f"preset:{k}", f"{v.get('title', k)} (MCP preset)") for k, v in presets.items()]
        opts.append(("mcp", "another MCP server (DRAFT finds its query tool)"))
        if t["platform"] in DIRECT:
            opts.append(("direct", "direct API (read-only key)"))
        from .platforms.pack import load_pack
        if hint := load_pack(t["platform"]).setup_hint:
            self.io.say("  " + hint.strip().replace("\n", "\n  "))
        how = self.io.choose("How should DRAFT reach it?", opts)
        if how == "mcp" and self.offline:
            return self._custom_mcp_offline(t)
        if how == "mcp":
            while True:
                if self._custom_mcp(t):
                    return True
                if not self.io.confirm("Try again with a different URL, command or headers?", True):
                    return False
        if how.startswith("preset:"):
            key = how.split(":", 1)[1]
            p = presets[key]
            for var in p.get("env", []):
                self._value(var, var.replace("_", " ").lower())
            t["mcp"] = {"preset": key}
            return True
        if how == "direct":
            t["direct"] = {k: self._value(var, k.replace("_", " "), secret) for k, var, secret in DIRECT[t["platform"]]}
            return True
        return False

    def _mcp_endpoint(self, t: dict) -> dict:
        transport = self.io.choose("MCP transport", [("streamable_http", "HTTP (a URL)"), ("stdio", "a local command")])
        m: dict = {"transport": transport}
        if transport == "streamable_http":
            m["url"] = self._value(_env_name(t["name"], "MCP_URL"), "MCP server URL", False)
            headers = {}
            while self.io.confirm("Add an auth header? (none by default; you can add them to the profile later)", False):
                h = self.io.ask("Header name")
                if h:
                    headers[h] = self._value(_env_name(t["name"], h), f"value for header {h}", True)
            m["headers"] = headers
        else:
            cmd = self.io.ask("Command (e.g. npx -y @vendor/mcp-server)").split()
            m["command"], m["args"] = (cmd[0], cmd[1:]) if cmd else ("TODO_COMMAND", [])
        return m

    def _custom_mcp_offline(self, t: dict) -> bool:
        """No connection: ask for the query tool by name instead of discovering it."""
        m = self._mcp_endpoint(t)
        m["query_tool"] = self.io.ask("Name of its tool that runs a query (blank to fill in later)") or "TODO_QUERY_TOOL"
        m["query_arg"] = self.io.ask("Argument that holds the query", "query")
        names = [x.strip() for x in self.io.ask("Time-range argument names, if it takes them (e.g. from,to; "
                                                 "blank for none)").split(",") if x.strip()]
        if names:
            m["extra_args"] = dict(zip(names, ["{start}", "{end}"]))
        t["mcp"] = m
        return True

    def _custom_mcp(self, t: dict) -> bool:
        m = self._mcp_endpoint(t)
        self.io.say("  connecting to list its tools...")
        try:
            tools = self.list_tools(self._mcp_config({**m, "query_tool": ""}))
        except Exception as e:
            self.io.say(f"  ✗ could not connect: {explain(e)}")
            return False
        guess = suggest_query_tool(tools)
        if not tools:
            self.io.say("  ✗ the server lists no tools")
            return False
        opts = [(x["name"], f"{x['name']}({', '.join(x['args'])})") for x in tools]
        default = next((i for i, (n, _) in enumerate(opts) if guess and n == guess[0]), 0)
        if not guess:
            self.io.say("  none of its tools takes a query; DRAFT needs one that runs a query and returns rows.")
            if not self.io.confirm("Pick a tool anyway?", False):
                return False
        tool = self.io.choose("Which tool runs a query?", opts, default)
        spec = next(x for x in tools if x["name"] == tool)
        arg_default = guess[1] if guess and guess[0] == tool else (spec["args"][0] if spec["args"] else "query")
        m["query_tool"], m["query_arg"] = tool, self.io.ask("Argument that holds the query", arg_default)
        times = suggest_time_args(spec)
        if times and self.io.confirm(f"It takes the time range as arguments {list(times)}; let DRAFT fill them?"):
            m["extra_args"] = times
        t["mcp"] = m
        return True

    def _mcp_config(self, m: dict):
        from .config import McpConfig
        return McpConfig.model_validate(self._expand(m))

    # ---------------------------------------------------------------- checks
    def _target_obj(self, t: dict):
        data = _apply_presets({"targets": [self._expand({k: v for k, v in t.items()})]})
        return Profile.model_validate(self._expand(data)).targets[0]

    def _probe(self, t: dict, pack):
        from .session import TargetRun
        if self.offline:
            return None
        if not pack.measurable():
            self.io.say("  skipping the connection test: this pack has no counting queries yet")
            return None
        try:
            run = TargetRun(self._target_obj(t), self.make_adapter(self._target_obj(t)), "")
            probe = run.do_probe()
        except Exception as e:
            self.io.say(f"  ✗ {explain(e)}")
            self.io.say("  kept the target anyway; fix it in the profile and check with `draft probe`")
            return None
        if probe.get("tier", 0) < 1:
            self.io.say(f"  ✗ test query failed: {str(probe.get('error'))[:200]}")
            return None
        self.io.say(f"  ✓ connected: {probe.get('fleet_hosts_last_day')} hosts seen in the last day")
        return run

    def _run_with(self, t: dict, candidate: dict, run):
        """A run whose guard also allows the candidate source (the guard only reads the profile's sources)."""
        from .session import TargetRun
        tt = {**t, "logsources": {**t.get("logsources", {}), "draft-init/candidate": candidate}}
        return TargetRun(self._target_obj(tt), run.adapter, "")

    def _logsources(self, t: dict, run, pack) -> dict:
        self.io.say("Map Sigma log sources to where that data lives (blank to skip one).")
        if run and run.platform.supports_discovery:
            try:
                src = run.execute(run.plan_sources())["untrusted"]["sources"][:15]
                self.io.say("  sources with data: " + ", ".join(f"{s['index']} ({s['events']})" for s in src))
            except Exception:
                pass
        out = {}
        for key in COMMON_LOGSOURCES:
            if pack.output.source == "table":
                break  # the pipeline picks the table (Defender); nothing to map
            index = self.io.ask(f"{key}: index / source")
            if not index:
                continue
            filt = self.io.ask(f"{key}: filter inside it (optional)")
            if run:
                try:
                    check = self._run_with(t, {"index": index, **({"filter": filt} if filt else {})}, run)
                    res = check.execute(check.plan_events(index, filt))
                    if "error" in res:
                        raise RuntimeError(res["error"])
                    ev = res["events"]
                except Exception as e:
                    self.io.say(f"  ✗ query failed: {str(e)[:200]}")
                    if not self.io.confirm("Keep this mapping anyway?", False):
                        continue
                    ev = None
                if ev == 0:
                    self.io.say(f"  ✗ no events in the last {t.get('backtest_days', 7)} days")
                    if not self.io.confirm("Keep this mapping anyway?", False):
                        continue
                elif ev is not None:
                    self.io.say(f"  ✓ {ev} events")
            out[key] = {"index": index, **({"filter": filt} if filt else {})}
        return out

    # ---------------------------------------------------------------- model + write
    def choose_model(self) -> None:
        provider = self.io.choose("Model provider for DRAFT's agents", [(p, p) for p in MODELS])
        default_id, key_var = MODELS[provider]
        self.s.model = {"provider": provider, "model_id": self.io.ask("Model id", default_id)}
        if key_var:
            self.s.model["api_key"] = self._value(key_var, f"{provider} API key", True)

    def run(self) -> Path:
        io = self.io
        io.say("DRAFT setup: connect your SIEM/EDR (read-only keys), map log sources, pick a model.\n")
        name = re.sub(r"[^A-Za-z0-9_-]+", "-", io.ask("Profile name", "mine"))
        self.offline = io.choose("Connect to your SIEM/EDR now?", [
            ("live", "Yes: enter keys now; DRAFT connects and checks each step"),
            ("offline", "No: just write the config. Keys are left blank in .env to fill in later"),
        ]) == "offline"
        while True:
            t = self.add_target()
            if t:
                self.s.targets.append(t)
            if not io.confirm("Add another SIEM/EDR?", False):
                break
        if not self.s.targets:
            raise SystemExit("nothing written: no SIEM/EDR was added")
        self.choose_model()
        return self.write(name)

    def write(self, name: str) -> Path:
        env_path = (self.root / ".env").resolve()
        profile = {"env_file": str(env_path), "model": self.s.model, "targets": self.s.targets}
        Profile.model_validate(self._expand(_apply_presets(yaml.safe_load(yaml.safe_dump(profile)))))  # fail before writing
        existing = {}
        if env_path.exists():
            for line in env_path.read_text().splitlines():
                if "=" in line and not line.lstrip().startswith("#"):
                    k, v = line.split("=", 1)
                    existing[k.strip()] = v.strip()
        lines = ["# DRAFT settings and secrets, written by `draft init`. Never commit this file.",
                 "# Fill in any blank values, then run `draft probe`.", ""]
        for k, v in {**existing, **self.s.env}.items():
            value = v or existing.get(k, "")
            if k in self.s.labels:
                lines.append(f"# {self.s.labels[k]}{'' if value else '  <- fill in'}")
            lines.append(f"{k}={value}")
        env_path.write_text("\n".join(lines) + "\n")
        os.chmod(env_path, 0o600)
        blank = [k for k, v in self.s.env.items() if not (v or existing.get(k))]
        out = self.root / "profiles" / f"{name}.local.yaml"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text("# Written by `draft init`. Secrets are in the env_file, not here.\n"
                       + yaml.safe_dump(profile, sort_keys=False))
        todo = [f"  {x}" for x in yaml.safe_dump(profile).splitlines() if "TODO_" in x]
        self.io.say(f"\n✓ wrote {out} and {env_path} (chmod 600)"
                    + (f"\n\nFill in these blank values in {env_path}:\n  " + ", ".join(blank) if blank else "")
                    + (f"\nand replace the TODO_ values in {out}:\n" + "\n".join(todo) if todo else "")
                    + "\n\nNext:\n"
                    f"  draft probe --profile {out}\n"
                    f"  draft translate <rule.yml> --profile {out}\n"
                    f"  draft assess <rule.yml> --profile {out}")
        return out


__all__ = ["Init", "Prompter", "suggest_query_tool", "suggest_time_args"]
