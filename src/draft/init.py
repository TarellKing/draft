"""`draft init`: interactive setup. Asks only what a person has to answer: which SIEM/EDR, where it is, the keys,
and the model. Writes a profile (no secrets) and a .env (every variable named and labelled, chmod 600).

DRAFT works out the rest itself: which MCP tool runs queries (when it connects) and where each Sigma log source
lives (the translator agent discovers and verifies it during `draft assess`).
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

DIRECT = {
    "elastic": [("url", "ELASTIC_URL", "Elasticsearch URL, e.g. https://my-deployment.es.us-east-1.aws.elastic.cloud", False),
                ("api_key", "ELASTIC_API_KEY", "Elastic API key (read-only role)", True)],
    "defender_xdr": [("tenant_id", "AZURE_TENANT_ID", "Azure tenant ID", False),
                     ("client_id", "AZURE_CLIENT_ID", "App registration client ID (ThreatHunting.Read.All)", False),
                     ("client_secret", "AZURE_CLIENT_SECRET", "App registration client secret", True)],
}
MODELS = {"anthropic": ("claude-opus-5-5", "ANTHROPIC_API_KEY"), "openai": ("gpt-5", "OPENAI_API_KEY"),
          "openrouter": ("anthropic/claude-opus-5-5", "OPENROUTER_API_KEY"), "bedrock": ("", None),
          "ollama": ("qwen3", None), "litellm": ("", None)}


class Prompter:
    """Terminal I/O. Tests replace it with a scripted one."""

    def say(self, msg: str = "") -> None:
        print(msg)

    def ask(self, q: str, default: str = "") -> str:
        v = input(f"? {q}{f' [{default}]' if default else ''}: ").strip()
        return v or default

    def secret(self, q: str) -> str:
        return getpass.getpass(f"? {q} (hidden, Enter to skip): ").strip()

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
        hint = " (check the keys)"
    elif status == 404 or "404" in msg:
        hint = " (check the URL)"
    return f"{type(e).__name__}: {msg}{f' — {data}' if data else ''}{f' [HTTP {status}]' if status else ''}{hint}"[:400]


def _quiet_libraries() -> None:
    """MCP/HTTP libraries log full tracebacks on a failed connection; init reports the cause itself."""
    import logging
    for name in ("strands", "mcp", "httpx", "httpcore", "anyio"):
        logging.getLogger(name).setLevel(logging.CRITICAL)


def _var(*parts: str) -> str:
    return re.sub(r"[^A-Z0-9]+", "_", "_".join(parts).upper()).strip("_")


def _env_spec(entry) -> dict:
    """A preset's `env:` entry: a bare name, or {name, label, secret, default}."""
    if isinstance(entry, str):
        return {"name": entry, "label": entry.replace("_", " ").lower(),
                "secret": any(w in entry for w in ("KEY", "SECRET", "TOKEN", "PASSWORD"))}
    return {"label": entry["name"], "secret": False, **entry}


class Init:
    def __init__(self, io: Prompter | None = None, *, make_adapter: Callable | None = None, root: Path = Path(".")):
        from .adapters import make_adapter as _make
        self.io, self.root = io or Prompter(), root
        self.make_adapter = make_adapter or _make
        self.s = Setup()
        self.offline = False   # write the config only: no connections; keys are left blank in .env
        _quiet_libraries()

    # ---------------------------------------------------------------- values
    def _value(self, var: str, label: str, secret: bool = False, default: str = "") -> str:
        """Record a .env variable and return its ${VAR} reference for the profile. Keys are only asked for when
        connecting now; anything left blank is written to .env to fill in later."""
        self.s.labels[var] = label
        if var in self.s.env:
            return f"${{{var}}}"
        if secret:
            have = os.environ.get(var)
            if self.offline:
                v = ""
            elif have and self.io.confirm(f"{label}: use the {var} already set in your environment", True):
                v = have
            else:
                v = self.io.secret(f"{label} ({var})")
        else:
            v = self.io.ask(f"{label} ({var})", os.environ.get(var) or default)
        self.s.env[var] = v
        return f"${{{var}}}"

    def _expand(self, obj):
        def sub(s):
            return re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}",
                          lambda m: self.s.env.get(m.group(1)) or os.environ.get(m.group(1), ""), s)
        if isinstance(obj, str):
            return sub(obj)
        if isinstance(obj, dict):
            return {k: self._expand(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self._expand(v) for v in obj]
        return obj

    # ---------------------------------------------------------------- one target
    def add_target(self) -> dict:
        from .platforms.pack import available_packs, load_pack
        rank = {"stable": 0, "experimental": 1, "conversion-only": 2}
        packs = sorted(((n, load_pack(n)) for n in available_packs()),
                       key=lambda x: (rank.get(x[1].status, 3), x[1].title))
        name = self.io.choose("SIEM/EDR to add", [(n, p.title + ("" if p.status == "stable" else f"  ({p.status})"))
                                                  for n, p in packs])
        taken = {t["name"] for t in self.s.targets}
        tname = name if name not in taken else next(f"{name}-{i}" for i in range(2, 99) if f"{name}-{i}" not in taken)
        t: dict = {"name": tname, "role": "edr" if name == "defender_xdr" else "siem", "platform": name}
        self._connect(t)
        if not self.offline:
            self._check(t, load_pack(name))
        return t

    def _connect(self, t: dict) -> None:
        presets = mcp_presets(t["platform"])
        opts = [(f"preset:{k}", f"{v.get('title', k)} (MCP)") for k, v in presets.items()]
        if t["platform"] in DIRECT:
            opts.append(("direct", "its API directly (read-only key)"))
        opts.append(("mcp", "another MCP server"))
        how = self.io.choose("How should DRAFT reach it?", opts)
        if how.startswith("preset:"):
            key = how.split(":", 1)[1]
            for e in map(_env_spec, presets[key].get("env", [])):
                self._value(e["name"], e["label"], e["secret"], e.get("default", ""))
            t["mcp"] = {"preset": key}
        elif how == "direct":
            t["direct"] = {k: self._value(var, label, secret) for k, var, label, secret in DIRECT[t["platform"]]}
        else:
            n = t["name"]
            m: dict = {"transport": "streamable_http", "url": self._value(_var(n, "MCP_URL"), f"{n} MCP server URL")}
            header = self.io.ask("Auth header name, if it needs one (e.g. Authorization; Enter for none)")
            if header:
                m["headers"] = {header: self._value(_var(n, "MCP_AUTH"), f"value of the {header} header", True)}
            t["mcp"] = m

    def _target_obj(self, t: dict):
        data = _apply_presets({"targets": [yaml.safe_load(yaml.safe_dump(t))]})
        return Profile.model_validate(self._expand(data)).targets[0]

    def _check(self, t: dict, pack) -> None:
        """Connect now and say what DRAFT found. A failure keeps the target: fix .env, then `draft probe`."""
        from .session import TargetRun
        self.io.say("  connecting...")
        adapter = None
        try:
            target = self._target_obj(t)
            adapter = self.make_adapter(target)
            if hasattr(adapter, "describe"):
                self.io.say(f"  ✓ connected; queries go through {adapter.describe()}")
            if pack.measurable():
                probe = TargetRun(target, adapter, "").do_probe()
                if probe.get("tier", 0) < 1:
                    raise RuntimeError(f"test query failed: {probe.get('error')}")
                self.io.say(f"  ✓ test query ran: {probe.get('fleet_hosts_last_day')} hosts seen in the last day")
        except Exception as e:
            self.io.say(f"  ✗ {explain(e)}\n  kept it anyway: fix the values in .env, then run `draft probe`")
        finally:
            if adapter is not None and hasattr(adapter, "close"):
                try:
                    adapter.close()
                except Exception:
                    pass

    # ---------------------------------------------------------------- model + write
    def choose_model(self) -> None:
        provider = self.io.choose("Model for DRAFT's agents", [(p, p) for p in MODELS])
        default_id, key_var = MODELS[provider]
        self.s.model = {"provider": provider, "model_id": default_id or self.io.ask("Model id")}
        if key_var:
            self.s.model["api_key"] = self._value(key_var, f"{provider} API key", True)

    def run(self) -> Path:
        io = self.io
        io.say("DRAFT setup: which SIEM/EDR, how to reach it, its keys, and the model.\n"
               "DRAFT finds the query tool and your log sources itself.\n")
        name = re.sub(r"[^A-Za-z0-9_-]+", "-", io.ask("Profile name", "mine"))
        self.offline = io.choose("Enter keys and connect now?", [
            ("live", "Yes: enter keys now; DRAFT connects and checks"),
            ("offline", "No: write the config with blank keys in .env, to fill in later"),
        ]) == "offline"
        while True:
            self.s.targets.append(self.add_target())
            if not io.confirm("Add another SIEM/EDR?", False):
                break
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
        lines = ["# DRAFT settings and keys, written by `draft init`. Never commit this file.",
                 "# Fill in any blank values, then run `draft probe`.", ""]
        values = {**existing, **{k: v or existing.get(k, "") for k, v in self.s.env.items()}}
        for k, v in values.items():
            if k in self.s.labels:
                lines.append(f"# {self.s.labels[k]}{'' if v else '  <- fill in'}")
            lines.append(f"{k}={v}")
        env_path.write_text("\n".join(lines) + "\n")
        os.chmod(env_path, 0o600)
        blank = [k for k in self.s.env if not values.get(k)]

        out = self.root / "profiles" / f"{name}.local.yaml"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text("# Written by `draft init`. Keys live in the env_file, not here.\n"
                       "# Log sources: leave `logsources` empty and DRAFT's translator finds them during `draft assess`;\n"
                       "# the card shows each one it found for you to approve and pin here.\n"
                       + yaml.safe_dump(profile, sort_keys=False))
        self.io.say(f"\n✓ wrote {out}\n✓ wrote {env_path} (chmod 600)"
                    + (f"\n\nFill in these values in .env:\n  " + "\n  ".join(f"{k}  ({self.s.labels.get(k, '')})"
                                                                          for k in blank) if blank else "")
                    + "\n\nNext:\n"
                    f"  draft probe --profile {out}\n"
                    f"  draft assess <rule.yml> --profile {out}")
        return out


__all__ = ["Init", "Prompter", "explain"]
