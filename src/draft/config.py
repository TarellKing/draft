"""Profile loading. One profile lists the targets to assess against (a SIEM, an EDR, or both)
and the model the Strands agent uses."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Literal

from datetime import datetime, timezone

import yaml
from pydantic import BaseModel, Field, field_validator, model_validator

_ENV = re.compile(r"\$\{([A-Z0-9_]+)\}")


def _expand_env(value, env: dict[str, str]):
    if isinstance(value, str):
        return _ENV.sub(lambda m: env.get(m.group(1), ""), value)
    if isinstance(value, dict):
        return {k: _expand_env(v, env) for k, v in value.items()}
    if isinstance(value, list):
        return [_expand_env(v, env) for v in value]
    return value


def _read_env_file(path: str) -> dict[str, str]:
    """KEY=VALUE lines; used only to fill ${VARS} in the profile, never written anywhere."""
    out = {}
    p = Path(path).expanduser()
    if not p.exists():
        return out
    for line in p.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip().strip('"').strip("'")
    return out


class McpConfig(BaseModel):
    transport: Literal["streamable_http", "stdio"] = "streamable_http"
    url: str | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    command: str | None = None
    args: list[str] = Field(default_factory=list)
    env: dict[str, str] = Field(default_factory=dict)
    # A shipped preset (platforms/packs/<platform>/mcp/<name>.yaml) fills the fields below; anything set
    # here explicitly wins. `extra_args` values may use {start} {end} {days} {start_epoch} {end_epoch} for
    # MCP tools that take the time range as separate arguments.
    preset: str | None = None
    query_tool: str
    query_arg: str = "query"
    extra_args: dict = Field(default_factory=dict)


class DirectConfig(BaseModel):
    """Read-only direct API access, for labs and CI where no MCP server runs."""

    url: str | None = None
    api_key: str | None = None
    username: str | None = None
    password: str | None = None
    verify_tls: bool = True
    # Defender XDR (Microsoft Graph runHuntingQuery) app credentials
    tenant_id: str | None = None
    client_id: str | None = None
    client_secret: str | None = None


class LogSource(BaseModel):
    index: str
    filter: str | None = None


class Limits(BaseModel):
    max_queries: int = 40
    max_rows: int = 1000
    query_timeout_s: float = 60.0
    probe_window_days: int = 1
    widen_if_probe_under_s: float = 15.0


class Target(BaseModel):
    """One place a rule could be deployed: a SIEM or an EDR."""

    name: str
    role: Literal["siem", "edr"]
    platform: str  # a SIEM pack in platforms/packs/: elastic, defender_xdr, splunk, datadog, ...
    # mcp/direct: DRAFT runs queries itself. relay: the user's coding agent runs them on its own
    # MCP connection and submits results to `draft mcp` (no credentials in DRAFT).
    # Leave unset to infer: an `mcp:` or `direct:` block means connected, neither means relay.
    # `draft mcp --relay [names]` overrides it for one run.
    connection: Literal["mcp", "direct", "relay"] | None = None
    mcp: McpConfig | None = None
    direct: DirectConfig | None = None
    relay_hint: str | None = None  # e.g. "Run with the elastic MCP tool platform.core.execute_esql"
    # pySigma pipelines to apply, by registry name (see platforms/). Defaults per platform.
    pipelines: list[str] | None = None
    # Field mappings a human approved, applied by pySigma after the platform pipelines.
    field_mappings: dict[str, str] = Field(default_factory=dict)
    timestamp_field: str | None = None
    host_field: str | None = None
    user_field: str | None = None
    fleet_source: str | None = None
    # Narrow the fleet (the "% of hosts" denominator) by the rule's Sigma logsource product,
    # e.g. {windows: 'host.os.family == "windows"'} so Linux hosts don't count against a Windows rule.
    fleet_filters: dict[str, str] = Field(default_factory=dict)
    backtest_days: int = 7
    # End of every time window. Unset = now. Set it to assess a historical or replayed dataset,
    # e.g. "2026-07-28T00:00:00Z". `draft assess/mcp --as-of` overrides it.
    as_of: datetime | None = None
    logsources: dict[str, LogSource] = Field(default_factory=dict)
    limits: Limits = Field(default_factory=Limits)

    @field_validator("platform")
    @classmethod
    def _known_pack(cls, v):
        from .platforms.pack import available_packs
        if v not in available_packs():
            raise ValueError(f"no SIEM pack named {v!r}; installed: {', '.join(available_packs())}")
        return v

    @field_validator("as_of")
    @classmethod
    def _utc(cls, v):
        if v is None:
            return v
        return (v if v.tzinfo else v.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)

    def as_of_iso(self) -> str | None:
        return self.as_of.strftime("%Y-%m-%dT%H:%M:%SZ") if self.as_of else None

    @model_validator(mode="after")
    def _infer_connection(self):
        if self.connection is None:
            self.connection = "mcp" if self.mcp else "direct" if self.direct else "relay"
        return self

    def logsource_for(self, product: str | None, category: str | None, service: str | None) -> tuple[str, LogSource] | None:
        keys = [
            f"{product}/{category}" if product and category else None,
            f"{product}/{service}" if product and service else None,
            category, service, product,
        ]
        for k in keys:
            if k and k in self.logsources:
                return k, self.logsources[k]
        return None


Provider = Literal["anthropic", "bedrock", "openai", "openrouter", "ollama", "litellm"]

OPENROUTER_BASE_URL = "https://openrouter.ai/api/v1"


class ModelConfig(BaseModel):
    """Which model runs the agents in `draft assess`. `draft mcp` ignores this (your coding agent is the model).

    provider    anthropic | bedrock | openai | openrouter | ollama | litellm
    model_id    the provider's model name, e.g. claude-opus-5-5, gpt-5, anthropic/claude-opus-5-5 (OpenRouter)
    api_key     optional; defaults to the provider's usual env var (ANTHROPIC_API_KEY, OPENAI_API_KEY,
                OPENROUTER_API_KEY). Use ${VAR} to read another variable; never paste a key into a profile.
    base_url    any OpenAI-compatible endpoint (vLLM, LM Studio, Groq, Together, Azure OpenAI...)
                with provider `openai`; also overrides the Anthropic or OpenRouter endpoint.
    region      AWS region for bedrock (otherwise AWS_REGION / your AWS profile).
    host        Ollama host (default http://localhost:11434).
    params      extra provider-specific request params, passed through as-is.
    """

    provider: Provider = "anthropic"
    model_id: str = "claude-opus-5-5"
    max_tokens: int = 16000
    params: dict = Field(default_factory=dict)
    api_key: str | None = None
    base_url: str | None = None
    region: str | None = None
    host: str | None = None

    def override(self, spec: str) -> "ModelConfig":
        """Apply a `--model provider:model_id` override. Switching provider drops provider-specific settings
        (params, endpoint, key), since e.g. Anthropic's `output_config` would be rejected by OpenAI."""
        provider, _, model_id = spec.partition(":")
        if provider not in Provider.__args__:  # type: ignore[attr-defined]
            raise ValueError(f"unknown provider {provider!r}; use one of {', '.join(Provider.__args__)}")  # type: ignore[attr-defined]
        if not model_id:
            raise ValueError(f"--model needs a model id, e.g. {provider}:<model>")
        if provider == self.provider:
            return self.model_copy(update={"model_id": model_id})
        return ModelConfig(provider=provider, model_id=model_id, max_tokens=self.max_tokens)  # type: ignore[arg-type]


class Profile(BaseModel):
    # Optional KEY=VALUE file whose values fill ${VARS} below (real environment variables win).
    env_file: str | None = None
    targets: list[Target]
    model: ModelConfig = Field(default_factory=ModelConfig)

    def apply_as_of(self, as_of: str | None) -> None:
        if as_of:
            for t in self.targets:
                t.as_of = Target._utc(datetime.fromisoformat(as_of.replace("Z", "+00:00")))

    def apply_mode(self, relay: list[str] | None) -> None:
        """`--relay` with no names relays every target; with names, just those."""
        if relay is None:
            return
        names = relay or [t.name for t in self.targets]
        unknown = set(names) - {t.name for t in self.targets}
        if unknown:
            raise KeyError(f"no target named {sorted(unknown)}; have {[t.name for t in self.targets]}")
        for t in self.targets:
            if t.name in names:
                t.connection = "relay"

    def target(self, name: str) -> Target:
        for t in self.targets:
            if t.name == name:
                return t
        raise KeyError(f"no target named {name!r}; have {[t.name for t in self.targets]}")


PRESET_KEYS = ("transport", "url", "headers", "command", "args", "env", "query_tool", "query_arg", "extra_args")


def mcp_preset(platform: str, name: str) -> dict:
    from .platforms.pack import PACKS_DIR
    path = PACKS_DIR / platform / "mcp" / f"{name}.yaml"
    if not path.exists():
        have = sorted(p.stem for p in (PACKS_DIR / platform / "mcp").glob("*.yaml"))
        raise ValueError(f"no MCP preset {name!r} for {platform}; available: {have or 'none'}")
    return yaml.safe_load(path.read_text())


def mcp_presets(platform: str) -> dict[str, dict]:
    from .platforms.pack import PACKS_DIR
    return {p.stem: yaml.safe_load(p.read_text()) for p in sorted((PACKS_DIR / platform / "mcp").glob("*.yaml"))}


def _apply_presets(data: dict) -> dict:
    """Merge each target's MCP preset under its explicit settings, before ${VAR} expansion."""
    for t in data.get("targets", []):
        m = t.get("mcp")
        if isinstance(m, dict) and m.get("preset"):
            preset = mcp_preset(t["platform"], m["preset"])
            t["mcp"] = {**{k: v for k, v in preset.items() if k in PRESET_KEYS and k != "env"}, **m}
    return data


def load_profile(path: str | Path) -> Profile:
    data = _apply_presets(yaml.safe_load(Path(path).read_text()))
    env = {**(_read_env_file(data["env_file"]) if data.get("env_file") else {}), **os.environ}
    return Profile.model_validate(_expand_env(data, env))
