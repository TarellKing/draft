"""DRAFT's home: where your setup is remembered and where runs and cards go, whatever directory you work in.

    ~/.draft/                 (or $DRAFT_HOME)
      config.yaml             profile: the profile `draft init` wrote
      rules/                  rules fetched from GitHub URLs
      runs/<rule>-<ts>/       one directory per assessment
      cards/<rule>.{md,json}  the cards

So a defender can sit in a SigmaHQ checkout and type `/draft okta mfa reset`: no profile path, nothing written
into the checkout.
"""

from __future__ import annotations

import os
from pathlib import Path

import yaml


def home() -> Path:
    return Path(os.environ.get("DRAFT_HOME") or Path.home() / ".draft").expanduser()


def runs_dir() -> Path:
    return home() / "runs"


def cards_dir() -> Path:
    return home() / "cards"


def load_config() -> dict:
    p = home() / "config.yaml"
    try:
        return yaml.safe_load(p.read_text()) or {}
    except (OSError, yaml.YAMLError):
        return {}


def save_config(**updates) -> Path:
    cfg = {**load_config(), **{k: v for k, v in updates.items() if v is not None}}
    p = home() / "config.yaml"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(yaml.safe_dump(cfg, sort_keys=False))
    return p


class NoProfile(Exception):
    pass


def default_profile(explicit: str | None = None) -> str:
    """--profile, else $DRAFT_PROFILE, else the one `draft init` remembered."""
    p = explicit or os.environ.get("DRAFT_PROFILE") or load_config().get("profile")
    if not p:
        raise NoProfile("no SIEM/EDR profile yet: run `draft init` (or `draft config --profile <file>`)")
    if not Path(p).expanduser().exists():
        raise NoProfile(f"profile {p} not found: run `draft init` or `draft config --profile <file>`")
    return str(Path(p).expanduser())


def secret_paths() -> list[Path]:
    """Files that hold or point at keys: the remembered profile and its env_file. Agents may not read them."""
    out = []
    try:
        prof = Path(default_profile()).resolve()
    except NoProfile:
        return out
    out.append(prof)
    try:
        env = (yaml.safe_load(prof.read_text()) or {}).get("env_file")
    except (OSError, yaml.YAMLError):
        env = None
    if env:
        out.append(Path(env).expanduser().resolve())
    return out
