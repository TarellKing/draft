"""A run on disk, so an assessment can be carried out by separate `draft` commands.

    ~/.draft/runs/<rule-stem>-<utc-ts>/     (see home.py)
      run.json              rule path, profile path, as_of, targets, created
      rule.yml              the rule as assessed
      targets/<name>.json   one TargetRun snapshot per target (decisions, measurements, query log, budget)
      narrative.json        written by the card writer, read by `draft card`

What is saved is what the run decided and measured. The translation itself is never saved: on load it is
recomputed by pySigma from the rule, the profile and the saved mappings, so a snapshot can't carry a
hand-edited query. Credentials are never saved: the target is re-read from the profile each time, and only
run-scoped overrides (a verified log source, `as_of`) are stored.
"""

from __future__ import annotations

import fcntl
import json
import os
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from . import __version__, home
from .card import FieldCoverage, Robustness, TuningField, TuningTest
from .config import LogSource, Profile, Target, load_profile
from .session import TargetRun
from .translate import Mapping, translate


# Per-target workflow state. Commands check it so the agents can only take the next legal step.
NEW, TRANSLATOR, ANALYST = "new", "needs_translator", "needs_analyst"
ASSESSED, UNSUPPORTED, UNREACHABLE, ERROR = "assessed", "unsupported", "unreachable", "error"
DONE = {ASSESSED, UNSUPPORTED, UNREACHABLE, ERROR}

_SCALARS = ("capability_tier", "probe", "translator_notes", "_schema", "schema_tried", "accepted_gaps",
            "proposed_logsource", "pysigma_error", "query_fix", "fleet_hosts", "logsource_events",
            "logsource_hosts", "window_days", "window_note", "backtest", "analyst_notes", "error")


class RunError(Exception):
    pass


# ----------------------------------------------------------------- snapshot / restore
def snapshot(r: TargetRun, status: str, reason: str | None = None) -> dict:
    if r.pending:
        raise RunError(f"{r.target.name}: cannot save with queries in flight {sorted(r.pending)}")
    out = {k: getattr(r, k) for k in _SCALARS}
    out.update(
        status=status, status_reason=reason,
        coverage_issued_for=list(r.coverage_issued_for) if r.coverage_issued_for else None,
        proposed=[m.__dict__ for m in r.proposed],
        coverage={k: v.model_dump() for k, v in r.coverage.items()},
        tuning_fields={k: v.model_dump() for k, v in r.tuning_fields.items()},
        tuning_tests=[t.model_dump() for t in r.tuning_tests],
        robustness=r.robustness.model_dump() if r.robustness else None,
        logsources={k: v.model_dump() for k, v in r.target.logsources.items()},
        guard={"queries_run": r.guard.queries_run, "log": r.guard.log},
        translated=r.translation is not None,
    )
    return out


def restore(target: Target, adapter, rule_yaml: str, snap: dict) -> TargetRun:
    target = target.model_copy(deep=True)
    # A log source the translator verified this run applies to this run only, never to the profile.
    target.logsources = {k: LogSource(**v) for k, v in snap.get("logsources", {}).items()} or target.logsources
    r = TargetRun(target, adapter, rule_yaml)
    for k in _SCALARS:
        setattr(r, k, snap.get(k))
    r.accepted_gaps = r.accepted_gaps or {}
    r.capability_tier = r.capability_tier or 0
    r.probe = r.probe or {}
    r.schema_tried = bool(r.schema_tried)
    r.coverage_issued_for = tuple(snap["coverage_issued_for"]) if snap.get("coverage_issued_for") else None
    r.proposed = [Mapping(**m) for m in snap.get("proposed", [])]
    r.coverage = {k: FieldCoverage(**v) for k, v in snap.get("coverage", {}).items()}
    r.tuning_fields = {k: TuningField(**v) for k, v in snap.get("tuning_fields", {}).items()}
    r.tuning_tests = [TuningTest(**t) for t in snap.get("tuning_tests", [])]
    r.robustness = Robustness(**snap["robustness"]) if snap.get("robustness") else None
    g = snap.get("guard") or {}
    r.guard.queries_run, r.guard.log = int(g.get("queries_run", 0)), list(g.get("log", []))
    if snap.get("translated"):
        # Recompute, never load, the translation: pySigma from the rule + profile + saved mappings.
        # Not do_translate(): that resets the measurements this snapshot holds.
        r.translation = translate(rule_yaml, r.platform, r.proposed, schema_lookup=r._known_schema)
    return r


# ----------------------------------------------------------------- the run directory
@dataclass
class Run:
    dir: Path
    meta: dict

    # ---- create / open ----
    @classmethod
    def create(cls, rule_path: str, profile_path: str, targets: list[str], as_of: str | None,
               runs_dir: Path | None = None, source_url: str | None = None) -> "Run":
        runs_dir = runs_dir or home.runs_dir()
        rule = Path(rule_path).resolve()
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        d = runs_dir / f"{rule.stem}-{ts}"
        (d / "targets").mkdir(parents=True)
        (d / "rule.yml").write_text(rule.read_text())
        meta = {"draft_version": __version__, "rule_path": str(rule), "profile": str(Path(profile_path).resolve()),
                "as_of": as_of, "targets": targets, "created": ts, "source_url": source_url}
        (d / "run.json").write_text(json.dumps(meta, indent=2))
        return cls(d, meta)

    @classmethod
    def open(cls, run: str | None = None, runs_dir: Path | None = None) -> "Run":
        runs_dir = runs_dir or home.runs_dir()
        if run:
            d = Path(run)
            if not d.is_dir():
                d = runs_dir / run
        else:
            runs = sorted((p for p in runs_dir.glob("*/run.json")), key=lambda p: p.stat().st_mtime) \
                if runs_dir.is_dir() else []
            if not runs:
                raise RunError("no runs yet: start one with `draft start <rule>`")
            d = runs[-1].parent
        if not (d / "run.json").exists():
            raise RunError(f"{d} is not a DRAFT run directory")
        return cls(d, json.loads((d / "run.json").read_text()))

    # ---- inputs ----
    @property
    def rule_yaml(self) -> str:
        return (self.dir / "rule.yml").read_text()

    @property
    def rule_path(self) -> str:
        return self.meta["rule_path"]

    def profile(self) -> Profile:
        p = load_profile(self.meta["profile"])
        p.apply_as_of(self.meta.get("as_of"))
        return p

    def target_names(self) -> list[str]:
        return list(self.meta["targets"])

    def resolve_target(self, name: str | None) -> str:
        names = self.target_names()
        if name:
            if name not in names:
                raise RunError(f"no target {name!r} in this run; have {names}")
            return name
        if len(names) == 1:
            return names[0]
        raise RunError(f"this run has several targets {names}; pass --target")

    # ---- per-target state ----
    def _path(self, name: str) -> Path:
        return self.dir / "targets" / f"{name}.json"

    def read(self, name: str) -> dict:
        p = self._path(name)
        return json.loads(p.read_text()) if p.exists() else {"status": NEW}

    def write(self, name: str, snap: dict) -> None:
        p = self._path(name)
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(snap, indent=2, default=str))
        os.replace(tmp, p)

    @contextmanager
    def lock(self, name: str) -> Iterator[None]:
        """One command at a time per target (subagents may work on different targets in parallel)."""
        with open(self.dir / "targets" / f".{name}.lock", "w") as fh:
            fcntl.flock(fh, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(fh, fcntl.LOCK_UN)

    def load(self, name: str, adapter) -> tuple[TargetRun, dict]:
        snap = self.read(name)
        target = self.profile().target(name)
        return restore(target, adapter, self.rule_yaml, snap), snap

    def save(self, r: TargetRun, status: str, reason: str | None = None) -> None:
        self.write(r.target.name, snapshot(r, status, reason))

    def statuses(self) -> dict[str, dict]:
        return {n: {"status": (s := self.read(n)).get("status", NEW), "reason": s.get("status_reason")}
                for n in self.target_names()}
