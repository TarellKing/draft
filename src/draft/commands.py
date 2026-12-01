"""The `draft` step commands: one guarded step of an assessment per call, state kept in the run directory.

An agent (Claude Code, Codex, a human at a shell) drives the
assessment by calling them; DRAFT still runs every query itself, through `QueryGuard`, on its own
connection, and computes every number. Each command prints one JSON object (log data wrapped as untrusted).

Per target the workflow is:

    start ─┬─ needs_translator ── schema / population / sources / logsource / sample / map ── translator-done ─┐
           ├─ needs_analyst ───── backtest / top / tune / fix-query / explore ── findings ─────────────────────┤
           └─ assessed | unsupported | unreachable | error  ◄─────────────────────────────────────────────────┘
    all targets done ── recommend ── facts ── (card writer writes narrative.json) ── card
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from pydantic import ValidationError
from sigma.collection import SigmaCollection

from . import __version__
from .adapters import SiemAdapter
from .adapters.base import SiemAdapter as _Base
from .card import (Ads, Card, MappingOut, TargetResult, TranslationOut, recommend, render_markdown)
from .config import load_profile
from .guardrails import GuardrailViolation, untrusted
from .metrics import pct
from .find import RuleNotFound, find_rule
from .home import NoProfile, cards_dir, default_profile
from .run import ANALYST, ASSESSED, DONE, ERROR, TRANSLATOR, UNREACHABLE, UNSUPPORTED, Run, RunError
from .session import QueryError, TargetRun, ToolStateError

STEP_ERRORS = (QueryError, GuardrailViolation, ToolStateError, ValueError, RunError, KeyError)


class Failed(Exception):
    """A step the agent asked for and DRAFT refused; reported as {"error": ...}, never a traceback."""


# ----------------------------------------------------------------- connections
def connect(target) -> SiemAdapter:
    """DRAFT's own connection to a target. An unreachable target is a finding, not a crash."""
    from .adapters import make_adapter
    try:
        return make_adapter(target)
    except Exception as e:
        class Down(_Base):
            def run(self, q, timeout_s, _e=e, **kw):
                raise RuntimeError(f"not connected: {_e}")
        return Down()


def _close(adapter) -> None:
    if adapter is not None and hasattr(adapter, "close"):
        try:
            adapter.close()
        except Exception:
            pass


def _abandon_pending(r: TargetRun, why: str) -> None:
    """Queries issued together (fleet + coverage) where an earlier one failed: close the rest as not run."""
    for qid in list(r.pending):
        r.guard.close(qid, 0, None, error=why)
    r.pending.clear()


# ----------------------------------------------------------------- what to do next
_TRANSLATOR_NEXT = ("translator: `draft show`, `draft schema <substr>`, `draft population <field>...`, "
                    "`draft map <field> <target_field> --reason .. --side-effect ..`; finish with `draft translator-done --notes ..`")
_DISCOVERY_NEXT = ("translator: `draft sources`, `draft logsource <index> [--filter ..] --reason ..`, `draft sample <field>`, "
                   "then map fields if needed; finish with `draft translator-done --notes ..`")
_ANALYST_NEXT = ("analyst: `draft show`, `draft backtest`, `draft top <field>`, "
                 "`draft tune <field> --exclude <value> --rationale .. --tradeoff ..`; finish with "
                 "`draft findings --level N --rationale .. --evasion .. --notes ..`")


def next_hint(status: str, r: TargetRun | None = None) -> str:
    if status == TRANSLATOR:
        return _DISCOVERY_NEXT if r is not None and r.needs_logsource() else _TRANSLATOR_NEXT
    if status == ANALYST:
        return _ANALYST_NEXT
    return "done for this target"


def _run_next(run: Run) -> str:
    st = run.statuses()
    todo = [n for n, s in st.items() if s["status"] not in DONE]
    if todo:
        return f"targets still open: {todo}"
    return "all targets done: `draft recommend`, then `draft facts` for the card writer, then `draft card --narrative ..`"


# ----------------------------------------------------------------- start
def _classify_after_coverage(r: TargetRun) -> tuple[str, str | None]:
    if r.source_empty():
        return ASSESSED, r.empty_source_reason()
    gaps = r.needs_translator()
    if gaps and r.translator_notes is None:
        return TRANSLATOR, f"fields missing or empty after pySigma mapping: {gaps}"
    return ANALYST, None


def _start_target(r: TargetRun) -> tuple[str, str | None]:
    if r.do_probe()["tier"] < 1:
        r.error = f"capability probe failed: {r.probe.get('error')}"
        return UNREACHABLE, r.error
    tr = r.do_translate()
    if not tr.supported and tr.needs_logsource and r.platform.supports_discovery:
        return TRANSLATOR, f"no index mapped for logsource {tr.needs_logsource['key']}"
    if not tr.supported:
        return UNSUPPORTED, f"pySigma cannot translate this rule: {tr.unsupported_reason}"
    try:
        r.measure_coverage()
    except Exception as e:
        _abandon_pending(r, "not run: an earlier query failed")
        r.error = str(e)
        return ERROR, r.error
    return _classify_after_coverage(r)


def start(rule: str, profile_path: str | None = None, only: list[str] | None = None, as_of: str | None = None,
          runs_dir: Path | None = None) -> dict:
    """`rule` is a local path or a GitHub URL to a Sigma rule."""
    try:
        path, source_url = find_rule(rule)
        profile_path = default_profile(profile_path)
    except (RuleNotFound, NoProfile) as e:
        raise Failed(str(e)) from e
    rule = str(path)
    SigmaCollection.from_yaml(path.read_text())  # fail fast on a broken rule
    profile = load_profile(profile_path)
    profile.apply_as_of(as_of)
    targets = [t for t in profile.targets if not only or t.name in only]
    if not targets:
        raise Failed(f"no targets selected; profile has {[t.name for t in profile.targets]}")
    run = Run.create(rule, profile_path, [t.name for t in targets], as_of, runs_dir, source_url=source_url)
    out = []
    for t in targets:
        adapter = connect(t)
        try:
            r = TargetRun(t, adapter, run.rule_yaml)
            status, reason = _start_target(r)
            run.save(r, status, reason)
        finally:
            _close(adapter)
        out.append({"target": t.name, "role": t.role, "platform": t.platform, "status": status,
                    "reason": reason, "next": next_hint(status, r)})
    r0 = SigmaCollection.from_yaml(path.read_text()).rules[0]
    return {"run": str(run.dir), "rule": rule, **({"source_url": source_url} if source_url else {}), "title": r0.title,
            "logsource": {k: v for k, v in (("product", r0.logsource.product), ("category", r0.logsource.category),
                                            ("service", r0.logsource.service)) if v},
            "targets": out, "next": _run_next(run)}


# ----------------------------------------------------------------- one step on one target
def _step(run: Run, name: str | None, allowed: set[str] | None,
          fn: Callable[[TargetRun], tuple[dict, str | None, str | None]], *, needs_connection: bool = True) -> dict:
    name = run.resolve_target(name)
    with run.lock(name):
        snap = run.read(name)
        status = snap.get("status")
        if allowed is not None and status not in allowed:
            raise Failed(f"`{name}` is {status!r}; this command needs {sorted(allowed)}. {next_hint(status)}")
        target = run.profile().target(name)
        adapter = connect(target) if needs_connection else None
        try:
            r, _ = run.load(name, adapter)
            try:
                out, new_status, reason = fn(r)
            except STEP_ERRORS as e:
                _abandon_pending(r, f"not run: {str(e)[:120]}")
                run.save(r, status, snap.get("status_reason"))  # keep the query log and budget spent
                raise Failed(str(e)) from e
            final = new_status or status
            run.save(r, final, reason if new_status else snap.get("status_reason"))
        finally:
            _close(adapter)
    if isinstance(out, dict) and "untrusted" not in out:
        out = {**out, "target": name, "status": final}
        if new_status:
            out["next"] = next_hint(final, r) if final not in DONE else _run_next(run)
    return out


def show(run: Run, name: str | None) -> dict:
    """Everything an agent needs to work on one target: translation, coverage, manifest, rule, status."""
    def fn(r: TargetRun):
        st = run.read(r.target.name)
        lim = r.target.limits
        out = {
            "status": st.get("status"), "status_reason": st.get("status_reason"),
            "next": next_hint(st.get("status"), r),
            "manifest": {"target": r.target.name, "role": r.target.role, "platform": r.target.platform,
                         "dialect": r.platform.dialect, "capability_tier": r.capability_tier,
                         "probe_latency_s": r.probe.get("latency_s"),
                         "query_budget_remaining": lim.max_queries - r.guard.queries_run,
                         "explore_row_cap": 50, "backtest_window_days": r.target.backtest_days,
                         "probe_window_days": lim.probe_window_days,
                         "supports_discovery": r.platform.supports_discovery},
            "translation": r.translation_view() if r.translation else None,
            "coverage": r.coverage_summary() if r.translation else None,
            "backtest": r.backtest, "tuning_tests": [t.model_dump() for t in r.tuning_tests],
            "rule_yaml": r.rule_yaml,
        }
        return out, None, None
    return _step(run, name, None, fn, needs_connection=False)


# ---- translator ----
def schema(run: Run, name: str | None, contains: str) -> dict:
    return _step(run, name, {TRANSLATOR}, lambda r: ({"untrusted": {"matches": r.search_schema(contains)}}, None, None),
                 needs_connection=False)


def population(run: Run, name: str | None, fields: list[str]) -> dict:
    return _step(run, name, {TRANSLATOR}, lambda r: (r.execute(r.plan_population(fields)), None, None))


def sources(run: Run, name: str | None) -> dict:
    return _step(run, name, {TRANSLATOR}, lambda r: (r.execute(r.plan_sources()), None, None))


def sample(run: Run, name: str | None, field_name: str) -> dict:
    return _step(run, name, {TRANSLATOR}, lambda r: (r.execute(r.plan_sample(field_name)), None, None))


def logsource(run: Run, name: str | None, index: str, filter: str | None, reason: str) -> dict:
    def fn(r: TargetRun):
        out = r.execute(r.plan_logsource(index, filter or "", reason))
        if "accepted" in out and r.translation.supported:
            out["coverage"] = r.measure_coverage()
        return out, None, None
    return _step(run, name, {TRANSLATOR}, fn)


def map_field(run: Run, name: str | None, source_field: str, target_field: str, reason: str, side_effect: str) -> dict:
    def fn(r: TargetRun):
        r.apply_mapping(source_field, target_field, reason, side_effect)
        if r.translation.supported:
            r.measure_coverage()
        return {"translation": r.translation_view(), "coverage": r.coverage_summary()}, None, None
    return _step(run, name, {TRANSLATOR}, fn)


def translator_done(run: Run, name: str | None, notes: str) -> dict:
    def fn(r: TargetRun):
        if not notes.strip():
            raise ValueError("say what you changed and what remains unresolved")
        r.translator_notes = notes
        if not r.translation or not r.translation.supported:
            reason = r.translation.unsupported_reason if r.translation else "not translated"
            return {"translation": "unsupported", "reason": reason}, UNSUPPORTED, reason
        if not r.coverage:
            try:
                r.measure_coverage()
            except Exception as e:
                _abandon_pending(r, "not run: an earlier query failed")
                r.error = str(e)
                return {"error": r.error}, ERROR, r.error
        status, reason = _classify_after_coverage(r)
        return {"coverage": r.coverage_summary()}, status, reason
    return _step(run, name, {TRANSLATOR}, fn)


# ---- analyst ----
_FIX_HINT = ("pySigma's query does not run on this target. If you can see why (escaping, a function this dialect "
             "lacks), propose a corrected condition with `draft fix-query --condition .. --reason ..`; DRAFT runs it "
             "and the card shows both for approval. Otherwise report it in `draft findings`.")


def _widen(r: TargetRun, out: dict) -> dict:
    if out.get("widen"):
        try:
            out = r.execute(r.plan_backtest("full"))
        except QueryError:
            out = {**r.backtest, "window_days": r.window_days}
    return {**out, "window_note": r.window_note}


def backtest(run: Run, name: str | None) -> dict:
    def fn(r: TargetRun):
        try:
            out = r.execute(r.plan_backtest("probe"))
        except QueryError as e:
            out = {"error": str(e)}
            if r.pysigma_error and not r.query_fix:
                out["next"] = _FIX_HINT
            return out, None, None
        return _widen(r, out), None, None
    return _step(run, name, {ANALYST}, fn)


def top(run: Run, name: str | None, field_name: str) -> dict:
    return _step(run, name, {ANALYST}, lambda r: (r.execute(r.plan_top(field_name)), None, None))


def tune(run: Run, name: str | None, field_name: str, exclude: list[str], rationale: str, tradeoff: str) -> dict:
    return _step(run, name, {ANALYST},
                 lambda r: (r.execute(r.plan_tuning(field_name, exclude, rationale, tradeoff)), None, None))


def fix_query(run: Run, name: str | None, condition: str, reason: str) -> dict:
    def fn(r: TargetRun):
        out = r.execute(r.plan_query_fix(condition, reason))
        return {**_widen(r, out), "query_fix": r.query_fix}, None, None
    return _step(run, name, {ANALYST}, fn)


def explore(run: Run, name: str | None, query: str, purpose: str) -> dict:
    return _step(run, name, {ANALYST}, lambda r: (r.execute(r.plan_explore(query, purpose)), None, None))


def findings(run: Run, name: str | None, level: int, rationale: str, evasions: list[str], notes: str) -> dict:
    def fn(r: TargetRun):
        if not 1 <= level <= 5:
            raise ValueError("robustness level is 1-5 (Summiting the Pyramid)")
        s = r.set_findings(level, rationale, evasions, notes)
        return {"verdict": s.verdict.value, "reasons": s.verdict_reasons}, ASSESSED, None
    return _step(run, name, {ANALYST}, fn)


# ----------------------------------------------------------------- results, recommendation, card
def _translation_out(r: TargetRun) -> TranslationOut | None:
    tr = r.translation
    if not tr:
        return None
    return TranslationOut(backend=tr.backend, pipelines=tr.pipelines, supported=tr.supported,
                          unsupported_reason=tr.unsupported_reason,
                          source=tr.source.name if tr.source else None,
                          baseline_condition=tr.baseline_condition, condition=tr.condition,
                          mappings=[MappingOut(**m.__dict__) for m in tr.mappings],
                          absent_fields=tr.absent_fields, accepted_gaps=r.accepted_gaps,
                          translator_notes=r.translator_notes,
                          query=r.platform.deploy_query(tr.source, r.condition()) if tr.supported and tr.source else None,
                          logsource=r.proposed_logsource,
                          pysigma_query=r.platform.deploy_query(tr.source, tr.condition) if r.query_fix else None,
                          query_fix=r.query_fix)


def to_result(r: TargetRun, status: str) -> TargetResult:
    bt = r.backtest or {}
    return TargetResult(
        name=r.target.name, role=r.target.role, platform=r.target.platform,
        capability_tier=r.capability_tier, status=status, error=r.error,
        translation=_translation_out(r), window_days=r.window_days, window_note=r.window_note,
        window_label=r.window_label() if r.backtest else None,
        fleet_hosts=r.fleet_hosts, logsource_hosts=r.logsource_hosts,
        logsource_hosts_pct=pct(r.logsource_hosts or 0, r.fleet_hosts) if r.fleet_hosts else None,
        field_coverage=list(r.coverage.values()), hits=bt.get("hits"),
        hits_per_1k_hosts_per_day=bt.get("hits_per_1k_hosts_per_day"),
        hits_per_day=bt.get("hits_per_day"), hostless=r.hostless(),
        distinct_hosts=bt.get("distinct_hosts"), distinct_users=bt.get("distinct_users"),
        tuning_fields=list(r.tuning_fields.values()), tuning_tests=r.tuning_tests,
        scores=r.scores() if status == ASSESSED and (r.coverage or r.source_empty()) else None,
        robustness=r.robustness, analyst_notes=r.analyst_notes, query_log=r.guard.log,
    )


def results(run: Run) -> list[TargetResult]:
    st = run.statuses()
    open_ = [n for n, s in st.items() if s["status"] not in DONE]
    if open_:
        raise Failed(f"targets not finished yet: {open_}")
    out = []
    for n in run.target_names():
        r, snap = run.load(n, None)
        out.append(to_result(r, snap["status"]))
    return out


def recommend_cmd(run: Run) -> dict:
    res = results(run)
    d = recommend(res)
    return {"deployment": d.model_dump(mode="json"),
            "targets": [{"target": t.name, "status": t.status,
                         "verdict": t.verdict.value} for t in res]}


def facts(run: Run) -> str:
    """The card writer's only input. Log-derived content is wrapped as untrusted."""
    res = results(run)
    return untrusted({
        "rule_yaml": run.rule_yaml,
        "deployment": recommend(res).model_dump(mode="json"),
        "targets": [t.model_dump(exclude={"query_log"}, mode="json") for t in res],
    })


class Narrative(Ads):
    summary: str


def narrative_schema() -> dict:
    return Narrative.model_json_schema()


def card(run: Run, narrative_path: str, out_dir: str | None = None, model: str = "unknown") -> dict:
    res = results(run)
    try:
        n = Narrative.model_validate_json(Path(narrative_path).read_text())
    except ValidationError as e:
        raise Failed(f"narrative does not match the schema (see `draft card --schema`): {e}") from e
    rule = SigmaCollection.from_yaml(run.rule_yaml).rules[0]
    c = Card(
        draft_version=__version__, rule_title=rule.title, rule_id=str(rule.id) if rule.id else None,
        rule_path=run.rule_path, level=rule.level.name.lower() if rule.level else None,
        tags=[str(t) for t in rule.tags], model=model,
        generated_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        targets=res, deployment=recommend(res), ads=Ads(**n.model_dump(exclude={"summary"})),
        summary=n.summary, rule_yaml=run.rule_yaml,
    )
    out = Path(out_dir) if out_dir else cards_dir()
    out.mkdir(parents=True, exist_ok=True)
    stem = Path(run.rule_path).stem
    (out / f"{stem}.json").write_text(c.model_dump_json(indent=2))
    (out / f"{stem}.md").write_text(render_markdown(c))
    (run.dir / "card.json").write_text(c.model_dump_json(indent=2))
    d = c.deployment
    head = (f"Deploy on: {', '.join(d.recommended)}" if d.ready else
            f"Not ready. Best fit: {', '.join(d.recommended)}" if d.recommended else "Not deployable anywhere yet")
    return {"card": str(out / f"{stem}.md"), "json": str(out / f"{stem}.json"), "headline": head,
            "deployment": d.model_dump(mode="json")}


def status(run: Run) -> dict:
    return {"run": str(run.dir), "rule": run.rule_path,
            "targets": [{"target": n, **s, "next": next_hint(s["status"])} for n, s in run.statuses().items()],
            "next": _run_next(run)}


def render(out) -> str:
    """One JSON object per command; anything from log data is wrapped as untrusted."""
    if isinstance(out, str):
        return out
    if isinstance(out, dict) and "untrusted" in out:
        return untrusted(out["untrusted"])
    return json.dumps(out, default=str, indent=1)

