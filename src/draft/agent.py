"""Orchestration (code) and the three Strands sub-agents.

  for each target (SIEM, EDR):
      probe → pySigma translate → measure coverage            (code)
      if a field is missing/empty: Translator agent            (schema-only tools)
      Analyst agent                                            (guarded query tools)
  recommend where to deploy                                    (code)
  Writer agent → ADS narrative                                 (no data tools)
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from sigma.collection import SigmaCollection
from strands import Agent, tool

from . import __version__
from .adapters import SiemAdapter
from .card import (Ads, Card, MappingOut, TargetResult, TranslationOut,
                   recommend)
from .config import OPENROUTER_BASE_URL, ModelConfig, Profile
from .guardrails import untrusted
from .metrics import pct
from .scoring import FRAMEWORK_DIR
from .session import TargetRun, analyst_tools, translator_tools

Log = Callable[[str], None]


_EXTRA = {"ollama": "ollama", "litellm": "litellm"}  # providers whose SDK is an optional extra


def build_model(cfg: ModelConfig):
    try:
        return _build_model(cfg)
    except ImportError as e:
        extra = _EXTRA.get(cfg.provider)
        if not extra:
            raise
        raise RuntimeError(f"provider {cfg.provider!r} needs an optional dependency: "
                           f"run `uv sync --extra {extra}` ({e})") from e


def _build_model(cfg: ModelConfig):
    client_args = {k: v for k, v in {"api_key": cfg.api_key, "base_url": cfg.base_url}.items() if v}
    if cfg.provider == "anthropic":
        from strands.models.anthropic import AnthropicModel
        return AnthropicModel(client_args=client_args or None, model_id=cfg.model_id,
                              max_tokens=cfg.max_tokens, params=cfg.params or None)
    if cfg.provider == "bedrock":
        from strands.models.bedrock import BedrockModel
        return BedrockModel(model_id=cfg.model_id, max_tokens=cfg.max_tokens, region_name=cfg.region,
                            **cfg.params)
    if cfg.provider in ("openai", "openrouter"):
        from strands.models.openai import OpenAIModel
        if cfg.provider == "openrouter":
            client_args.setdefault("base_url", OPENROUTER_BASE_URL)
            client_args.setdefault("api_key", os.environ.get("OPENROUTER_API_KEY"))
            if not client_args["api_key"]:
                raise RuntimeError("provider 'openrouter' needs OPENROUTER_API_KEY (or model.api_key in the profile)")
            limit = {"max_tokens": cfg.max_tokens}
        else:
            # OpenAI's reasoning models reject max_tokens; OpenAI-compatible servers (base_url) expect it.
            limit = {"max_tokens" if cfg.base_url else "max_completion_tokens": cfg.max_tokens}
        return OpenAIModel(client_args=client_args or None, model_id=cfg.model_id,
                           params={**limit, **cfg.params})
    if cfg.provider == "ollama":
        from strands.models.ollama import OllamaModel
        return OllamaModel(host=cfg.host or "http://localhost:11434", model_id=cfg.model_id)
    if cfg.provider == "litellm":
        from strands.models.litellm import LiteLLMModel
        return LiteLLMModel(client_args=client_args or None, model_id=cfg.model_id,
                            params={"max_tokens": cfg.max_tokens, **cfg.params})
    raise ValueError(f"unknown provider {cfg.provider}")


def _docs(*names: str) -> str:
    out = []
    for n in names:
        p = FRAMEWORK_DIR / n
        if p.exists():
            out.append(f'<framework_doc name="{n}">\n{p.read_text()}\n</framework_doc>')
    return "\n\n".join(out)


def _manifest(r: TargetRun) -> str:
    t, lim = r.target, r.target.limits
    return (f"<capability_manifest>\ntarget: {t.name}\nrole: {t.role}\nplatform: {t.platform}\n"
            f"dialect: {r.platform.dialect}\ncapability_tier: {r.capability_tier}\n"
            f"probe_latency_s: {r.probe.get('latency_s')}\nquery_budget_remaining: "
            f"{lim.max_queries - r.guard.queries_run}\nexplore_row_cap: 50\n"
            f"backtest_window_days: {t.backtest_days} (probe {lim.probe_window_days})\n</capability_manifest>")


def _run_agent(model_cfg: ModelConfig, system: str, tools: list, task: str, done: Callable[[], bool],
               nudge: str, log: Log, label: str) -> None:
    agent = Agent(model=build_model(model_cfg), system_prompt=system, tools=tools,
                  callback_handler=_printer(log, label))
    agent(task)
    if not done():
        agent(nudge)


def _printer(log: Log, label: str):
    last = {"name": None}
    def cb(**kw):
        name = (kw.get("current_tool_use") or {}).get("name")
        if name and name != last["name"]:
            log(f"  [{label}] → {name}")
            last["name"] = name
    return cb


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
        capability_tier=r.capability_tier, executed_by=r.executed_by, status=status, error=r.error,
        translation=_translation_out(r), window_days=r.window_days, window_note=r.window_note,
        window_label=r.window_label() if r.backtest else None,
        fleet_hosts=r.fleet_hosts, logsource_hosts=r.logsource_hosts,
        logsource_hosts_pct=pct(r.logsource_hosts or 0, r.fleet_hosts) if r.fleet_hosts else None,
        field_coverage=list(r.coverage.values()), hits=bt.get("hits"),
        hits_per_1k_hosts_per_day=bt.get("hits_per_1k_hosts_per_day"),
        hits_per_day=bt.get("hits_per_day"), hostless=r.hostless(),
        distinct_hosts=bt.get("distinct_hosts"), distinct_users=bt.get("distinct_users"),
        tuning_fields=list(r.tuning_fields.values()), tuning_tests=r.tuning_tests,
        scores=r.scores() if status == "assessed" and (r.coverage or r.source_empty()) else None,
        robustness=r.robustness, analyst_notes=r.analyst_notes, query_log=r.guard.log,
    )


def assess_target(r: TargetRun, model_cfg: ModelConfig, log: Log) -> TargetResult:
    name = r.target.name
    if r.adapter is None:
        r.error = "relay target: its queries are run by your coding agent through `draft mcp`"
        return to_result(r, "error")
    if r.do_probe()["tier"] < 1:
        r.error = f"capability probe failed: {r.probe.get('error')}"
        return to_result(r, "unreachable")

    tr = r.do_translate()
    if not tr.supported and tr.needs_logsource and r.platform.supports_discovery:
        need = tr.needs_logsource
        log(f"  [{name}] no index mapped for logsource {need['key']} → translator (discover + verify)")
        _run_agent(
            model_cfg,
            system=(f"You are DRAFT's translator for target `{name}`.\n{_manifest(r)}\n\n"
                    + _docs("translate.md", f"siem/{r.target.platform}.md", "safety.md")),
            tools=translator_tools(r),
            task=(f"No index on `{name}` is mapped for this rule's Sigma logsource {need}. Follow translate.md: "
                  "list_sources, propose_logsource (DRAFT verifies it has events), then map the rule's fields "
                  "with search_schema / check_population / sample_values / propose_mapping. Finish with "
                  "finish_translation."),
            done=lambda: r.translator_notes is not None,
            nudge="Call finish_translation now.", log=log, label=f"{name}/translator",
        )
        tr = r.translation
    if not tr.supported:
        log(f"  [{name}] pySigma cannot translate this rule: {tr.unsupported_reason}")
        return to_result(r, "unsupported")
    try:
        r.measure_coverage()
    except Exception as e:
        r.error = str(e)
        return to_result(r, "error")

    if r.source_empty():
        log(f"  [{name}] {r.empty_source_reason()}")
        return to_result(r, "assessed")

    gaps = r.needs_translator()
    if gaps and r.translator_notes is None:
        log(f"  [{name}] fields missing or empty after pySigma mapping: {gaps} → translator")
        _run_agent(
            model_cfg,
            system=(f"You are DRAFT's translator for target `{name}`.\n{_manifest(r)}\n\n"
                    + _docs("translate.md", f"siem/{r.target.platform}.md", "safety.md")),
            tools=translator_tools(r),
            task=f"These fields are missing or never populated on `{name}`: {gaps}. Follow translate.md.",
            done=lambda: r.translator_notes is not None,
            nudge="Call finish_translation now.", log=log, label=f"{name}/translator",
        )
        if not r.translation.supported:
            return to_result(r, "unsupported")

    _run_agent(
        model_cfg,
        system=(f"You are DRAFT's analyst for target `{name}`. Your tools measure; you interpret. "
                "Never state a number a tool did not return.\n"
                f"{_manifest(r)}\n\n"
                + _docs("analyze.md", "metrics.md", "stp.md", f"siem/{r.target.platform}.md", "safety.md")),
        tools=analyst_tools(r),
        task=f"Assess this rule on `{name}`. Start with get_context. Finish with submit_findings.",
        done=lambda: r.robustness is not None,
        nudge="Call submit_findings now with what you measured.", log=log, label=f"{name}/analyst",
    )
    return to_result(r, "assessed")


def write_card(rule_path: str, rule_yaml: str, results: list[TargetResult], model_cfg: ModelConfig,
               log: Log) -> Card:
    rule = SigmaCollection.from_yaml(rule_yaml).rules[0]
    deployment = recommend(results)
    holder: dict = {}

    @tool
    def finalize_card(summary: str, goal: str, categorization: str, strategy_abstract: str,
                      technical_context: str, blind_spots: list[str], false_positives: list[str],
                      validation: str, priority: str, response: list[str]) -> str:
        """Write the card's narrative. Verdicts and the deploy recommendation are already computed. Call once.

        Args:
            summary: Two sentences: what the rule needs, and where it fits in this environment.
            goal: ADS goal.
            categorization: ATT&CK tactic/technique IDs.
            strategy_abstract: How the detection works, in plain words.
            technical_context: Data sources and fields per target, citing coverage numbers.
            blind_spots: Blind spots and assumptions per target, including measured gaps and evasions.
            false_positives: Benign sources, naming measured top values.
            validation: How to produce a true positive (e.g. an Atomic Red Team test).
            priority: Suggested severity and why.
            response: 3-6 triage steps.
        """
        holder["ads"] = Ads(goal=goal, categorization=categorization, strategy_abstract=strategy_abstract,
                            technical_context=technical_context, blind_spots=blind_spots,
                            false_positives=false_positives, validation=validation, priority=priority,
                            response=response)
        holder["summary"] = summary
        return "saved"

    facts = {
        "rule_yaml": rule_yaml,
        "deployment": deployment.model_dump(),
        "targets": [t.model_dump(exclude={"query_log"}, mode="json") for t in results],
    }
    _run_agent(
        model_cfg,
        system="You are DRAFT's card writer.\n\n" + _docs("ads-card.md", "safety.md"),
        tools=[finalize_card],
        task=("Write the ADS narrative for this assessment from the facts below. Cite numbers exactly "
              "as given; do not compute new ones.\n\n" + untrusted(facts)),
        done=lambda: "ads" in holder, nudge="Call finalize_card now.", log=log, label="writer",
    )
    if "ads" not in holder:
        raise RuntimeError("the card writer finished without calling finalize_card")
    return Card(
        draft_version=__version__, rule_title=rule.title, rule_id=str(rule.id) if rule.id else None,
        rule_path=rule_path, level=rule.level.name.lower() if rule.level else None,
        tags=[str(t) for t in rule.tags], model=f"{model_cfg.provider}:{model_cfg.model_id}",
        generated_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        targets=results, deployment=deployment, ads=holder["ads"], summary=holder["summary"],
        rule_yaml=rule_yaml,
    )


def assess(rule_path: str, profile: Profile, adapters: dict[str, SiemAdapter], log: Log = print) -> Card:
    rule_yaml = Path(rule_path).read_text()
    results = []
    for target in profile.targets:
        log(f"[{target.name}] {target.role} / {target.platform}")
        results.append(assess_target(TargetRun(target, adapters.get(target.name), rule_yaml), profile.model, log))
    return write_card(rule_path, rule_yaml, results, profile.model, log)


def dump(card: Card) -> str:
    return json.dumps(card.model_dump(mode="json"), indent=2)
