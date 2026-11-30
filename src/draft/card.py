"""The DRAFT card. Numbers, verdicts and the deploy recommendation come from code; narrative and
robustness come from the model and are labeled as such."""

from __future__ import annotations

from pydantic import BaseModel, Field

from .scoring import Scores, Verdict


class FieldCoverage(BaseModel):
    field: str
    events_pct: float
    hosts_pct: float
    evidence: int


class TopValue(BaseModel):
    value: str | None
    hits: int
    hosts: int


class TuningField(BaseModel):
    field: str
    top: list[TopValue]
    top1_share: float
    top3_share: float
    evidence: int


class TuningTest(BaseModel):
    field: str
    excluded_values: list[str]
    hits_before: int
    hits_after: int
    reduction_pct: float
    rationale: str
    robustness_tradeoff: str
    evidence: int


class Robustness(BaseModel):
    level: int = Field(ge=1, le=5)
    rationale: str
    evasions: list[str]


class MappingOut(BaseModel):
    source: str
    target: str
    origin: str
    reason: str = ""
    side_effect: str = ""


class TranslationOut(BaseModel):
    backend: str
    pipelines: list[str]
    supported: bool
    unsupported_reason: str | None
    source: str | None
    baseline_condition: str | None
    condition: str | None
    mappings: list[MappingOut]
    absent_fields: list[str] = []
    accepted_gaps: dict[str, str] = {}
    translator_notes: str | None
    query: str | None = None          # the full converted query, as it would be deployed
    logsource: dict | None = None     # translator-discovered index, with DRAFT's verification
    pysigma_query: str | None = None  # pySigma's query when it failed here and the model corrected it
    query_fix: dict | None = None


class TargetResult(BaseModel):
    name: str
    role: str
    platform: str
    capability_tier: int
    executed_by: str = "DRAFT"  # "DRAFT" (DRAFT ran every query) | "agent" (relayed by the user's coding agent)
    status: str  # assessed | unsupported | unreachable | error
    error: str | None = None
    translation: TranslationOut | None = None
    window_days: int | None = None
    window_label: str | None = None
    window_note: str | None = None
    fleet_hosts: int | None = None
    logsource_hosts: int | None = None
    logsource_hosts_pct: float | None = None
    field_coverage: list[FieldCoverage] = []
    hits: int | None = None
    hits_per_1k_hosts_per_day: float | None = None
    hits_per_day: float | None = None
    hostless: bool = False
    distinct_hosts: int | None = None
    distinct_users: int | None = None
    tuning_fields: list[TuningField] = []
    tuning_tests: list[TuningTest] = []
    scores: Scores | None = None
    robustness: Robustness | None = None
    analyst_notes: str | None = None
    query_log: list[dict] = []

    @property
    def verdict(self) -> Verdict:
        if self.status == "unsupported" or not self.scores:
            return Verdict.NOT_READY if self.status == "unsupported" else Verdict.INCONCLUSIVE
        return self.scores.verdict


class Ads(BaseModel):
    goal: str
    categorization: str
    strategy_abstract: str
    technical_context: str
    blind_spots: list[str]
    false_positives: list[str]
    validation: str
    priority: str
    response: list[str]


class Deployment(BaseModel):
    recommended: list[str]   # best-fit target(s)
    reason: str
    ready: bool = False      # True only when the best target is READY


class Card(BaseModel):
    draft_version: str
    rule_title: str
    rule_id: str | None
    rule_path: str
    level: str | None
    tags: list[str]
    model: str
    generated_at: str
    targets: list[TargetResult]
    deployment: Deployment
    ads: Ads
    summary: str
    rule_yaml: str = ""


_RANK = {Verdict.READY: 0, Verdict.TUNE_FIRST: 1, Verdict.NEEDS_DATA: 1, Verdict.INCONCLUSIVE: 2, Verdict.NOT_READY: 3}


def recommend(targets: list[TargetResult]) -> Deployment:
    """Deterministic: best verdict wins; ties go to better coverage, then lower noise."""
    assessed = [t for t in targets if t.status == "assessed" and t.scores]
    if not assessed:
        return Deployment(recommended=[], reason="no target could run this rule")
    def key(t):
        cov = min((f.events_pct for f in t.field_coverage), default=0.0)
        return (_RANK[t.verdict], -(t.logsource_hosts_pct or 0), -cov, t.hits_per_1k_hosts_per_day or 0)
    ranked = sorted(assessed, key=key)
    best = ranked[0]
    if best.verdict == Verdict.NOT_READY:
        return Deployment(recommended=[], reason="no target has the data this rule needs")
    tied = [t.name for t in ranked if key(t)[0] == key(best)[0]]
    others = "; ".join(f"{t.name}: {t.verdict.value}" for t in targets if t.name != best.name)
    reason = f"{best.name} scores {best.verdict.value}"
    if best.logsource_hosts_pct is not None:
        reason += f" with {best.logsource_hosts_pct}% host coverage"
    if others:
        reason += f" ({others})"
    ready = best.verdict == Verdict.READY
    return Deployment(recommended=tied if len(tied) > 1 and ready else [best.name], reason=reason, ready=ready)


def _bullets(items: list[str]) -> str:
    return "\n".join(f"- {i}" for i in items) if items else "- _none recorded_"


def _target_md(t: TargetResult) -> list[str]:
    L = [f"## {t.name} ({t.role}, {t.platform}) — {t.verdict.value}\n"]
    L.append("_Queries executed by DRAFT._\n" if t.executed_by == "DRAFT" else
             "_Relay mode: DRAFT issued every query; your coding agent ran them and supplied the results. "
             "DRAFT computed every number from those results but could not independently verify them._\n")
    tr = t.translation
    if t.status != "assessed":
        L.append(f"_{t.status}_: {t.error or (tr.unsupported_reason if tr else '')}\n")
        return L
    s = t.scores
    L.append("| Dimension | Score | Source | Why |\n|---|---|---|---|")
    L.append(f"| Coverage | {s.coverage.value} | code | {'; '.join(s.coverage_reasons) or 'all thresholds met'} |")
    L.append(f"| Precision | {s.precision.value if s.precision else 'n/a'} | code | {'; '.join(s.precision_reasons) or '-'} |")
    for c in s.caveats:
        L.append(f"| Caveat | — | code | {c} |")
    if t.robustness:
        L.append(f"| Robustness (STP) | {t.robustness.level}/5 | **model** | {t.robustness.rationale} |")
    L.append("")

    L.append("**Translation** (pySigma)\n")
    L.append(f"- Backend: {tr.backend}; pipelines: {', '.join(tr.pipelines)}; source: `{tr.source}`")
    if tr.logsource and tr.logsource.get("status") == "verified":
        ls, v = tr.logsource, tr.logsource["verification"]
        L.append(f"- Log source `{ls['key']}` → `{ls['index']}`{' where `' + ls['filter'] + '`' if ls.get('filter') else ''} "
                 f"(**proposed by translator, needs approval**; verified: {v['events']} events "
                 f"in {v['window_days']} days, q{v['evidence']}): {ls['reason']}")
    for m in tr.mappings:
        tag = "approved in profile" if m.origin == "profile" else "**proposed by translator, needs approval**"
        L.append(f"- Mapping `{m.source}` → `{m.target}` ({tag}){': ' + m.reason if m.reason else ''}"
                 f"{' — side effect: ' + m.side_effect if m.side_effect and m.side_effect != 'none' else ''}")
    if tr.absent_fields:
        L.append(f"- ⚠️ Fields this target doesn't have: {', '.join(f'`{f}`' for f in tr.absent_fields)}. "
                 "pySigma's query **would fail to run here as-is**; DRAFT measured it with them treated as absent "
                 "(never matching).")
    for f, why in tr.accepted_gaps.items():
        L.append(f"- Blind: `{f}` has no equivalent on this target ({why})")
    if tr.translator_notes:
        L.append(f"- Translator notes: {tr.translator_notes}")
    if tr.query_fix:
        qf = tr.query_fix
        L.append(f"\n**pySigma's query fails on {t.name}:** {qf['pysigma_error'][:300]}\n")
        L.append(f"```\n{tr.pysigma_query}\n```\n")
        state = {"ran": "runs here", "failed": f"**also fails**: {qf.get('error', '')[:200]}",
                 "proposed": "not run"}[qf["status"]]
        L.append(f"**Model-corrected query** (**needs approval**; {state}). {qf['reason']}\n")
        L.append(f"```\n{tr.query}\n```\n")
    elif tr.query:
        L.append(f"\n**Converted query** (pySigma; what to deploy on {t.name}; compare with the original rule above):\n")
        L.append(f"```\n{tr.query}\n```\n")
    else:
        L.append(f"\n```\n{tr.condition}\n```\n")

    if t.hostless:
        L.append("**Coverage.** This source has no host field (identity / SaaS / cloud audit log), so host coverage "
                 "doesn't apply; field coverage below still does.\n")
    else:
        L.append(f"**Coverage.** Fleet {t.fleet_hosts} hosts; {t.logsource_hosts} send this source ({t.logsource_hosts_pct}%).\n")
    L.append("| Field | % events | % hosts | Evidence |\n|---|---|---|---|")
    for f in t.field_coverage:
        L.append(f"| `{f.field}` | {f.events_pct}% | {f.hosts_pct}% | q{f.evidence} |")

    if t.hits is not None:
        L.append(f"\n**Backtest** ({t.window_label or str(t.window_days) + ' days'}{', ' + t.window_note if t.window_note else ''}): "
                 + (f"{t.hits} hits → **{t.hits_per_day}** per day (no hosts to normalize by); "
                    if t.hostless else f"{t.hits} hits → **{t.hits_per_1k_hosts_per_day}** per 1k hosts/day; ") +
                 f"{t.distinct_hosts} hosts, {t.distinct_users} users.")
    for tf in t.tuning_fields:
        L.append(f"\n`{tf.field}`: top-1 {round(tf.top1_share * 100)}%, top-3 {round(tf.top3_share * 100)}% (q{tf.evidence})\n")
        L.append("| Value | Hits | Hosts |\n|---|---|---|")
        L += [f"| `{v.value}` | {v.hits} | {v.hosts} |" for v in tf.top]
    for x in t.tuning_tests:
        L.append(f"\n**Tuning candidate (measured, not applied):** exclude `{x.field}` ∈ {x.excluded_values} → "
                 f"{x.hits_before} → {x.hits_after} hits (−{x.reduction_pct}%, q{x.evidence}). "
                 f"Why: {x.rationale} Trade-off: {x.robustness_tradeoff}")
    if t.robustness and t.robustness.evasions:
        L.append("\n**Evasions on this target**\n" + _bullets(t.robustness.evasions))
    L.append("\n<details><summary>Evidence: queries run on " + t.name + "</summary>\n")
    for q in t.query_log:
        st = f"error: {q['error']}" if q.get("error") else f"{q['rows']} rows, {q['elapsed_s']}s"
        L.append(f"**q{q['id']}** {q['purpose']} ({st})\n```\n{q['query']}\n```")
    L.append("</details>\n")
    return L


def render_markdown(c: Card) -> str:
    L = [f"# DRAFT card: {c.rule_title}\n"]
    rec = ", ".join(c.deployment.recommended)
    if c.deployment.ready:
        L.append(f"**Deploy on: {rec}**. {c.deployment.reason}.\n")
    elif rec:
        L.append(f"**Not ready to deploy. Best fit: {rec}, after the fixes below.** {c.deployment.reason}.\n")
    else:
        L.append(f"**Not deployable anywhere yet.** {c.deployment.reason}.\n")
    L.append(f"> {c.summary}\n")
    L.append("| Target | Role | Verdict | Queries run by |\n|---|---|---|---|")
    L += [f"| {t.name} | {t.role} | {t.verdict.value} | {'DRAFT' if t.executed_by == 'DRAFT' else 'your agent (relay)'} |"
          for t in c.targets]
    L.append(f"\nRule `{c.rule_path}` ({c.rule_id or 'no id'}), level {c.level or '-'}, tags {', '.join(c.tags) or '-'}. "
             f"Model {c.model}. Generated {c.generated_at}.\n")
    if c.rule_yaml:
        L.append(f"<details><summary>Original Sigma rule</summary>\n\n```yaml\n{c.rule_yaml.strip()}\n```\n</details>\n")
    for t in c.targets:
        L += _target_md(t)
    a = c.ads
    L.append("## ADS (model-written from the evidence above)\n")
    L.append(f"**Goal.** {a.goal}\n\n**Categorization.** {a.categorization}\n\n"
             f"**Strategy abstract.** {a.strategy_abstract}\n\n**Technical context.** {a.technical_context}\n")
    L.append("**Blind spots and assumptions**\n" + _bullets(a.blind_spots) + "\n")
    L.append("**False positives**\n" + _bullets(a.false_positives) + "\n")
    L.append(f"**Validation.** {a.validation}\n\n**Priority.** {a.priority}\n")
    L.append("**Response**\n" + _bullets(a.response) + "\n")
    L.append("---\n_Coverage, precision, verdicts and the deploy recommendation are computed by DRAFT code. "
             "Translation uses pySigma's published pipelines; translator-proposed mappings are listed for approval. "
             "Robustness and ADS text are model judgment. A human decides whether to deploy._")
    return "\n".join(L) + "\n"
