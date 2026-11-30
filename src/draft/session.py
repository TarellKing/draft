"""Per-target assessment state.

Every measurement is two steps so two execution modes share the same math:
  issue(kind, query)   → DRAFT guards the query and assigns it an id
  complete(id, table)  → DRAFT parses the result and computes the metrics

DRAFT runs the query itself between the two steps (`execute`). `complete` accepts a result only for a query
DRAFT issued, once.

The Strands tool sets for the translator and analyst sub-agents are at the bottom.
"""

from __future__ import annotations

import difflib
import inspect
import json
import re
import time
from dataclasses import dataclass, field

from strands import tool

from .adapters import SiemAdapter, Table
from .card import FieldCoverage, Robustness, TopValue, TuningField, TuningTest
from .config import LogSource, Target
from .guardrails import GuardrailViolation, scan, untrusted
from .metrics import concentration, pct, per_1k_hosts_per_day
from .platforms import platform_for
from .platforms.base import Source
from .scoring import Scores, load_thresholds, score
from .translate import Mapping, Translation, translate

EXPLORE_MAX_ROWS = 50
_PLAIN_FIELD = re.compile(r"[A-Za-z0-9_.@\-]+")


class QueryError(Exception):
    def __init__(self, qid: int, msg: str):
        super().__init__(f"query q{qid} failed: {msg[:300]}")
        self.qid = qid


class ToolStateError(Exception):
    pass


@dataclass
class Pending:
    id: int
    kind: str
    purpose: str
    query: str
    window_days: int
    meta: dict = field(default_factory=dict)

    def public(self, target: str) -> dict:
        return {"query_id": f"{target}:q{self.id}", "target": target, "purpose": self.purpose,
                "query": self.query}


# Columns each aggregate must return. Aggregates without BY always return exactly one row.
_REQUIRED = {"fleet": ["fleet_hosts"], "coverage": ["events", "hosts"], "population": ["events"],
             "backtest": ["hits", "hosts"], "tuning": ["hits"], "top": ["value", "hits", "hosts"],
             "sources": ["index", "events", "hosts"], "verify_source": ["events"],
             "sample": ["value", "hits"], "events": ["events"]}
_ONE_ROW = {"fleet", "coverage", "population", "backtest", "tuning", "verify_source", "events"}


def _result_problem(p: "Pending", t: Table) -> str | None:
    need = list(_REQUIRED.get(p.kind, []))
    if p.kind in ("coverage", "population"):
        need += [f"f{i}_{x}" for i in range(len(p.meta["fields"])) for x in ("events", "hosts")]
    missing = [c for c in need if c not in t.columns]
    if missing:
        return (f"result is missing column(s) {missing}; submit the exact output of the issued query "
                f"(got columns {t.columns[:20]})")
    if p.kind in _ONE_ROW and len(t.rows) != 1:
        return f"expected exactly one aggregate row, got {len(t.rows)}; submit the exact output of the issued query"
    return None


@dataclass
class TargetRun:
    target: Target
    adapter: SiemAdapter | None
    rule_yaml: str

    capability_tier: int = 0
    probe: dict = field(default_factory=dict)
    translation: Translation | None = None
    proposed: list[Mapping] = field(default_factory=list)
    translator_notes: str | None = None
    _schema: list[str] | None = None
    pending: dict[int, Pending] = field(default_factory=dict)
    coverage_issued_for: tuple | None = None
    accepted_gaps: dict[str, str] = field(default_factory=dict)  # field -> why no mapping exists
    proposed_logsource: dict | None = None  # translator-discovered index for the rule's logsource
    pysigma_error: str | None = None  # pySigma's own query failed on this target with this error
    query_fix: dict | None = None     # the model's corrected condition, used only after pySigma's query failed
    schema_tried: bool = False

    fleet_hosts: int | None = None
    logsource_events: int | None = None
    logsource_hosts: int | None = None
    coverage: dict[str, FieldCoverage] = field(default_factory=dict)
    window_days: int | None = None
    window_note: str | None = None
    backtest: dict | None = None
    tuning_fields: dict[str, TuningField] = field(default_factory=dict)
    tuning_tests: list[TuningTest] = field(default_factory=list)
    robustness: Robustness | None = None
    analyst_notes: str | None = None
    error: str | None = None

    def __post_init__(self):
        # Own copy: a discovered logsource applies to this run only, never to the shared profile.
        self.target = self.target.model_copy(deep=True)
        self.platform = platform_for(self.target)
        self.guard = self.platform.guard()

    # =================== issue / complete ===================
    def issue(self, kind: str, purpose: str, query: str, *, window_days: int | None = None,
              max_rows: int | None = None, meta: dict | None = None) -> Pending:
        days = window_days or self.window_days or self.target.backtest_days
        final = self.guard.check(query, window_days=days, max_rows=max_rows)
        qid = self.guard.open(purpose, final)
        p = Pending(qid, kind, purpose, final, days, meta or {})
        self.pending[qid] = p
        return p

    def complete(self, qid: int, table: Table | None, *, elapsed_s: float | None = None,
                 error: str | None = None) -> dict:
        p = self.pending.pop(qid, None)
        if p is None:
            raise GuardrailViolation(f"q{qid} was not issued by DRAFT or already has a result")
        if error is not None or table is None:
            self.guard.close(qid, 0, elapsed_s, error=(error or "no result")[:300])
            return self._ingest_error(p, error or "no result")
        if bad := _result_problem(p, table):
            # Fail closed: a missing column or an empty aggregate must never read as "0 hits".
            self.guard.close(qid, len(table.rows), elapsed_s, error=bad)
            return self._ingest_error(p, bad)
        self.guard.close(qid, len(table.rows), elapsed_s)
        return getattr(self, f"_ingest_{p.kind}")(p, table, elapsed_s)

    def execute(self, p: Pending) -> dict:
        """Strands mode: run a pending query on DRAFT's own connection."""
        t0 = time.monotonic()
        kw = {"window": self.window_args(p.window_days)} if getattr(self.adapter, "wants_window", False) else {}
        try:
            table = self.adapter.run(p.query, self.target.limits.query_timeout_s, **kw)
        except Exception as e:
            self.complete(p.id, None, elapsed_s=time.monotonic() - t0, error=str(e))
            raise QueryError(p.id, str(e)) from e
        return self.complete(p.id, table, elapsed_s=time.monotonic() - t0)

    def window_args(self, days: int) -> dict:
        """The query's time window, for MCP tools that take it as arguments instead of in the query."""
        from datetime import datetime, timedelta, timezone
        end = self.target.as_of or datetime.now(timezone.utc)
        start = end - timedelta(days=days)
        iso = "%Y-%m-%dT%H:%M:%SZ"
        return {"start": start.strftime(iso), "end": end.strftime(iso), "days": days,
                "start_epoch": int(start.timestamp()), "end_epoch": int(end.timestamp())}

    def _ingest_error(self, p: Pending, error: str) -> dict:
        if p.kind == "probe":
            self.capability_tier, self.probe = 0, {"tier": 0, "error": error}
        if p.kind == "backtest" and p.meta.get("window") == "full" and self.backtest:
            self.window_note = f"full {p.window_days}-day backtest failed ({error[:120]}); reporting the probe window"
        elif p.kind == "backtest" and not self.backtest:
            if self.query_fix:
                self.query_fix["status"], self.query_fix["error"] = "failed", error[:300]
            else:
                self.pysigma_error = error[:500]
                return {"error": error, "query_id": p.id,
                        "next": "pySigma's query does not run on this target. If you can see why (e.g. escaping or a "
                                "function this dialect lacks), propose a corrected condition with propose_query_fix; "
                                "DRAFT runs it and the card shows both for approval. Otherwise report the failure."}
        return {"error": error, "query_id": p.id}

    # =================== plans (build the guarded queries) ===================
    def plan_probe(self) -> Pending:
        return self.issue("probe", "capability probe", self.platform.fleet_hosts(), window_days=1)

    def _absent(self) -> list[str]:
        """Fields to define as null so queries run: rule fields the target lacks, plus the host / user fields
        when this source has none (identity and SaaS logs have no host.name)."""
        out = list(self.translation.absent_fields) if self.translation else []
        if self._schema is not None:
            out += [f for f in (self.platform.host, self.platform.user) if f not in self._schema and f not in out]
        return out

    def _product(self) -> str | None:
        return self.translation.product if self.translation else None

    def schema_known(self) -> bool:
        return self._schema is not None

    def plan_schema(self) -> Pending | None:
        if self._schema is not None or not self.translation or not self.translation.source:
            return None
        if self.platform.static_schema(self.translation.source) is not None:
            return None
        src = self.translation.source.name
        self.schema_tried = True
        return self.issue("schema", "schema discovery (DRAFT keeps field names only and discards the row)",
                          self.platform.schema_query(self.translation.source), max_rows=1)

    def plan_coverage(self) -> list[Pending]:
        tr = self.require_translation()
        d = self.target.backtest_days
        self.coverage_issued_for = tuple(tr.fields)
        prod = self._product()
        purpose = f"fleet host count ({prod} hosts)" if self.platform.fleet_filter(prod) else "fleet host count"
        return [self.issue("fleet", purpose, self.platform.fleet_hosts(prod), window_days=d),
                self.issue("coverage", "log source + field coverage",
                           self.platform.coverage(tr.source, tr.fields, self._absent()), window_days=d,
                           meta={"fields": list(tr.fields)})]

    def plan_population(self, fields: list[str]) -> Pending:
        tr = self.require_translation()
        if not 0 < len(fields) <= 8 or not all(_PLAIN_FIELD.fullmatch(f) for f in fields):
            raise ValueError("pass 1-8 plain field names")
        if self._schema is not None and (missing := [f for f in fields if f not in self._schema]):
            raise ValueError(f"not fields on this target: {missing}; use search_schema")
        return self.issue("population", "candidate field population", self.platform.coverage(tr.source, fields, self._absent()),
                          window_days=self.target.backtest_days, meta={"fields": fields})

    def plan_backtest(self, window: str = "probe") -> Pending:
        tr = self.require_translation()
        if not self.coverage:
            raise ToolStateError("measure coverage first")
        if self.source_empty():
            raise ToolStateError(self.empty_source_reason())
        days = self.target.limits.probe_window_days if window == "probe" else self.target.backtest_days
        return self.issue("backtest", f"backtest ({window} window)",
                          self.platform.backtest(tr.source, self.condition(), self._absent()),
                          window_days=days, meta={"window": window})

    def plan_top(self, field_name: str) -> Pending:
        tr = self.require_translation()
        if not self.backtest:
            raise ToolStateError("run the backtest first")
        self._check_field(field_name)
        return self.issue("top", f"top values of {field_name}",
                          self.platform.top_values(tr.source, self.condition(), field_name, absent=self._absent()),
                          meta={"field": field_name})

    def plan_tuning(self, field_name: str, values: list[str], rationale: str, tradeoff: str) -> Pending:
        tr = self.require_translation()
        if not self.backtest:
            raise ToolStateError("run the backtest first")
        if not 0 < len(values) <= 10:
            raise ValueError("exclude 1 to 10 values")
        self._check_field(field_name)
        seen = self.tuning_fields.get(field_name)
        if seen is None:
            raise ToolStateError(f"call top_values on {field_name!r} first; exclusions must use values it returned")
        known = {v.value for v in seen.top}
        unknown = [v for v in values if v not in known]
        if unknown:
            def norm(x: str) -> str:
                return x.replace("\\\\", "\\")
            hints = {u: next((k for k in known if k and norm(k) == norm(u)), None) for u in unknown}
            raise ValueError(
                f"values not among top_values for {field_name!r}: {unknown}. Copy them exactly as returned"
                + (f" (did you mean {[h for h in hints.values() if h]}? check backslash escaping)" if any(hints.values()) else "")
            )
        cond = self.platform.and_(self.condition(), self.platform.exclusion(field_name, values))
        return self.issue("tuning", f"tuning test on {field_name}", self.platform.backtest(tr.source, cond, self._absent()),
                          meta={"field": field_name, "values": values, "rationale": rationale, "tradeoff": tradeoff})

    def _check_field(self, field_name: str) -> None:
        if not _PLAIN_FIELD.fullmatch(field_name):
            raise ValueError("field_name must be a plain field name")
        if self._schema is not None and field_name not in self._schema:
            raise ValueError(f"{field_name!r} is not a field on this target; use search_schema")

    # ---------- log-source discovery (translator) ----------
    def needs_logsource(self) -> dict | None:
        tr = self.translation
        return tr.needs_logsource if tr and not tr.supported else None

    def plan_sources(self) -> Pending:
        if not self.platform.supports_discovery:
            raise ToolStateError(f"{self.target.platform} sources come from the pySigma pipeline; nothing to discover")
        return self.issue("sources", "log-source discovery: indices and event counts",
                          self.platform.list_sources(), window_days=self.target.backtest_days, max_rows=50)

    def plan_logsource(self, index: str, filter: str | None, reason: str) -> Pending:
        """Propose an index (+ optional filter) for the rule's logsource. DRAFT verifies it holds events
        before translating against it."""
        need = self.needs_logsource()
        if not need:
            raise ToolStateError("this rule's logsource is already mapped on this target")
        if not self.platform.supports_discovery:
            raise ToolStateError(f"{self.target.platform} sources come from the pySigma pipeline")
        if not reason.strip():
            raise ValueError("give the reason this index holds the rule's events")
        filter = (filter or "").strip() or None
        if filter and len(scan(filter, self.platform.dialect)[0]) != 1:
            raise ValueError("filter must be one boolean expression, without pipes")
        src = Source(name=index.strip(), filter=filter, label=need["key"])
        p = self.issue("verify_source", f"verify proposed log source {need['key']} -> {src.name}",
                       self.platform.source_events(src), window_days=self.target.backtest_days,
                       meta={"index": src.name, "filter": filter, "reason": reason, "key": need["key"]})
        return p

    def plan_events(self, index: str, filter: str | None) -> Pending:
        """Event count of a candidate source (used by `draft init` to check a log-source mapping has data)."""
        src = Source(name=index.strip(), filter=(filter or "").strip() or None)
        return self.issue("events", f"events in {src.name}", self.platform.source_events(src),
                          window_days=self.target.backtest_days)

    def plan_sample(self, field_name: str) -> Pending:
        tr = self.require_translation()
        self._check_field(field_name)
        if not self.platform.supports_discovery:
            raise ToolStateError(f"{self.target.platform} has no value sampling")
        return self.issue("sample", f"sample values of {field_name} in the log source",
                          self.platform.sample_values(tr.source, field_name), max_rows=20,
                          meta={"field": field_name})

    def plan_explore(self, query: str, purpose: str) -> Pending:
        return self.issue("explore", f"explore: {purpose}", query, max_rows=EXPLORE_MAX_ROWS)

    # =================== ingest (all the math) ===================
    def _ingest_probe(self, p, t, el):
        self.capability_tier = 1
        self.probe = {"tier": 1, "fleet_hosts_last_day": t.first().get("fleet_hosts"),
                      "latency_s": round(el, 2) if el is not None else None}
        return self.probe

    def _ingest_schema(self, p, t, el):
        cols = [c for c in t.columns if not c.startswith("_")]
        if not cols:  # never read "no columns" as "this index has no fields"
            self.pending[p.id] = p
            self.guard.log[p.id - 1].update(status="pending", rows=None, elapsed_s=None)
            raise GuardrailViolation("schema result had no field names; submit the index mapping instead")
        self._schema = cols
        if self.translation and self.translation.supported:
            have = set(self._schema)
            self.translation.schema = self._schema
            self.translation.fields_not_in_schema = [f for f in self.translation.fields if f not in have]
        return {"fields_in_schema": len(self._schema),
                "fields_not_in_schema": self.translation.fields_not_in_schema if self.translation else []}

    def _ingest_fleet(self, p, t, el):
        self.fleet_hosts = int(t.first().get("fleet_hosts") or 0)
        if self.capability_tier == 0:  # a successful aggregation is the capability probe
            self.capability_tier = 1
            self.probe = {"tier": 1, "latency_s": round(el, 2) if el is not None else None}
        return {"fleet_hosts": self.fleet_hosts}

    def _ingest_coverage(self, p, t, el):
        if p.meta["fields"] != self.translation.fields:
            return {"ignored": "translation changed since this query was issued"}
        row = t.first()
        self.logsource_events, self.logsource_hosts = int(row.get("events") or 0), int(row.get("hosts") or 0)
        self.coverage = {
            f: FieldCoverage(field=f, events_pct=pct(row.get(f"f{i}_events") or 0, self.logsource_events),
                             hosts_pct=pct(row.get(f"f{i}_hosts") or 0, self.logsource_hosts), evidence=p.id)
            for i, f in enumerate(p.meta["fields"])
        }
        return self.coverage_summary()

    def _ingest_population(self, p, t, el):
        row = t.first()
        ev = int(row.get("events") or 0)
        return {f: pct(row.get(f"f{i}_events") or 0, ev) for i, f in enumerate(p.meta["fields"])}

    def _ingest_backtest(self, p, t, el):
        if self.query_fix and self.query_fix["status"] == "proposed":
            self.query_fix["status"] = "ran"  # it executes; whether it means the same as the rule is for a human
        row = t.first()
        hits = int(row.get("hits") or 0)
        lim = self.target.limits
        self.window_days, self.window_note = p.window_days, None
        self.backtest = {
            "hits": hits, "distinct_hosts": int(row.get("hosts") or 0),
            "distinct_users": int(row.get("users") or 0),
            "first_seen": row.get("first_seen"), "last_seen": row.get("last_seen"),
            "hits_per_1k_hosts_per_day": per_1k_hosts_per_day(hits, self.fleet_hosts or 0, p.window_days),
            "hits_per_day": round(hits / p.window_days, 2) if p.window_days else None,
            "evidence": p.id,
        }
        out = {**self.backtest, "window_days": p.window_days}
        if p.meta.get("window") == "probe" and self.target.backtest_days > p.window_days:
            if el is not None and el > lim.widen_if_probe_under_s:
                self.window_note = f"probe took {el:.1f}s; did not widen to {self.target.backtest_days} days"
            else:
                out["widen"] = True
        return out

    def _ingest_top(self, p, t, el):
        f = p.meta["field"]
        top = [TopValue(value=None if x.get("value") is None else str(x["value"])[:300],
                        hits=int(x.get("hits") or 0), hosts=int(x.get("hosts") or 0)) for x in t.records()][:10]
        top1, top3 = concentration([v.hits for v in top], self.backtest["hits"])
        self.tuning_fields[f] = TuningField(field=f, top=top, top1_share=top1, top3_share=top3, evidence=p.id)
        return {"untrusted": {"field": f, "total_hits": self.backtest["hits"], "top1_share": top1,
                              "top3_share": top3, "top": [v.model_dump() for v in top]}}

    def _ingest_tuning(self, p, t, el):
        m = p.meta
        before, after = self.backtest["hits"], int(t.first().get("hits") or 0)
        test = TuningTest(field=m["field"], excluded_values=m["values"], hits_before=before, hits_after=after,
                          reduction_pct=pct(before - after, before), rationale=m["rationale"],
                          robustness_tradeoff=m["tradeoff"], evidence=p.id)
        self.tuning_tests.append(test)
        return test.model_dump()

    def _ingest_sources(self, p, t, el):
        rows = [{"index": str(x.get("index")), "events": int(x.get("events") or 0), "hosts": int(x.get("hosts") or 0)}
                for x in t.records()]
        return {"untrusted": {"sources": rows, "window_days": p.window_days}}

    def _ingest_verify_source(self, p, t, el):
        m = p.meta
        row = t.first()
        events = int(row.get("events") or 0)
        verification = {"events": events, "window_days": p.window_days, "evidence": p.id}
        if events == 0:
            self.proposed_logsource = {**m, "status": "rejected", "verification": verification}
            return {"rejected": f"{m['index']}" + (f" where {m['filter']}" if m["filter"] else "")
                    + f" has no events in the last {p.window_days} days; it is not this rule's source here",
                    "verification": verification}
        self.target.logsources[m["key"]] = LogSource(index=m["index"], filter=m["filter"])
        self.proposed_logsource = {**m, "status": "verified", "verification": verification}
        self._schema, self.schema_tried, self.coverage = None, False, {}
        self.do_translate()
        return {"accepted": self.proposed_logsource, "translation": self.translation_view()}

    def _ingest_events(self, p, t, el):
        return {"events": int(t.first().get("events") or 0), "window_days": p.window_days}

    def _ingest_sample(self, p, t, el):
        vals = [{"value": None if x.get("value") is None else str(x["value"])[:200], "events": int(x.get("hits") or 0)}
                for x in t.records()][:20]
        return {"untrusted": {"field": p.meta["field"], "top_values_in_source": vals}}

    def _ingest_explore(self, p, t, el):
        return {"untrusted": {"query_id": p.id, "columns": t.columns, "rows": t.rows[:EXPLORE_MAX_ROWS]}}

    # =================== state helpers ===================
    def do_probe(self) -> dict:
        try:
            self.execute(self.plan_probe())
        except (QueryError, GuardrailViolation):
            pass
        return self.probe

    def do_translate(self) -> Translation:
        self.translation = translate(self.rule_yaml, self.platform, self.proposed, schema_lookup=self._known_schema)
        self.coverage = {}
        self.logsource_events, self.logsource_hosts = None, None  # re-measured against the new translation
        self.pysigma_error, self.query_fix = None, None  # a new translation gets its own chance to run
        return self.translation

    def condition(self) -> str:
        """The condition DRAFT measures: pySigma's, or the model's fix once pySigma's has failed here."""
        if self.query_fix and self.query_fix["status"] != "failed":
            return self.query_fix["condition"]
        return self.require_translation().condition

    def plan_query_fix(self, condition: str, reason: str) -> Pending:
        """The model's correction of pySigma's condition. Allowed only after pySigma's own query failed."""
        tr = self.require_translation()
        if not self.pysigma_error:
            raise ToolStateError("pySigma's query has not failed on this target; DRAFT measures pySigma's query as-is")
        if not reason.strip():
            raise ValueError("explain what was wrong with pySigma's query and what the fix changes")
        condition = condition.strip()
        if len(scan(condition, self.platform.dialect)[0]) != 1:
            raise ValueError("give only the boolean condition (what follows WHERE), without pipes")
        self.query_fix = {"condition": condition, "reason": reason, "pysigma_condition": tr.condition,
                          "pysigma_error": self.pysigma_error, "status": "proposed"}
        self.backtest = None
        return self.plan_backtest("probe")

    def _known_schema(self, source) -> list[str] | None:
        if self._schema is None:
            self._schema = self.platform.static_schema(source)
        return self._schema

    def schema_names(self) -> list[str] | None:
        return self._schema

    def apply_mapping(self, source_field: str, target_field: str, reason: str, side_effect: str) -> Translation:
        tr = self.require_translation()
        if source_field not in tr.fields:
            raise ValueError(f"{source_field!r} is not a field of the current translation: {tr.fields}")
        if not _PLAIN_FIELD.fullmatch(target_field):
            raise ValueError("target_field must be a plain field name")
        if self._schema is not None and target_field not in self._schema:
            raise ValueError(f"{target_field!r} does not exist on this target; search the schema")
        self.proposed = [m for m in self.proposed if m.source != source_field]
        self.proposed.append(Mapping(source_field, target_field, "translator", reason, side_effect))
        return self.do_translate()

    def source_empty(self) -> bool:
        """Coverage was measured and the rule's log source holds no events: nothing to map or backtest."""
        return self.logsource_events == 0

    def empty_source_reason(self) -> str:
        src = self.translation.source.name if self.translation and self.translation.source else "?"
        return (f"log source `{src}` has no events in {self.window_label(self.target.backtest_days)}; "
                "the rule cannot fire here, so DRAFT stops before field mapping and backtest (NOT READY)")

    def needs_translator(self) -> list[str]:
        tr = self.translation
        if not tr or not tr.supported or self.source_empty():
            return []  # every field reads 0% on an empty source; mapping them would prove nothing
        empty = [f for f, c in self.coverage.items() if c.events_pct == 0]
        return [f for f in dict.fromkeys(tr.fields_not_in_schema + empty) if f not in self.accepted_gaps]

    def window_label(self, days: int | None = None) -> str:
        d = days or self.window_days or self.target.backtest_days
        if self.target.as_of:
            return f"{d} days ending {self.target.as_of_iso()} (pinned by the profile's as_of)"
        return f"the last {d} days"

    def accept_gap(self, fields: list[str], reason: str) -> None:
        tr = self.require_translation()
        bad = [f for f in fields if f not in tr.fields]
        if bad:
            raise ValueError(f"not fields of the current translation: {bad}")
        for f in fields:
            self.accepted_gaps[f] = reason

    def coverage_summary(self) -> dict:
        return {
            "fleet_hosts": self.fleet_hosts, "logsource_events": self.logsource_events,
            "logsource_hosts": self.logsource_hosts,
            "logsource_hosts_pct": pct(self.logsource_hosts or 0, self.fleet_hosts or 0),
            "fields": {f: c.model_dump(exclude={"field"}) for f, c in self.coverage.items()},
            "field_groups": [{"selection": g.selection, "mode": g.mode, "fields": g.fields}
                             for g in self.translation.field_groups] if self.translation else [],
            "fields_needing_translation": self.needs_translator(),
            **({"stop": self.empty_source_reason()} if self.source_empty() else {}),
        }

    def translation_view(self) -> dict:
        tr = self.translation
        return {
            "target": self.target.name, "platform": tr.platform, "dialect": self.platform.dialect,
            "supported": tr.supported, "unsupported_reason": tr.unsupported_reason,
            "source": tr.source.name if tr.source else None,
            "baseline_condition": tr.baseline_condition, "condition": tr.condition,
            "pysigma_error": self.pysigma_error, "query_fix": self.query_fix,
            "fields": tr.fields,
            "absent_fields": tr.absent_fields if self._schema is not None else None,
            # None means "not known yet", never "nothing missing"
            "fields_not_in_schema": tr.fields_not_in_schema if self._schema is not None else None,
            "empty_fields": [f for f, c in self.coverage.items() if c.events_pct == 0] if self.coverage else None,
            "mappings": [m.__dict__ for m in tr.mappings],
        }

    def search_schema(self, contains: str) -> list[str]:
        names = self._schema
        if names is None:
            raise ValueError("schema is not available yet for this target")
        hits = [n for n in names if contains.lower() in n.lower()]
        hits += [n for n in difflib.get_close_matches(contains, names, n=5, cutoff=0.6) if n not in hits]
        return hits[:40]

    def require_translation(self) -> Translation:
        if not self.translation or not self.translation.supported:
            raise ToolStateError("rule is not translated for this target")
        return self.translation

    def set_findings(self, level: int, rationale: str, evasions: list[str], notes: str) -> Scores:
        self.require_translation()
        self.robustness = Robustness(level=level, rationale=rationale, evasions=evasions)
        self.analyst_notes = notes
        return self.scores()

    def hostless(self) -> bool:
        """A source with events but no host field (identity, SaaS, cloud audit logs: Okta, CloudTrail...)."""
        return bool(self.logsource_events) and not self.logsource_hosts

    def scores(self) -> Scores:
        tr = self.translation
        return score(
            hostless=self.hostless(),
            logsource_events=self.logsource_events,
            hits_per_day=self.backtest.get("hits_per_day") if self.backtest else None,
            logsource_hosts_pct=pct(self.logsource_hosts or 0, self.fleet_hosts) if self.fleet_hosts else None,
            field_events_pct={f: c.events_pct for f, c in self.coverage.items()},
            hits_per_1k_hosts_per_day=self.backtest["hits_per_1k_hosts_per_day"] if self.backtest else None,
            concentration={f: (tf.top1_share, tf.top3_share) for f, tf in self.tuning_fields.items()},
            backtest_ran=self.backtest is not None,
            hits=self.backtest["hits"] if self.backtest else None,
            events_per_host_day=(self.logsource_events / self.logsource_hosts / self.target.backtest_days)
            if self.logsource_hosts else None,
            field_groups=[(g.mode, g.fields) for g in tr.field_groups] if tr else None,
            t=load_thresholds(),
        )

    # Strands-mode conveniences
    def measure_coverage(self) -> dict:
        p = self.plan_schema()
        if p:
            try:
                self.execute(p)
            except QueryError:
                pass
        out = {}
        for q in self.plan_coverage():
            out = self.execute(q)
        return out


def present(result: dict) -> str:
    """Render an ingest result for a model: anything from log data is wrapped as untrusted."""
    if "untrusted" in result:
        return untrusted(result["untrusted"])
    return json.dumps(result, default=str)


# ======================= Strands tool sets =======================
def _guarded(fn):
    def wrapper(*a, **kw):
        try:
            return fn(*a, **kw)
        except (QueryError, GuardrailViolation, ToolStateError, ValueError) as e:
            return json.dumps({"error": str(e)})
    wrapper.__name__, wrapper.__doc__ = fn.__name__, fn.__doc__
    wrapper.__signature__ = inspect.signature(fn)
    wrapper.__annotations__ = fn.__annotations__
    return wrapper


def translator_tools(r: TargetRun) -> list:
    @tool
    @_guarded
    def get_translation() -> str:
        """Show the current pySigma translation for this target: baseline condition (published
        pipelines only), current condition, fields, fields missing from the schema, fields present
        but never populated, and mappings applied so far."""
        return json.dumps(r.translation_view())

    @tool
    @_guarded
    def search_schema(contains: str) -> str:
        """Search this target's field names (schema only, no log data).

        Args:
            contains: Case-insensitive substring, e.g. "command" or "executable".
        """
        return untrusted({"matches": r.search_schema(contains)})

    @tool
    @_guarded
    def check_population(field_names: list[str]) -> str:
        """Measure how often candidate fields are populated in this rule's log source
        (aggregate counts only). Use before proposing a mapping.

        Args:
            field_names: Up to 8 candidate field names from search_schema.
        """
        return present(r.execute(r.plan_population(field_names)))

    @tool
    @_guarded
    def propose_mapping(source_field: str, target_field: str, reason: str, side_effect: str) -> str:
        """Map a field the converted rule uses to the field that holds the same data on this target.
        pySigma applies it as a field-mapping pipeline stage; the card lists it for human approval.

        Args:
            source_field: Field in the current translation (after the published pipelines).
            target_field: Existing field on this target with the same meaning.
            reason: Why these hold the same data.
            side_effect: What changes in matching, e.g. "loses case-insensitivity". "none" if none.
        """
        r.apply_mapping(source_field, target_field, reason, side_effect)
        if r.translation.supported:
            r.measure_coverage()
        return json.dumps(r.translation_view())

    @tool
    @_guarded
    def finish_translation(notes: str) -> str:
        """Finish. Call once, last.

        Args:
            notes: What you changed and what remains unresolved, in one or two sentences.
        """
        r.translator_notes = notes
        return json.dumps({"status": "done"})

    @tool
    @_guarded
    def list_sources() -> str:
        """List the indices this target can read, with event and host counts over the backtest window
        (index names and counts only). Use it to find where the rule's logsource lives."""
        return present(r.execute(r.plan_sources()))

    @tool
    @_guarded
    def propose_logsource(index: str, filter: str, reason: str) -> str:
        """Map the rule's Sigma logsource to an index (and optional filter) on this target. DRAFT verifies
        it holds events in the window before translating against it; the card lists it for human approval.

        Args:
            index: An index name or pattern from list_sources, e.g. "logs-okta.system-*".
            filter: Optional boolean expression in the target's language selecting the rule's events inside
                that index, e.g. 'event.dataset == "okta.system"'. Empty string for none.
            reason: Why this index holds the events the rule's logsource describes.
        """
        out = r.execute(r.plan_logsource(index, filter, reason))
        if "accepted" in out and r.translation.supported:
            out["coverage"] = r.measure_coverage()
        return json.dumps(out, default=str)

    @tool
    @_guarded
    def sample_values(field_name: str) -> str:
        """Top 20 values of a field across the rule's log source (not just the rule's hits). Use it to check a
        mapping holds the rule's vocabulary, e.g. that okta.event_type contains values like
        "user.mfa.factor.deactivate" in the same format the rule uses.

        Args:
            field_name: A field on this target.
        """
        return present(r.execute(r.plan_sample(field_name)))

    tools = [get_translation, search_schema, check_population, propose_mapping, finish_translation]
    if r.platform.supports_discovery:
        tools[3:3] = [list_sources, propose_logsource, sample_values]
    return tools


def analyst_tools(r: TargetRun) -> list:
    @tool
    @_guarded
    def get_context() -> str:
        """The translated rule and the coverage DRAFT already measured on this target."""
        return json.dumps({"translation": r.translation_view(), "coverage": r.coverage_summary(),
                           "rule_yaml": r.rule_yaml}, default=str)

    @tool
    @_guarded
    def run_backtest() -> str:
        """Run the rule over history. Starts with a short probe window and widens to the full
        window only if the probe is fast. Returns hits, hits per 1k hosts per day, and distinct
        hosts and users."""
        try:
            out = r.execute(r.plan_backtest("probe"))
        except QueryError as e:
            out = {"error": str(e)}
            if r.pysigma_error and not r.query_fix:
                out["next"] = ("pySigma's query does not run on this target. If you can see why, propose a corrected "
                               "condition with propose_query_fix (DRAFT runs it; the card shows both for approval). "
                               "Otherwise report it in submit_findings.")
            return json.dumps(out)
        if out.get("widen"):
            try:
                out = r.execute(r.plan_backtest("full"))
            except QueryError:
                out = {**r.backtest, "window_days": r.window_days, "window_note": r.window_note}
        return json.dumps({**out, "window_note": r.window_note}, default=str)

    @tool
    @_guarded
    def top_values(field_name: str) -> str:
        """Top 10 values of a field among the rule's hits, with top-1 and top-3 share of all hits.

        Args:
            field_name: Field to group the rule's hits by (user, parent process, command line, host).
        """
        return present(r.execute(r.plan_top(field_name)))

    @tool
    @_guarded
    def test_tuning(field_name: str, exclude_values: list[str], rationale: str, robustness_tradeoff: str) -> str:
        """Measure how many hits an exclusion would remove. Nothing is changed anywhere.

        Args:
            field_name: Field to filter on.
            exclude_values: Exact values to exclude (from top_values).
            rationale: Why these values look benign.
            robustness_tradeoff: How an attacker could abuse this exclusion.
        """
        return present(r.execute(r.plan_tuning(field_name, exclude_values, rationale, robustness_tradeoff)))

    @tool
    @_guarded
    def propose_query_fix(condition: str, reason: str) -> str:
        """Only after run_backtest reports that pySigma's query fails on this target: give a corrected condition
        (the boolean expression after WHERE) that keeps the rule's logic. DRAFT runs it as the backtest; the card
        shows pySigma's query, its error and your fix side by side, for human approval.

        Args:
            condition: The corrected condition in the target's language. Same fields, values and logic.
            reason: What was wrong with pySigma's output and exactly what you changed.
        """
        out = r.execute(r.plan_query_fix(condition, reason))
        if out.get("widen"):
            try:
                out = r.execute(r.plan_backtest("full"))
            except QueryError:
                pass
        return json.dumps({**out, "query_fix": r.query_fix}, default=str)

    @tool
    @_guarded
    def explore(query: str, purpose: str) -> str:
        """Run one read-only ad-hoc query in this target's language for a question the other tools
        don't answer. DRAFT adds the time window and caps rows at 50. Prefer aggregations.

        Args:
            query: ES|QL starting with FROM <index>, or KQL starting with a table name.
            purpose: One sentence on what this query answers.
        """
        return present(r.execute(r.plan_explore(query, purpose)))

    @tool
    @_guarded
    def submit_findings(robustness_level: int, robustness_rationale: str, evasions: list[str], notes: str) -> str:
        """Finish this target. DRAFT computes the scores; you give the robustness judgment. Call once, last.

        Args:
            robustness_level: Summiting the Pyramid level 1-5 for the rule AS TRANSLATED on this target.
            robustness_rationale: One or two sentences, citing dialect behavior (e.g. case sensitivity).
            evasions: Concrete evasions that work on this target.
            notes: Anything the card writer should know (benign sources, gaps), citing measured numbers.
        """
        s = r.set_findings(robustness_level, robustness_rationale, evasions, notes)
        return json.dumps({"verdict": s.verdict.value, "reasons": s.verdict_reasons})

    return [get_context, run_backtest, top_values, test_tuning, propose_query_fix, explore, submit_findings]
