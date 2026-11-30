"""SIEM packs: one YAML file per SIEM/EDR query language, shipped with DRAFT.

A pack says which pySigma converter and pipelines translate a rule, and holds DRAFT's fixed counting
queries for that language. It never holds detection logic: the rule's condition always comes from pySigma.

    platforms/packs/<name>/pack.yaml       the language (this module)
    platforms/packs/<name>/mcp/*.yaml      MCP presets: how to reach that SIEM's MCP servers

Templates are Python format strings. Code builds the pieces, so a pack only arranges them:
    {source}   the rule's source: index (+ filter) or table, via the `source*` templates
    {cond}     the rule's condition (already in the pack's language)
    {host} {user} {ts} {field}   quoted field names;  {host_raw} {field_raw} ...  unquoted
    {window}   time window marker (template guard only); the guard replaces it
"""

from __future__ import annotations

import importlib
import re
from dataclasses import dataclass
from functools import lru_cache
from typing import ClassVar
from pathlib import Path

import yaml
from pydantic import BaseModel, Field

from ..config import Target
from ..guardrails import EsqlGuard, KqlGuard, TemplateGuard
from .base import MissingLogsource, Platform, Source, lit

PACKS_DIR = Path(__file__).parent / "packs"


# ---------------------------------------------------------------- schema
class PipelineSpec(BaseModel):
    package: str
    factory: str | None = None  # "module:function"; None for isolated converters (named, resolved there)


class Isolated(BaseModel):
    """Run the converter in its own environment, for converters whose pySigma version clashes with DRAFT's."""
    packages: list[str]


class Converter(BaseModel):
    backend: str                      # "module:Class"
    backend_package: str
    pipelines: dict[str, PipelineSpec] = Field(default_factory=dict)
    default_pipelines: list[str] = Field(default_factory=list)
    isolated: Isolated | None = None


class Output(BaseModel):
    pattern: str = r"(?P<condition>.*)"   # regex over pySigma's output; may capture `table`
    source: str = "logsource"             # logsource: from the profile's `logsources:` | table: from the output


class Fields(BaseModel):
    quote: str = "none"                   # backtick | kql | double | single | none
    timestamp: str
    host: str
    user: str
    fleet_source: str


class TimeFilter(BaseModel):
    now: str            # e.g. "earliest=-{days}d latest=now"
    as_of: str          # e.g. "earliest={start_epoch} latest={end_epoch}"


class Pack(BaseModel):
    name: str
    title: str
    dialect: str
    status: str = "stable"            # stable | experimental | conversion-only
    converter: Converter
    output: Output = Field(default_factory=Output)
    fields: Fields
    guard: str = "template"           # esql | kql | template
    time_filter: TimeFilter | None = None
    schema_tables: str | None = None  # "module:ATTR" -> {table: [fields]}
    templates: dict[str, str] = Field(default_factory=dict)
    setup_hint: str | None = None     # shown by `draft init` when connecting (URL format, auth headers)

    REQUIRED: ClassVar[tuple] = ("source", "fleet_hosts", "coverage", "coverage_field", "backtest", "top_values",
                "exclusion", "and", "deploy", "schema")

    def measurable(self) -> bool:
        return all(k in self.templates for k in self.REQUIRED)


@lru_cache(maxsize=None)
def load_pack(name: str) -> Pack:
    path = PACKS_DIR / name / "pack.yaml"
    if not re.fullmatch(r"[a-z0-9_]+", name) or not path.exists():
        raise ValueError(f"no SIEM pack named {name!r}; installed: {available_packs()}")
    pack = Pack.model_validate(yaml.safe_load(path.read_text()))
    if pack.guard == "template" and not pack.time_filter and pack.measurable():
        raise ValueError(f"pack {name}: a template guard needs `time_filter`")
    return pack


def available_packs() -> list[str]:
    return sorted(p.parent.name for p in PACKS_DIR.glob("*/pack.yaml"))


def _resolve(spec: str):
    mod, _, attr = spec.partition(":")
    return getattr(importlib.import_module(mod), attr)


def _tables(spec: str) -> dict:
    obj = _resolve(spec)
    return obj() if callable(obj) else obj


# ---------------------------------------------------------------- conversion
@dataclass
class Converted:
    query: str
    logsource: tuple[str | None, str | None, str | None]   # product, category, service (after the pipelines)
    detections: dict[str, tuple[list[str], bool]]            # name -> (fields after mapping, is alternatives)


def _det_fields(det) -> list[str]:
    from sigma.rule import SigmaDetection
    out = []
    for i in det.detection_items:
        out += _det_fields(i) if isinstance(i, SigmaDetection) else ([i.field] if i.field else [])
    return out


def detections_of(rule) -> dict[str, tuple[list[str], bool]]:
    from sigma.rule import SigmaDetection
    out = {}
    for name, det in rule.detection.detections.items():
        is_alt = len(det.detection_items) > 1 and all(isinstance(i, SigmaDetection) for i in det.detection_items)
        out[name] = (list(dict.fromkeys(_det_fields(det))), is_alt)
    return out


def mapping_pipeline(name: str, mapping: dict[str, str], priority: int):
    from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
    from sigma.processing.transformations import FieldMappingTransformation
    return ProcessingPipeline(name=name, priority=priority, items=[
        ProcessingItem(identifier=name, transformation=FieldMappingTransformation(dict(mapping)))])


# ---------------------------------------------------------------- quoting
def _quote(style: str, f: str) -> str:
    if style == "backtick":
        return f"`{f.replace('`', '``')}`"
    if style == "kql":
        return f if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", f) else f"['{f}']"
    if style == "double":
        return '"' + f.replace('"', '\\"') + '"'
    if style == "single":
        return "'" + f.replace("'", "\\'") + "'"
    return f


class PackPlatform(Platform):
    """A Platform whose language comes entirely from a pack."""

    def __init__(self, target: Target, pack: Pack | None = None):
        self.pack = pack or load_pack(target.platform)
        p = self.pack
        self.name, self.dialect = p.name, p.dialect
        self.backend_package = p.converter.backend_package
        self.defaults = {"timestamp_field": p.fields.timestamp, "host_field": p.fields.host,
                         "user_field": p.fields.user, "fleet_source": p.fields.fleet_source}
        self.pipelines = {n: (s.package, (lambda s=s: _resolve(s.factory)()) if s.factory else None)
                          for n, s in p.converter.pipelines.items()}
        self.default_pipelines = p.converter.default_pipelines
        self.supports_discovery = all(k in p.templates for k in ("list_sources", "source_events", "sample_values"))
        self._guard = None
        super().__init__(target)

    # ---- conversion ----
    def convert(self, rule_yaml: str, stages: list[tuple[str, dict, int]]) -> Converted:
        """Convert with the pack's pipelines plus DRAFT's mapping stages (name, mapping, priority)."""
        for n in self.pipeline_names():
            if n not in self.pipelines:
                raise ValueError(f"unknown pySigma pipeline {n!r} for {self.name}; known: {sorted(self.pipelines)}")
        if self.pack.converter.isolated:
            from .isolated import convert_isolated
            return convert_isolated(self.pack.converter, self.pipeline_names(), rule_yaml, stages)
        from sigma.collection import SigmaCollection
        rule = SigmaCollection.from_yaml(rule_yaml).rules[0]
        pipe = self.build_pipeline()
        for name, mapping, prio in stages:
            pipe = pipe + mapping_pipeline(name, mapping, prio)
        out = self.backend(pipe).convert_rule(rule)  # pySigma's backend, unmodified; maps `rule` in place
        if len(out) != 1:
            raise ValueError("rule converted to multiple queries; DRAFT expects one")
        ls = rule.logsource
        return Converted(str(out[0]), (ls.product, ls.category, ls.service), detections_of(rule))

    def backend(self, pipeline):
        return _resolve(self.pack.converter.backend)(pipeline)

    def split_output(self, query, logsource):
        m = re.search(self.pack.output.pattern, query, re.IGNORECASE | re.DOTALL)
        if not m or not m.group("condition").strip():
            raise ValueError(f"unexpected pySigma output: {query[:200]}")
        cond = m.group("condition").strip()
        if self.pack.output.source == "table":
            table = m.group("table").strip()
            return Source(name=table, label=table), cond
        product, category, service = logsource
        match = self.t.logsource_for(product, category, service)
        if not match:
            raise MissingLogsource(self.t.name, product, category, service)
        key, src = match
        return Source(name=src.index, filter=src.filter, label=key), cond

    # ---- guard ----
    def guard(self):
        lim, p = self.t.limits, self.pack
        if p.guard == "esql":
            indices = {i.strip() for src in [self.fleet_source, *(ls.index for ls in self.t.logsources.values())]
                       for i in src.split(",") if i.strip()}
            g = EsqlGuard(lim.max_queries, lim.max_rows, self.ts, as_of=self.t.as_of_iso(), indices=indices)
        elif p.guard == "kql":
            tables = set(_tables(p.schema_tables)) if p.schema_tables else None
            g = KqlGuard(lim.max_queries, lim.max_rows, self.ts, as_of=self.t.as_of_iso(), tables=tables)
        elif p.guard == "template":
            tf = p.time_filter
            g = TemplateGuard(lim.max_queries, lim.max_rows, self.ts, as_of=self.t.as_of_iso(),
                              now_filter=tf.now if tf else "", as_of_filter=tf.as_of if tf else "")
        else:
            raise ValueError(f"pack {p.name}: unknown guard {p.guard!r}")
        self._guard = g
        return g

    # ---- rendering ----
    def _q(self, f: str) -> str:
        return _quote(self.pack.fields.quote, f)

    def _t(self, key: str) -> str:
        t = self.pack.templates.get(key)
        if t is None:
            if not self.pack.measurable():
                raise ValueError(f"the {self.pack.title} pack converts rules but has no counting queries yet "
                                 f"(status: {self.pack.status}); `draft translate` works, `draft assess` doesn't")
            raise ValueError(f"the {self.pack.title} pack has no {key!r} template")
        return t

    def _render(self, key: str, **kw) -> str:
        base = {"host": self._q(self.host), "user": self._q(self.user), "ts": self._q(self.ts),
                "host_raw": self.host, "user_raw": self.user, "ts_raw": self.ts,
                "fleet_source": self.fleet_source, "window": TemplateGuard.MARKER}
        out = self._t(key).format(**{**base, **kw}).strip()
        if self._guard is not None and isinstance(self._guard, TemplateGuard):
            self._guard.allow(out)
        return out

    def _source(self, s: Source, cond: str | None = None, absent=(), window: bool = True) -> str:
        t = self.pack.templates
        filt = t["source_filter"].format(filter=s.filter) if s.filter and "source_filter" in t else ""
        abs_ = ""
        if absent and "absent" in t:
            abs_ = t["absent"].format(items=t.get("absent_sep", ", ").join(
                t["absent_item"].format(f=self._q(f)) for f in absent))
        c = t["source_cond"].format(cond=cond) if cond is not None else ""
        w = TemplateGuard.MARKER if window else ""
        return t["source"].format(index=s.name, filter=filt, absent=abs_, cond=c, window=w)

    def deploy_query(self, s, cond):
        return re.sub(r"[ \t]{2,}", " ", self._t("deploy").format(
            source=self._source(s, cond, window=False), cond=cond, index=s.name)).strip()

    def schema_query(self, s):
        return self._render("schema", source=self._source(s), index=s.name)

    def static_schema(self, s):
        if not self.pack.schema_tables:
            return None
        cols = _tables(self.pack.schema_tables).get(s.name)
        return list(cols) if cols else None

    def fleet_hosts(self, product=None):
        f = self.fleet_filter(product)
        ff = self.pack.templates.get("fleet_filter", "").format(filter=f) if f else ""
        return self._render("fleet_hosts", fleet_filter=ff)

    def coverage(self, s, fields, absent=()):
        aggs = "".join(self._t("coverage_field").format(i=i, f=self._q(f), f_raw=f, host=self._q(self.host),
                                                         host_raw=self.host) for i, f in enumerate(fields))
        return self._render("coverage", source=self._source(s, absent=absent), field_aggs=aggs)

    def backtest(self, s, cond, absent=()):
        return self._render("backtest", source=self._source(s, cond, absent))

    def top_values(self, s, cond, field, n=10, absent=()):
        return self._render("top_values", source=self._source(s, cond, absent), field=self._q(field),
                            field_raw=field, n=int(n))

    def exclusion(self, field, values):
        return self._t("exclusion").format(field=self._q(field), field_raw=field,
                                           values=", ".join(lit(v) for v in values))

    def and_(self, a, b):
        return self._t("and").format(a=a, b=b)

    # ---- discovery ----
    def list_sources(self):
        return self._render("list_sources")

    def source_events(self, s):
        return self._render("source_events", source=self._source(s))

    def sample_values(self, s, field, n=20):
        return self._render("sample_values", source=self._source(s), field=self._q(field), field_raw=field, n=int(n))

