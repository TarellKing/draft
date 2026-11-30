"""Elastic: pySigma ES|QL backend + Elastic's ECS pipelines."""

from __future__ import annotations

import re

from sigma.backends.elasticsearch import ESQLBackend

from ..guardrails import EsqlGuard
from .base import MissingLogsource, Platform, Source, lit


def q(field: str) -> str:
    return f"`{field.replace('`', '``')}`"


def _ecs_windows():
    from sigma.pipelines.elasticsearch.windows import ecs_windows
    return ecs_windows()


def _ecs_windows_old():
    from sigma.pipelines.elasticsearch.windows import ecs_windows_old
    return ecs_windows_old()


class Elastic(Platform):
    name = "elastic"
    dialect = "esql"
    backend_package = "pySigma-backend-elasticsearch (ESQLBackend)"
    defaults = {"timestamp_field": "@timestamp", "host_field": "host.name",
                "user_field": "user.name", "fleet_source": "logs-*"}
    pipelines = {
        "ecs_windows": ("pySigma-backend-elasticsearch", _ecs_windows),
        "ecs_windows_old": ("pySigma-backend-elasticsearch", _ecs_windows_old),
    }
    default_pipelines = ["ecs_windows"]

    def backend(self, pipeline):
        return ESQLBackend(pipeline)  # pySigma's backend, unmodified

    def split_output(self, query, rule):
        m = re.search(r"\|\s*where\s+(.*)$", query, re.IGNORECASE | re.DOTALL)
        if not m:
            raise ValueError(f"unexpected pySigma output: {query[:200]}")
        ls = rule.logsource
        match = self.t.logsource_for(ls.product, ls.category, ls.service)
        if not match:
            raise MissingLogsource(self.t.name, ls.product, ls.category, ls.service)
        key, src = match
        return Source(name=src.index, filter=src.filter, label=key), m.group(1).strip()

    def guard(self):
        lim = self.t.limits
        indices = {i.strip() for src in [self.fleet_source, *(ls.index for ls in self.t.logsources.values())]
                   for i in src.split(",") if i.strip()}
        return EsqlGuard(lim.max_queries, lim.max_rows, self.ts, as_of=self.t.as_of_iso(), indices=indices)

    def _base(self, s: Source, extra: str | None = None, absent=()) -> str:
        parts = [f"FROM {s.name}"]
        if absent:
            parts.append("EVAL " + ", ".join(f"{q(f)} = TO_STRING(NULL)" for f in absent))
        if s.filter:
            parts.append(f"WHERE {s.filter}")
        if extra:
            parts.append(f"WHERE {extra}")
        return " | ".join(parts)

    supports_discovery = True

    def deploy_query(self, s, cond):
        return self._base(s, f"({cond})")

    def list_sources(self):
        # Index names and event counts only; METADATA _index is the one metadata field the guard allows.
        return (f"FROM {self.fleet_source} METADATA _index | STATS events = COUNT(*), "
                f"hosts = COUNT_DISTINCT({q(self.host)}) BY index = _index | SORT events DESC | LIMIT 50")

    def source_events(self, s):
        return f"{self._base(s)} | STATS events = COUNT(*)"

    def sample_values(self, s, field, n=20):
        return (f"{self._base(s)} | STATS hits = COUNT(*) BY value = {q(field)} "
                f"| SORT hits DESC | LIMIT {int(n)}")

    def schema_query(self, s):
        # LIMIT 1, not 0: some MCP servers return rows as JSON objects and lose column names on an
        # empty result. DRAFT keeps only the column names and discards the row.
        return f"FROM {s.name} | LIMIT 1"

    def fleet_hosts(self, product=None):
        f = self.fleet_filter(product)
        return f"FROM {self.fleet_source}{' | WHERE ' + f if f else ''} | STATS fleet_hosts = COUNT_DISTINCT({q(self.host)})"

    def coverage(self, s, fields, absent=()):
        h = q(self.host)
        aggs = ["events = COUNT(*)", f"hosts = COUNT_DISTINCT({h})"]
        for i, f in enumerate(fields):
            # Count events, not values (COUNT(field) counts each value of a multi-value field), and treat ""
            # as empty, matching Defender's isnotempty(), so SIEM and EDR coverage are comparable.
            present = f'{q(f)} IS NOT NULL AND TO_STRING(MV_FIRST({q(f)})) != ""'
            aggs += [f"f{i}_events = COUNT(*) WHERE {present}", f"f{i}_hosts = COUNT_DISTINCT({h}) WHERE {present}"]
        return f"{self._base(s, absent=absent)} | STATS {', '.join(aggs)}"

    def backtest(self, s, cond, absent=()):
        h, u, t = q(self.host), q(self.user), q(self.ts)
        return (f"{self._base(s, f'({cond})', absent)} | STATS hits = COUNT(*), hosts = COUNT_DISTINCT({h}), "
                f"users = COUNT_DISTINCT({u}), first_seen = MIN({t}), last_seen = MAX({t})")

    def top_values(self, s, cond, field, n=10, absent=()):
        return (f"{self._base(s, f'({cond})', absent)} | STATS hits = COUNT(*), hosts = COUNT_DISTINCT({q(self.host)}) "
                f"BY value = {q(field)} | SORT hits DESC | LIMIT {int(n)}")

    def exclusion(self, field, values):
        return f"({q(field)} IS NULL OR {q(field)} NOT IN ({', '.join(lit(v) for v in values)}))"

    def and_(self, a, b):
        return f"({a}) AND {b}"
