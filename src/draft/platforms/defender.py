"""Microsoft Defender XDR: pySigma Kusto backend + its microsoft_xdr pipeline (KQL, advanced hunting)."""

from __future__ import annotations

import re

from sigma.backends.kusto import KustoBackend

from ..guardrails import KqlGuard
from .base import Platform, Source, lit


def k(field: str) -> str:
    return field if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", field) else f"['{field}']"


def _xdr():
    from sigma.pipelines.microsoftxdr import microsoft_xdr_pipeline
    return microsoft_xdr_pipeline()


def _tables() -> dict:
    from sigma.pipelines.microsoftxdr.tables import MICROSOFT_XDR_TABLES
    return MICROSOFT_XDR_TABLES


class DefenderXDR(Platform):
    name = "defender_xdr"
    dialect = "kql"
    backend_package = "pySigma-backend-kusto (KustoBackend)"
    defaults = {"timestamp_field": "Timestamp", "host_field": "DeviceName",
                "user_field": "AccountName", "fleet_source": "DeviceInfo"}
    pipelines = {"microsoft_xdr": ("pySigma-backend-kusto", _xdr)}
    default_pipelines = ["microsoft_xdr"]

    def backend(self, pipeline):
        return KustoBackend(pipeline)

    def split_output(self, query, rule):
        table, _, rest = query.partition("\n")
        m = re.match(r"\s*\|\s*where\s+(.*)$", rest, re.IGNORECASE | re.DOTALL)
        if not table.strip() or not m:
            raise ValueError(f"unexpected pySigma output: {query[:200]}")
        return Source(name=table.strip(), label=table.strip()), m.group(1).strip()

    def guard(self):
        lim = self.t.limits
        return KqlGuard(lim.max_queries, lim.max_rows, self.ts, as_of=self.t.as_of_iso(), tables=set(_tables()))

    def static_schema(self, s):
        cols = _tables().get(s.name)
        return list(cols) if cols else None

    def deploy_query(self, s, cond):
        return f"{s.name}\n| where {cond}"

    def schema_query(self, s):
        return f"{s.name} | take 0"

    def _src(self, s: Source, absent=()) -> str:
        return s.name + ("".join(f" | extend {k(f)} = tostring('')" for f in absent) if absent else "")

    def fleet_hosts(self, product=None):
        f = self.fleet_filter(product)
        return f"{self.fleet_source}{' | where ' + f if f else ''} | summarize fleet_hosts = dcount({k(self.host)})"

    def coverage(self, s, fields, absent=()):
        h = k(self.host)
        aggs = ["events = count()", f"hosts = dcount({h})"]
        for i, f in enumerate(fields):
            aggs += [f"f{i}_events = countif(isnotempty({k(f)}))", f"f{i}_hosts = dcountif({h}, isnotempty({k(f)}))"]
        return f"{self._src(s, absent)} | summarize {', '.join(aggs)}"

    def backtest(self, s, cond, absent=()):
        h, u, t = k(self.host), k(self.user), k(self.ts)
        return (f"{self._src(s, absent)} | where {cond} | summarize hits = count(), hosts = dcount({h}), "
                f"users = dcount({u}), first_seen = min({t}), last_seen = max({t})")

    def top_values(self, s, cond, field, n=10, absent=()):
        return (f"{self._src(s, absent)} | where {cond} | summarize hits = count(), hosts = dcount({k(self.host)}) "
                f"by value = tostring({k(field)}) | top {int(n)} by hits desc")

    def exclusion(self, field, values):
        return f"(isempty({k(field)}) or {k(field)} !in ({', '.join(lit(v) for v in values)}))"

    def and_(self, a, b):
        return f"({a}) and {b}"
