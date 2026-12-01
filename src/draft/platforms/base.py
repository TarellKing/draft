"""Platform interface: how DRAFT converts and measures on one query dialect.

Conversion always goes through pySigma backends and pipelines from the Sigma ecosystem
(SigmaHQ's pySigma plugin directory). DRAFT never hand-writes a rule's detection logic.
Metric queries are fixed templates per dialect and contain no time filter or row cap;
the dialect's guard adds both.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass

from sigma.processing.pipeline import ProcessingPipeline

from ..config import Target
from ..guardrails import QueryGuard


@dataclass
class Source:
    """Where the rule's events live on this target: an index (+filter) or a table."""

    name: str
    filter: str | None = None
    label: str = ""


class MissingLogsource(ValueError):
    """The rule's Sigma logsource has no index on this target yet. Discoverable, not a dead end."""

    def __init__(self, target: str, product, category, service):
        self.product, self.category, self.service = product, category, service
        self.key = f"{product}/{category or service}" if product and (category or service) else (category or service or product)
        super().__init__(f"target {target!r} has no logsource mapping for product={product} category={category} "
                         f"service={service}; the translator can discover one (`draft sources` -> `draft logsource`), "
                         f"or add it under `logsources:`")


class Platform(ABC):
    name: str
    dialect: str
    backend_package: str
    defaults: dict  # timestamp_field, host_field, user_field, fleet_source
    pipelines: dict[str, tuple[str, callable]]  # registry name -> (package, factory)
    default_pipelines: list[str]

    def __init__(self, target: Target):
        self.t = target
        self.ts = target.timestamp_field or self.defaults["timestamp_field"]
        self.host = target.host_field or self.defaults["host_field"]
        self.user = target.user_field or self.defaults["user_field"]
        self.fleet_source = target.fleet_source or self.defaults["fleet_source"]

    def pipeline_names(self) -> list[str]:
        return self.t.pipelines or self.default_pipelines

    def build_pipeline(self) -> ProcessingPipeline:
        pipe = ProcessingPipeline()
        for n in self.pipeline_names():
            if n not in self.pipelines:
                raise ValueError(f"unknown pySigma pipeline {n!r} for {self.name}; known: {sorted(self.pipelines)}")
            pipe = pipe + self.pipelines[n][1]()
        return pipe

    @abstractmethod
    def backend(self, pipeline: ProcessingPipeline): ...

    @abstractmethod
    def convert(self, rule_yaml: str, stages: list[tuple[str, dict, int]]):
        """Convert the rule with pySigma: the platform's pipelines, then DRAFT's mapping stages."""

    @abstractmethod
    def split_output(self, query: str, logsource: tuple) -> tuple[Source, str]:
        """Split pySigma output into (source, boolean condition). `logsource` is (product, category, service)."""

    @abstractmethod
    def guard(self) -> QueryGuard: ...

    # ---- schema ----
    def static_schema(self, source: Source) -> list[str] | None:
        """Field list known without querying, if the pipeline ships one."""
        return None

    @abstractmethod
    def schema_query(self, source: Source) -> str:
        """A query that returns columns but no rows."""

    # ---- metric templates ----
    # Every template takes `absent`: fields the target lacks. They are defined as null so the query
    # runs and a missing field simply never matches (Sigma semantics), without touching the logic.
    @abstractmethod
    def fleet_hosts(self, product: str | None = None) -> str: ...
    @abstractmethod
    def coverage(self, source: Source, fields: list[str], absent: list[str] = ()) -> str: ...
    @abstractmethod
    def backtest(self, source: Source, condition: str, absent: list[str] = ()) -> str: ...
    @abstractmethod
    def top_values(self, source: Source, condition: str, field: str, n: int = 10, absent: list[str] = ()) -> str: ...

    @abstractmethod
    def deploy_query(self, source: Source, condition: str) -> str:
        """The full converted query: source, source filter and the rule's condition."""

    # ---- log-source discovery (only for platforms whose sources aren't fixed by the pipeline) ----
    supports_discovery = False

    def list_sources(self) -> str:
        raise NotImplementedError

    def sample_values(self, source: Source, field: str, n: int = 20) -> str:
        raise NotImplementedError

    def source_events(self, source: Source) -> str:
        """Event count only: runs before the source's schema is known, so it names no field."""
        raise NotImplementedError

    def fleet_filter(self, product: str | None) -> str | None:
        return self.t.fleet_filters.get(product) if product else None
    @abstractmethod
    def exclusion(self, field: str, values: list[str]) -> str: ...
    @abstractmethod
    def and_(self, a: str, b: str) -> str: ...


def lit(value) -> str:
    """Double-quoted string literal, valid in both ES|QL and KQL."""
    return '"' + str(value).replace("\\", "\\\\").replace('"', '\\"') + '"'
