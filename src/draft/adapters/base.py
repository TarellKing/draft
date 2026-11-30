from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass


@dataclass
class Table:
    columns: list[str]
    rows: list[list]

    def records(self) -> list[dict]:
        return [dict(zip(self.columns, r)) for r in self.rows]

    def first(self) -> dict:
        recs = self.records()
        return recs[0] if recs else {}


class SiemAdapter(ABC):
    """Runs one already-guarded query and returns a small table. Nothing else."""

    @abstractmethod
    def run(self, query: str, timeout_s: float) -> Table: ...

    def close(self) -> None:  # pragma: no cover - optional
        pass


def parse_tabular(payload) -> Table:
    """Accept the common tabular shapes SIEM APIs and MCP servers return.

    - ES|QL native: {"columns": [{"name": ..}], "values": [[..]]}
    - Agent Builder style: {"results": [{"type": "esql_results"|"tabular_data", "data": {...}}]}
    - list of dicts: [{"a": 1}, ...]
    - any of these as a JSON string (MCP tools that return text: {"result": "<json>"})
    """
    if isinstance(payload, str):
        import json
        try:
            payload = json.loads(payload)
        except json.JSONDecodeError as e:
            raise ValueError(f"result is text, not a table: {payload[:200]}") from e
        if isinstance(payload, str):
            raise ValueError(f"result is text, not a table: {payload[:200]}")
    if isinstance(payload, dict):
        if "columns" in payload and ("values" in payload or "rows" in payload):
            cols = [c["name"] if isinstance(c, dict) else c for c in payload["columns"]]
            return Table(cols, payload.get("values", payload.get("rows", [])))
        for key in ("results", "data", "result"):
            if key in payload:
                inner = payload[key]
                if isinstance(inner, list) and inner and isinstance(inner[0], dict) and "data" in inner[0]:
                    inner = inner[0]["data"]
                return parse_tabular(inner)
    if isinstance(payload, list):
        if not payload:
            return Table([], [])
        if all(isinstance(r, dict) for r in payload):
            cols = list(dict.fromkeys(k for r in payload for k in r))
            return Table(cols, [[r.get(c) for c in cols] for r in payload])
    raise ValueError(f"unrecognized tabular result shape: {str(payload)[:200]}")
