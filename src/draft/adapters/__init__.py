from __future__ import annotations

from ..config import Target
from .base import SiemAdapter, Table, parse_tabular

__all__ = ["SiemAdapter", "Table", "parse_tabular", "make_adapter"]


def make_adapter(target: Target) -> SiemAdapter | None:
    """None for relay targets: the coding agent runs their queries."""
    if target.connection == "relay":
        return None
    if target.connection == "mcp":
        if not target.mcp:
            raise ValueError(f"target {target.name!r}: connection is 'mcp' but no `mcp:` block is set")
        from .mcp import McpAdapter
        return McpAdapter(target.mcp)
    if not target.direct:
        raise ValueError(f"target {target.name!r}: connection is 'direct' but no `direct:` block is set")
    if target.platform == "elastic":
        from .elastic_direct import ElasticDirectAdapter
        return ElasticDirectAdapter(target.direct)
    if target.platform == "defender_xdr":
        from .defender_direct import DefenderDirectAdapter
        return DefenderDirectAdapter(target.direct)
    raise ValueError(f"no direct adapter for {target.platform}")
