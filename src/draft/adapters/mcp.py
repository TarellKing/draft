"""Run guarded queries through the user's SIEM MCP server.

The LLM never receives this client. Only DRAFT's own tools call it, and the MCP client is
created with an allowlist containing exactly one tool: the configured read-only query tool.
"""

from __future__ import annotations

import json
import re
import uuid
from datetime import timedelta

from strands.tools.mcp import MCPClient

from ..config import McpConfig
from .base import SiemAdapter, Table, parse_tabular


def _http_transport(url: str, headers: dict):
    """Streamable HTTP on either `mcp` line: 1.x takes headers directly, 2.x takes a configured HTTP client."""
    try:
        from mcp.client.streamable_http import streamablehttp_client  # mcp 1.x
        return lambda: streamablehttp_client(url, headers=headers)
    except ImportError:
        pass
    from contextlib import asynccontextmanager

    from mcp.client.streamable_http import streamable_http_client
    from mcp.shared._httpx_utils import create_mcp_http_client

    @asynccontextmanager
    async def transport():
        async with create_mcp_http_client(headers=headers) as client, \
                streamable_http_client(url=url, http_client=client) as streams:
            yield streams
    return transport


def _transport(cfg: McpConfig):
    if cfg.transport == "streamable_http":
        return _http_transport(cfg.url, cfg.headers)
    from mcp import StdioServerParameters
    from mcp.client.stdio import stdio_client

    params = StdioServerParameters(command=cfg.command, args=cfg.args, env=cfg.env or None)
    return lambda: stdio_client(params)


QUERY_ARGS = ("query", "sql", "spl", "esql", "kql", "q", "search")
TIME_ARGS = {"from": "{start}", "to": "{end}", "start": "{start}", "end": "{end}", "start_time": "{start}",
             "end_time": "{end}", "earliest": "{start}", "latest": "{end}", "time_from": "{start}",
             "time_to": "{end}"}


def _describe(t) -> dict:
    spec = t.tool_spec
    schema = (spec.get("inputSchema") or {}).get("json") or {}
    ann = getattr(getattr(t, "mcp_tool", None), "annotations", None)
    return {"name": t.tool_name, "description": (spec.get("description") or "")[:200],
            "args": list((schema.get("properties") or {}).keys()),
            "required": list(schema.get("required") or []),
            "read_only": getattr(ann, "readOnlyHint", None), "destructive": getattr(ann, "destructiveHint", None)}


def list_tools(cfg: McpConfig) -> list[dict]:
    """Connect and list the server's tools with their argument names. Calls nothing."""
    client = MCPClient(_transport(cfg))
    client.start()
    try:
        return [_describe(t) for t in client.list_tools_sync()]
    finally:
        client.stop(None, None, None)


def query_arg_of(tool: dict) -> str | None:
    """The argument of a tool that holds a query: exact names first, then names containing one (sql_query)."""
    best = None
    for a in tool["args"]:
        words = re.split(r"[_\-\s]+", a.lower())
        hits = [QUERY_ARGS.index(w) for w in words if w in QUERY_ARGS]
        if hits:
            score = min(hits) + (0 if a.lower() in QUERY_ARGS else 10) - (5 if a in tool["required"] else 0)
            if best is None or score < best[0]:
                best = (score, a)
    return best[1] if best else None


def pick_query_tool(tools: list[dict]) -> tuple[str, str] | None:
    """(tool, query argument) for the tool that runs a query. Never a tool marked destructive; read-only
    tools first."""
    best = None
    for t in tools:
        if t.get("destructive"):
            continue
        arg = query_arg_of(t)
        if arg:
            rank = (0 if t.get("read_only") else 1, 0 if arg.lower() in QUERY_ARGS else 1, 0 if arg in t["required"] else 1)
            if best is None or rank < best[0]:
                best = (rank, t["name"], arg)
    return (best[1], best[2]) if best else None


def time_args_of(tool: dict) -> dict:
    return {a: TIME_ARGS[a.lower()] for a in tool["args"] if a.lower() in TIME_ARGS}


class McpAdapter(SiemAdapter):
    """Calls exactly one tool on the SIEM's MCP server: the profile's `query_tool`, or, when that's unset, the
    tool DRAFT finds that takes a query. Its query argument and time-range arguments are found the same way."""

    def __init__(self, cfg: McpConfig):
        self.client = MCPClient(_transport(cfg))
        self.client.start()
        try:
            tools = [_describe(t) for t in self.client.list_tools_sync()]
            self.cfg = self._resolve(cfg, tools)
        except Exception:
            self.client.stop(None, None, None)
            raise

    @staticmethod
    def _resolve(cfg: McpConfig, tools: list[dict]) -> McpConfig:
        names = [t["name"] for t in tools]
        if cfg.query_tool:
            if cfg.query_tool not in names:
                raise RuntimeError(f"MCP server has no tool {cfg.query_tool!r} (it has {names}); "
                                   "fix `query_tool` in the profile or remove it to let DRAFT pick")
            tool = next(t for t in tools if t["name"] == cfg.query_tool)
        else:
            pick = pick_query_tool(tools)
            if not pick:
                raise RuntimeError(f"none of this MCP server's tools takes a query ({names}); DRAFT needs one that "
                                   "runs a query and returns rows. Set `query_tool` in the profile if one does")
            tool = next(t for t in tools if t["name"] == pick[0])
        arg = cfg.query_arg or query_arg_of(tool) or (tool["args"][0] if tool["args"] else "query")
        extra = cfg.extra_args if "extra_args" in cfg.model_fields_set else time_args_of(tool)
        return cfg.model_copy(update={"query_tool": tool["name"], "query_arg": arg, "extra_args": extra})

    def describe(self) -> str:
        times = f", time range in {list(self.cfg.extra_args)}" if self.wants_window else ""
        return f"MCP tool {self.cfg.query_tool}({self.cfg.query_arg}=<query>{times})"

    @property
    def wants_window(self) -> bool:
        """True when the tool takes the time range as arguments (DRAFT then passes the query's window)."""
        return any(isinstance(v, str) and "{" in v for v in self.cfg.extra_args.values())

    def run(self, query: str, timeout_s: float, window: dict | None = None) -> Table:
        extra = {k: v.format(**window) if window and isinstance(v, str) else v for k, v in self.cfg.extra_args.items()}
        args = {**extra, self.cfg.query_arg: query}
        result = self.client.call_tool_sync(
            tool_use_id=f"draft-{uuid.uuid4().hex[:8]}",
            name=self.cfg.query_tool,
            arguments=args,
            read_timeout_seconds=timedelta(seconds=timeout_s),
        )
        if result.get("status") == "error":
            raise RuntimeError(_text(result) or "MCP query failed")
        if result.get("structuredContent"):
            return parse_tabular(result["structuredContent"])
        text = _text(result)
        try:
            return parse_tabular(json.loads(text))
        except json.JSONDecodeError as e:
            raise RuntimeError(f"MCP query tool returned non-JSON output: {text[:200]}") from e

    def close(self) -> None:
        self.client.stop(None, None, None)


def _text(result) -> str:
    return "\n".join(c.get("text", "") for c in result.get("content", []) if isinstance(c, dict))
