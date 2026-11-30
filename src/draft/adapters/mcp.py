"""Run guarded queries through the user's SIEM MCP server.

The LLM never receives this client. Only DRAFT's own tools call it, and the MCP client is
created with an allowlist containing exactly one tool: the configured read-only query tool.
"""

from __future__ import annotations

import json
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


def list_tools(cfg: McpConfig) -> list[dict]:
    """Connect and list the server's tools with their argument names (for `draft init`). Calls nothing."""
    client = MCPClient(_transport(cfg))
    client.start()
    try:
        out = []
        for t in client.list_tools_sync():
            spec = t.tool_spec
            schema = (spec.get("inputSchema") or {}).get("json") or {}
            out.append({"name": t.tool_name, "description": (spec.get("description") or "")[:200],
                        "args": list((schema.get("properties") or {}).keys()),
                        "required": list(schema.get("required") or [])})
        return out
    finally:
        client.stop(None, None, None)


class McpAdapter(SiemAdapter):
    def __init__(self, cfg: McpConfig):
        self.cfg = cfg
        self.client = MCPClient(_transport(cfg), tool_filters={"allowed": [cfg.query_tool]})
        self.client.start()
        names = [t.tool_name for t in self.client.list_tools_sync()]
        if cfg.query_tool not in names:
            self.client.stop(None, None, None)
            raise RuntimeError(
                f"MCP server does not expose query tool {cfg.query_tool!r}. "
                "Check `query_tool` in your profile."
            )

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
