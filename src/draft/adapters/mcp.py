"""Run guarded queries through the user's SIEM MCP server.

The LLM never receives this client. Only DRAFT's own tools call it, and the MCP client is
created with an allowlist containing exactly one tool: the configured read-only query tool.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import json
import re
import threading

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


async def _negotiate(session) -> None:
    """mcp 2.x negotiates per request (probing server/discover, else the legacy handshake); 1.x initializes."""
    try:
        from mcp.client.client import negotiate_auto
    except ImportError:
        await session.initialize()
        return
    await negotiate_auto(session)


class SyncSession:
    """A blocking MCP client session: the async SDK runs on its own event loop in a background thread.

    DRAFT's step commands are synchronous and short-lived, so one session lives for one command."""

    def __init__(self, transport, connect_timeout_s: float = 60.0):
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._loop.run_forever, name="draft-mcp", daemon=True)
        self._thread.start()
        self._ready: concurrent.futures.Future = concurrent.futures.Future()
        self._main = asyncio.run_coroutine_threadsafe(self._serve(transport), self._loop)
        try:
            self.session = self._ready.result(timeout=connect_timeout_s)
        except BaseException:
            self._stop_loop()
            raise

    async def _serve(self, transport) -> None:
        from mcp import ClientSession
        self._closing = asyncio.Event()
        try:
            async with transport() as (read, write, *_):
                async with ClientSession(read, write) as session:
                    await _negotiate(session)
                    self._ready.set_result(session)
                    await self._closing.wait()
        except BaseException as e:
            if not self._ready.done():
                self._ready.set_exception(e)
            else:
                raise

    def call(self, make_coro, timeout_s: float):
        return asyncio.run_coroutine_threadsafe(make_coro(self.session), self._loop).result(timeout=timeout_s)

    def list_tools(self) -> list:
        tools, cursor = [], None
        while True:
            from mcp import types
            params = types.PaginatedRequestParams(cursor=cursor) if cursor else None
            res = self.call(lambda s: s.list_tools(params=params) if params else s.list_tools(), 60)
            tools += res.tools
            cursor = getattr(res, "next_cursor", None) or getattr(res, "nextCursor", None)
            if not cursor:
                return tools

    def _stop_loop(self) -> None:
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(timeout=5)

    def close(self) -> None:
        if getattr(self, "_closing", None) is not None:
            self._loop.call_soon_threadsafe(self._closing.set)
            try:
                self._main.result(timeout=10)
            except BaseException:
                pass
        self._stop_loop()


def _get(obj, *names, default=None):
    """Field access across mcp 1.x (camelCase) and 2.x (snake_case) models."""
    for n in names:
        if hasattr(obj, n):
            return getattr(obj, n)
    return default


QUERY_ARGS = ("query", "sql", "spl", "esql", "kql", "q", "search")
TIME_ARGS = {"from": "{start}", "to": "{end}", "start": "{start}", "end": "{end}", "start_time": "{start}",
             "end_time": "{end}", "earliest": "{start}", "latest": "{end}", "time_from": "{start}",
             "time_to": "{end}"}


def _describe(t) -> dict:
    schema = _get(t, "input_schema", "inputSchema", default=None) or {}
    ann = _get(t, "annotations")
    return {"name": t.name, "description": (t.description or "")[:200],
            "args": list((schema.get("properties") or {}).keys()),
            "required": list(schema.get("required") or []),
            "read_only": _get(ann, "read_only_hint", "readOnlyHint") if ann else None,
            "destructive": _get(ann, "destructive_hint", "destructiveHint") if ann else None}


def list_tools(cfg: McpConfig) -> list[dict]:
    """Connect and list the server's tools with their argument names. Calls nothing."""
    client = SyncSession(_transport(cfg))
    try:
        return [_describe(t) for t in client.list_tools()]
    finally:
        client.close()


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
        self.client = SyncSession(_transport(cfg))
        try:
            tools = [_describe(t) for t in self.client.list_tools()]
            self.cfg = self._resolve(cfg, tools)
        except Exception:
            self.client.close()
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
        result = self.client.call(
            lambda s: s.call_tool(self.cfg.query_tool, args, read_timeout_seconds=timeout_s), timeout_s + 10)
        if _get(result, "is_error", "isError", default=False):
            raise RuntimeError(_text(result) or "MCP query failed")
        structured = _get(result, "structured_content", "structuredContent")
        if structured:
            return parse_tabular(structured)
        text = _text(result)
        try:
            return parse_tabular(json.loads(text))
        except json.JSONDecodeError as e:
            raise RuntimeError(f"MCP query tool returned non-JSON output: {text[:200]}") from e

    def close(self) -> None:
        self.client.close()


def _text(result) -> str:
    return "\n".join(getattr(c, "text", "") or "" for c in (_get(result, "content", default=None) or []))
