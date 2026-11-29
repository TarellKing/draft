"""Read-only ES|QL over HTTP, for labs and CI where no MCP server runs.

Only POST /_query is ever called. Use an API key whose role has `read` on the log indices
and nothing else.
"""

from __future__ import annotations

import httpx

from ..config import DirectConfig
from .base import SiemAdapter, Table, parse_tabular


class ElasticDirectAdapter(SiemAdapter):
    def __init__(self, cfg: DirectConfig):
        headers = {"Content-Type": "application/json"}
        auth = None
        if cfg.api_key:
            headers["Authorization"] = f"ApiKey {cfg.api_key}"
        elif cfg.username:
            auth = (cfg.username, cfg.password or "")
        self.http = httpx.Client(base_url=cfg.url, headers=headers, auth=auth, verify=cfg.verify_tls)

    def run(self, query: str, timeout_s: float) -> Table:
        r = self.http.post("/_query", json={"query": query}, timeout=timeout_s)
        if r.status_code >= 400:
            raise RuntimeError(f"ES|QL error {r.status_code}: {r.text[:300]}")
        return parse_tabular(r.json())

    def close(self) -> None:
        self.http.close()
