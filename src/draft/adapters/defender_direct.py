"""Read-only Defender XDR advanced hunting over Microsoft Graph, for labs and CI without an MCP server.

Only POST /security/runHuntingQuery is ever called. Use an app registration granted
ThreatHunting.Read.All and nothing else.
"""

from __future__ import annotations

import time

import httpx

from ..config import DirectConfig
from .base import SiemAdapter, Table, parse_tabular

GRAPH = "https://graph.microsoft.com/v1.0"


class DefenderDirectAdapter(SiemAdapter):
    def __init__(self, cfg: DirectConfig):
        if not (cfg.tenant_id and cfg.client_id and cfg.client_secret):
            raise ValueError("defender direct connection needs tenant_id, client_id and client_secret")
        self.cfg = cfg
        self.http = httpx.Client(base_url=cfg.url or GRAPH)
        self._token, self._exp = None, 0.0

    def _auth(self) -> str:
        if self._token and time.time() < self._exp - 60:
            return self._token
        r = httpx.post(
            f"https://login.microsoftonline.com/{self.cfg.tenant_id}/oauth2/v2.0/token",
            data={"grant_type": "client_credentials", "client_id": self.cfg.client_id,
                  "client_secret": self.cfg.client_secret, "scope": "https://graph.microsoft.com/.default"},
            timeout=30,
        )
        r.raise_for_status()
        body = r.json()
        self._token, self._exp = body["access_token"], time.time() + int(body.get("expires_in", 3600))
        return self._token

    def run(self, query: str, timeout_s: float) -> Table:
        r = self.http.post("/security/runHuntingQuery", json={"Query": query},
                           headers={"Authorization": f"Bearer {self._auth()}"}, timeout=timeout_s)
        if r.status_code >= 400:
            raise RuntimeError(f"advanced hunting error {r.status_code}: {r.text[:300]}")
        return parse_tabular(r.json())

    def close(self) -> None:
        self.http.close()
