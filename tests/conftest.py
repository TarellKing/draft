from __future__ import annotations

import re
from pathlib import Path

import pytest

from draft.adapters.base import SiemAdapter, Table
from draft.config import Profile

ROOT = Path(__file__).resolve().parents[1]
CERTUTIL = str(ROOT / "rules/windows/process_creation/certutil_remote_download.yml")
CRADLE = str(ROOT / "rules/windows/ps_script/download_cradle_scriptblock.yml")


class FakeTarget(SiemAdapter):
    """Answers DRAFT's fixed ES|QL and KQL query shapes with canned aggregates."""

    def __init__(self, *, fleet=1000, ls_events=500_000, ls_hosts=950, field_pct=None,
                 hits=4200, top=None, tuned_hits=300, columns=None, sources=None, fail_on=None):
        self.fleet, self.ls_events, self.ls_hosts = fleet, ls_events, ls_hosts
        self.field_pct = field_pct or {}
        self.hits, self.tuned_hits = hits, tuned_hits
        self.top = top or [["C:\\Program Files\\Backup\\agent.exe", 3800, 12], ["C:\\Windows\\explorer.exe", 300, 200]]
        self.columns = columns
        self.sources = sources or {}  # index -> (events, hosts), for log-source discovery
        self.fail_on = fail_on        # queries containing this text fail, like a real dialect error
        self.seen: list[str] = []

    def run(self, query: str, timeout_s: float) -> Table:
        self.seen.append(query)
        if self.fail_on and self.fail_on in query:
            raise RuntimeError("ES|QL error 400: Invalid pattern for LIKE")
        if "fleet_hosts =" in query:
            return Table(["fleet_hosts"], [[self.fleet]])
        if "METADATA _index" in query:
            return Table(["events", "hosts", "index"], [[e, h, i] for i, (e, h) in self.sources.items()])
        idx = re.match(r"FROM (\S+)", query)
        if idx and idx.group(1) in self.sources and query.rstrip().split("| LIMIT")[0].rstrip().endswith("STATS events = COUNT(*)"):
            return Table(["events"], [[self.sources[idx.group(1)][0]]])
        if "events = COUNT(*)" in query or "events = count()" in query:
            fields = re.findall(r"f(\d+)_events = COUNT\(\*\) WHERE `([^`]+)`", query) or \
                     re.findall(r"f(\d+)_events = countif\(isnotempty\((?:\['([^']+)'\]|([A-Za-z_]\w*))", query)
            cols, row = ["events", "hosts"], [self.ls_events, self.ls_hosts]
            for m in fields:
                i, f = m[0], next(x for x in m[1:] if x)
                p = self.field_pct.get(f, 100.0) / 100
                cols += [f"f{i}_events", f"f{i}_hosts"]
                row += [int(self.ls_events * p), int(self.ls_hosts * p)]
            return Table(cols, [row])
        if "by value =" in query.lower():
            return Table(["hits", "hosts", "value"], [[h, n, v] for v, h, n in self.top])
        if "hits = COUNT(*)" in query or "hits = count()" in query:
            excluded = "NOT IN" in query or "!in" in query
            return Table(["hits", "hosts", "users", "first_seen", "last_seen"],
                         [[self.tuned_hits if excluded else self.hits, 40, 7, "2026-11-19", "2026-11-26"]])
        if ("STATS" not in query and query.rstrip().endswith("LIMIT 1")) or "take 0" in query:
            return Table(self.columns or ["@timestamp", "host.name", "process.executable",
                                          "process.pe.original_file_name", "process.command_line",
                                          "process.parent.executable", "user.name"], [])
        return Table(["n"], [[1]])


@pytest.fixture
def profile() -> Profile:
    return Profile.model_validate({
        "targets": [
            {"name": "elastic", "role": "siem", "platform": "elastic", "connection": "direct",
             "direct": {"url": "http://fake"},
             "logsources": {"windows/process_creation": {"index": "logs-*", "filter": 'event.code == "1"'},
                            "windows/ps_script": {"index": "logs-*", "filter": 'event.code == "4104"'}}},
            {"name": "defender", "role": "edr", "platform": "defender_xdr", "connection": "direct",
             "direct": {"tenant_id": "t", "client_id": "c", "client_secret": "s"}},
        ]
    })
