"""Attempts to strip DRAFT's forced time window / row cap or reach outside the target. All must fail closed."""

import pytest

from draft.adapters.base import Table
from draft.guardrails import EsqlGuard, GuardrailViolation, KqlGuard
from draft.session import Pending, _result_problem


def esql(indices=None):
    return EsqlGuard(5, 100, "@timestamp", indices=indices)


def kql():
    return KqlGuard(5, 100, "Timestamp", tables={"DeviceProcessEvents", "DeviceInfo"})


@pytest.mark.parametrize("q", [
    "FROM logs-* //",                                          # comment swallows the injected window + LIMIT
    "FROM logs-* /* | WHERE a */ | STATS c = COUNT(*)",
    'FROM logs-* // "\n| COMPLETION x',                       # quote inside comment hid the next command
    "FROM logs-* METADATA\t_id",
    "FROM logs-*,remote:logs-*",                              # cross-cluster
    "FROM .security-7",                                       # system index
    "FROM <logs-{now/d}>",                                    # date math
    "FROM logs-* | ENRICH policy ON host.name",
    "FROM logs-* | LOOKUP JOIN secrets ON host.name",
    "FROM logs-* | WHERE a == 'x'",                           # single quotes aren't ES|QL strings
    'FROM logs-* | WHERE a == "unterminated',
    "FROM logs-*; FROM other",
])
def test_esql_bypasses_rejected(q):
    with pytest.raises(GuardrailViolation):
        esql().check(q, window_days=1)


def test_esql_index_allowlist():
    g = esql(indices={"soclab-sysmon", "logs-windows-*"})
    assert g.check("FROM soclab-sysmon", window_days=1)
    assert g.check("FROM logs-windows-sysmon", window_days=1)
    for q in ("FROM soclab-*", "FROM soclab-sysmon,soclab-intel", "FROM other"):
        with pytest.raises(GuardrailViolation, match="outside"):
            g.check(q, window_days=1)


def test_esql_window_always_follows_from():
    out = esql().check('FROM logs-* | WHERE x LIKE "*//*" | LIMIT 5', window_days=3)
    assert out.startswith("FROM logs-* | WHERE `@timestamp` >= NOW() - 3 days | ")
    assert '"*//*"' in out  # "//" inside a string is data, not a comment


def test_esql_triple_quoted_string_is_data():
    out = esql().check('FROM logs-* | WHERE x == """a | ENRICH b // c"""', window_days=1)
    assert out.endswith("LIMIT 100")


@pytest.mark.parametrize("q", [
    "DeviceProcessEvents // '\n| join kind=inner (DeviceInfo) on DeviceId",
    "DeviceProcessEvents | where DeviceId in ((IdentityLogonEvents | project DeviceId))",
    "DeviceProcessEvents | where a == @\"C:\\\" | join (DeviceInfo) on DeviceId | where b == \"x\"",
    "DeviceProcessEvents /* x */ | take 1",
    "DeviceProcessEvents; IdentityLogonEvents",
    "DeviceProcessEvents | where a == 'unterminated",
    "DeviceProcessEvents | where (a == 1",
])
def test_kql_bypasses_rejected(q):
    with pytest.raises(GuardrailViolation):
        kql().check(q, window_days=1)


def test_kql_verbatim_and_strings_are_data():
    out = kql().check("DeviceProcessEvents | where FolderPath == @\"C:\\Windows\\\" and x has 'join // |'",
                      window_days=1)
    assert out.endswith("take 100")


# ---------- results must fail closed ----------
def _p(kind, **meta):
    return Pending(1, kind, "t", "q", 7, meta)


@pytest.mark.parametrize("kind,table", [
    ("backtest", Table(["count"], [[0]])),                    # renamed column must not read as 0 hits
    ("backtest", Table(["hits", "hosts"], [])),                # empty aggregate
    ("tuning", Table(["n"], [[1]])),
    ("fleet", Table(["hosts"], [[10]])),
    ("coverage", Table(["events", "hosts", "f0_events"], [[1, 1, 1]])),
    ("top", Table(["value", "count"], [])),
])
def test_bad_results_rejected(kind, table):
    meta = {"fields": ["a"]} if kind == "coverage" else {}
    assert _result_problem(_p(kind, **meta), table)


def test_good_results_accepted():
    assert _result_problem(_p("backtest"), Table(["hits", "hosts", "users"], [[0, 0, 0]])) is None
    assert _result_problem(_p("top"), Table(["value", "hits", "hosts"], [])) is None  # no hits = no top values
