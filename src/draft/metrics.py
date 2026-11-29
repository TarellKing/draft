"""Pure metric math. No I/O, no model. Unit-tested."""

from __future__ import annotations


def pct(part: float, whole: float) -> float:
    return round(100.0 * part / whole, 1) if whole else 0.0


def per_1k_hosts_per_day(hits: int, fleet_hosts: int, days: float) -> float:
    if not fleet_hosts or not days:
        return 0.0
    return round(hits / (fleet_hosts / 1000.0) / days, 2)


def concentration(top_counts: list[int], total: int) -> tuple[float, float]:
    """Share of all hits held by the top-1 and top-3 values (0..1)."""
    if not total:
        return 0.0, 0.0
    s = sorted(top_counts, reverse=True)
    return round(s[0] / total, 3) if s else 0.0, round(sum(s[:3]) / total, 3)
