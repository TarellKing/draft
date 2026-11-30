from draft.metrics import concentration, pct, per_1k_hosts_per_day
from draft.scoring import Level, Verdict, score


def base(**kw):
    args = dict(logsource_hosts_pct=98.0, field_events_pct={"a": 100.0}, hits_per_1k_hosts_per_day=1.0,
                concentration={}, backtest_ran=True)
    args.update(kw)
    return score(**args)


def test_metrics():
    assert pct(1, 4) == 25.0 and pct(1, 0) == 0.0
    assert per_1k_hosts_per_day(700, 1000, 7) == 100.0
    assert per_1k_hosts_per_day(10, 0, 7) == 0.0
    assert concentration([80, 10, 5], 100) == (0.8, 0.95)
    assert concentration([], 0) == (0.0, 0.0)


def test_ready():
    assert base().verdict == Verdict.READY


def test_missing_logsource_is_not_ready():
    s = base(logsource_hosts_pct=0)
    assert s.verdict == Verdict.NOT_READY and s.coverage == Level.FAIL


def test_missing_required_field_is_not_ready():
    assert base(field_events_pct={"a": 0.0}).verdict == Verdict.NOT_READY


def test_noisy_is_tune_first_and_flags_dominance():
    s = base(hits_per_1k_hosts_per_day=80.0, concentration={"user.name": (0.9, 0.95)})
    assert s.verdict == Verdict.TUNE_FIRST and s.precision == Level.LOW
    assert s.dominated_by == ["user.name"]


def test_partial_coverage_with_good_precision_needs_data():
    s = base(logsource_hosts_pct=70.0)
    assert s.verdict == Verdict.NEEDS_DATA and "tuning won't help" in s.verdict_reasons[0]


def test_partial_coverage_and_noisy_is_tune_first():
    assert base(logsource_hosts_pct=70.0, hits_per_1k_hosts_per_day=80.0).verdict == Verdict.TUNE_FIRST


def test_low_volume_caveat():
    assert base(events_per_host_day=2.0).caveats and not base(events_per_host_day=500.0).caveats


def test_concentration_ignored_below_min_hits():
    assert base(hits=3, concentration={"u": (1.0, 1.0)}).dominated_by == []


def test_no_backtest_is_inconclusive():
    assert base(backtest_ran=False, hits_per_1k_hosts_per_day=None).verdict == Verdict.INCONCLUSIVE


def test_alternative_fields_one_missing_is_medium_not_fail():
    s = base(field_events_pct={"exe": 100.0, "ofn": 0.0, "cli": 100.0},
             field_groups=[("any", ["exe", "ofn"]), ("all", ["cli"])])
    assert s.coverage == Level.MEDIUM and s.verdict == Verdict.NEEDS_DATA
    assert any("ofn" in r for r in s.coverage_reasons)


def test_alternative_fields_all_missing_is_fail():
    s = base(field_events_pct={"exe": 0.0, "ofn": 10.0}, field_groups=[("any", ["exe", "ofn"])])
    assert s.verdict == Verdict.NOT_READY


def test_hostless_source_scores_on_hits_per_day_and_still_checks_fields():
    from draft.scoring import Level, Verdict, load_thresholds, score
    t = load_thresholds()
    s = score(logsource_hosts_pct=0.0, field_events_pct={"okta.event_type": 100.0}, hits_per_1k_hosts_per_day=None,
              concentration={}, backtest_ran=True, hits=2, hostless=True, hits_per_day=0.29, t=t)
    assert s.verdict == Verdict.READY and s.coverage == Level.HIGH
    s = score(logsource_hosts_pct=0.0, field_events_pct={"okta.event_type": 0.0}, hits_per_1k_hosts_per_day=None,
              concentration={}, backtest_ran=True, hits=0, hostless=True, hits_per_day=0.0, t=t)
    assert s.verdict == Verdict.NOT_READY  # a missing field still fails, hosts or not
    s = score(logsource_hosts_pct=0.0, field_events_pct={"f": 100.0}, hits_per_1k_hosts_per_day=None,
              concentration={}, backtest_ran=True, hits=300, hostless=True, hits_per_day=42.0, t=t)
    assert s.precision == Level.LOW
