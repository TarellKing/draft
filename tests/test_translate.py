from conftest import CERTUTIL, CRADLE

from draft.platforms import platform_for
from draft.translate import Mapping, translate


def tr(profile, name, path, **kw):
    p = platform_for(profile.target(name))
    return translate(open(path).read(), p, schema_lookup=p.static_schema, **kw)


def test_elastic_uses_published_pipeline(profile):
    x = tr(profile, "elastic", CERTUTIL)
    assert x.supported and x.source.name == "logs-*"
    assert x.fields == ["process.executable.caseless", "process.pe.original_file_name", "process.command_line"]
    assert "ecs_windows" in x.pipelines[0]
    assert {g.selection: g.mode for g in x.field_groups} == {"selection_img": "any", "selection_cli": "all"}


def test_defender_uses_xdr_pipeline_and_schema(profile):
    x = tr(profile, "defender", CERTUTIL)
    assert x.supported and x.source.name == "DeviceProcessEvents"
    assert x.fields == ["FolderPath", "ProcessVersionInfoOriginalFileName", "ProcessCommandLine"]
    assert x.fields_not_in_schema == []
    assert "contains" in x.condition  # KQL contains is case-insensitive


def test_unsupported_logsource_on_defender(profile):
    x = tr(profile, "defender", CRADLE)
    assert not x.supported and "table" in x.unsupported_reason.lower()


def test_profile_and_proposed_mappings_applied_by_pysigma(profile):
    t = profile.target("elastic")
    t.field_mappings = {"process.pe.original_file_name": "winlog.event_data.OriginalFileName"}
    p = platform_for(t)
    x = translate(open(CERTUTIL).read(), p, proposed=[
        Mapping("process.executable.caseless", "process.executable", "translator", "no caseless", "case-sensitive")])
    assert "process.executable.caseless" in x.baseline_condition
    assert "process.executable.caseless" not in x.condition
    assert "winlog.event_data.OriginalFileName" in x.condition
    assert [m.origin for m in x.mappings] == ["profile", "translator"]
    assert [m.source for m in x.unapproved] == ["process.executable.caseless"]


def test_connection_is_inferred_and_overridable():
    from draft.config import Profile
    p = Profile.model_validate({"targets": [
        {"name": "a", "role": "siem", "platform": "elastic", "mcp": {"url": "http://x", "query_tool": "q"}},
        {"name": "b", "role": "edr", "platform": "defender_xdr", "direct": {"tenant_id": "t"}},
        {"name": "c", "role": "edr", "platform": "defender_xdr"},
    ]})
    assert [t.connection for t in p.targets] == ["mcp", "direct", "relay"]
    p.apply_mode(["b"])
    assert [t.connection for t in p.targets] == ["mcp", "relay", "relay"]
    p.apply_mode([])
    assert {t.connection for t in p.targets} == {"relay"}
    import pytest
    with pytest.raises(KeyError):
        p.apply_mode(["nope"])


def test_filter_only_selections_are_not_required_coverage():
    from draft.translate import _negated_only
    names = ["selection", "sel_cli", "filter_main_path", "filter_optional_x", "both"]
    assert _negated_only(["selection and not 1 of filter_*"], names) == {"filter_main_path", "filter_optional_x"}
    assert _negated_only(["selection and not (filter_main_path or filter_optional_x)"], names) == {
        "filter_main_path", "filter_optional_x"}
    assert _negated_only(["not not selection"], names) == set()            # double negation is positive
    assert _negated_only(["selection and not both", "both"], names) == set()  # used positively somewhere


def test_missing_filter_field_is_a_caveat_not_a_coverage_failure():
    from draft.scoring import Verdict, load_thresholds, score
    s = score(logsource_hosts_pct=100.0, field_events_pct={"cmd": 100.0, "path": 0.0},
              hits_per_1k_hosts_per_day=1.0, concentration={}, backtest_ran=True, hits=3,
              events_per_host_day=50, field_groups=[("all", ["cmd"]), ("filter", ["path"])], t=load_thresholds())
    assert s.verdict == Verdict.READY
    assert any("path" in c and "exclusions never apply" in c for c in s.caveats)
