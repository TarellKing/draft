"""The ground-truth oracle must follow the Sigma spec, or every comparison built on it is wrong."""

import sys
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "evals" / "ground_truth"))
from oracle import Unsupported, compile_rule  # noqa: E402


def rule(detection, category="process_creation"):
    return yaml.safe_load(yaml.safe_dump({"logsource": {"product": "windows", "category": category},
                                          "detection": detection}))


def doc(cmd="", image="", parent="", script=None):
    d = {"process": {"command_line": cmd, "executable": image, "parent": {"executable": parent}}}
    if script is not None:
        d["powershell"] = {"file": {"script_block_text": script}}
    return d


def hits(det, d, **kw):
    return compile_rule(rule(det, **kw))[2](d)


def test_case_insensitive_and_wildcards():
    det = {"s": {"Image|endswith": "\\certutil.exe", "CommandLine|contains": "-urlcache"}, "condition": "s"}
    assert hits(det, doc("CERTUTIL -URLCache -f x", r"C:\Windows\System32\CertUtil.EXE"))
    assert not hits(det, doc("certutil -decode", r"C:\Windows\System32\certutil.exe"))
    assert hits({"s": {"CommandLine": "a*c?e"}, "condition": "s"}, doc("ABxxCdE"))
    assert not hits({"s": {"CommandLine": "a\\*c"}, "condition": "s"}, doc("abc"))
    assert hits({"s": {"CommandLine": "a\\*c"}, "condition": "s"}, doc("a*c"))


def test_cased_all_windash_re():
    assert not hits({"s": {"CommandLine|contains|cased": "Foo"}, "condition": "s"}, doc("foo"))
    assert hits({"s": {"CommandLine|contains|all": ["a", "b"]}, "condition": "s"}, doc("xbxa"))
    assert not hits({"s": {"CommandLine|contains|all": ["a", "q"]}, "condition": "s"}, doc("xbxa"))
    det = {"s": {"CommandLine|windash|contains": " -enc "}, "condition": "s"}
    assert all(hits(det, doc(f"powershell {d}enc AAA")) for d in "-/\u2013\u2014\u2015")
    assert hits({"s": {"CommandLine|re": "^pow.*enc"}, "condition": "s"}, doc("powershell -enc"))
    assert not hits({"s": {"CommandLine|re": "^POW"}, "condition": "s"}, doc("powershell"))  # re is cased


def test_base64offset_finds_encoded_text_at_any_alignment():
    import base64
    det = {"s": {"CommandLine|base64offset|contains": "IEX"}, "condition": "s"}
    for pad in ("", "a", "ab"):
        enc = base64.b64encode(f"{pad}IEX (New-Object Net.WebClient)".encode()).decode()
        assert hits(det, doc(f"powershell -enc {enc}"))


def test_conditions_and_null():
    det = {"a": {"Image|endswith": "\\cmd.exe"}, "b": {"CommandLine|contains": "/c"},
           "f": {"ParentImage|endswith": "\\explorer.exe"}, "n": {"OriginalFileName": None},
           "condition": "a and b and n and not f"}
    assert hits(det, doc("cmd /c x", r"C:\cmd.exe", r"C:\svchost.exe"))
    assert not hits(det, doc("cmd /c x", r"C:\cmd.exe", r"C:\explorer.exe"))
    assert hits({"sel_a": {"CommandLine": "x"}, "sel_b": {"CommandLine": "y"}, "condition": "1 of sel_*"}, doc("y"))
    assert hits({"s": {"ScriptBlockText|contains": "iex"}, "condition": "s"}, doc(script="IEX(x)"), category="ps_script")


@pytest.mark.parametrize("det", [
    {"k": ["mimikatz"], "condition": "k"},                                   # keyword search
    {"s": {"CommandLine|cidr": "10.0.0.0/8"}, "condition": "s"},
    {"s": {"CommandLine": "x"}, "condition": "s | count() > 5"},
])
def test_unsupported_is_skipped_not_guessed(det):
    with pytest.raises(Unsupported):
        compile_rule(rule(det))


def test_them_includes_every_item():
    det = {"a": {"CommandLine": "x"}, "f": {"Image": "y"}, "condition": "all of them"}
    assert not hits(det, doc("x", "z"))
    assert hits(det, doc("x", "y"))
