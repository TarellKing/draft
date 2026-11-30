"""Run a pySigma converter in its own environment.

Some published converters pin a pySigma version DRAFT can't install alongside its own (Datadog's needs
pySigma 0.11). DRAFT runs those with `uv run --with <packages>` in a separate process and exchanges JSON:
the rule, the pipelines and DRAFT's mapping stages go in; the converted query, the logsource and each
detection's fields (after mapping) come out. pySigma still does the conversion, unmodified.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from functools import lru_cache
from pathlib import Path

from .pack import Converted, Converter

SCRIPT = Path(__file__).with_name("_isolated_convert.py")


def command(conv: Converter) -> list[str]:
    """The process that runs the converter. Tests replace this to use the current interpreter."""
    uv = shutil.which("uv")
    if not uv:
        raise RuntimeError("this SIEM pack's converter runs in its own environment and needs `uv` on PATH")
    with_ = [x for p in conv.isolated.packages for x in ("--with", p)]
    return [uv, "run", "--no-project", "--quiet", *with_, "python", "-I", str(SCRIPT)]


def convert_isolated(conv: Converter, pipelines: list[str], rule_yaml: str,
                     stages: list[tuple[str, dict, int]]) -> Converted:
    req = {"backend": conv.backend,
           "pipelines": [conv.pipelines[n].factory or n for n in pipelines],
           "stages": [[n, m, p] for n, m, p in stages], "rule": rule_yaml}
    return _run(tuple(command(conv)), json.dumps(req, sort_keys=True))


@lru_cache(maxsize=256)
def _run(cmd: tuple[str, ...], payload: str) -> Converted:
    try:
        proc = subprocess.run(list(cmd), input=payload, capture_output=True, text=True, timeout=300)
    except subprocess.TimeoutExpired as e:
        raise RuntimeError("isolated converter timed out") from e
    if proc.returncode != 0:
        raise RuntimeError(f"isolated converter failed: {(proc.stderr or proc.stdout).strip()[-400:]}")
    out = json.loads(proc.stdout.strip().splitlines()[-1])
    if out.get("error"):
        raise ValueError(out["error"])  # a pySigma conversion error: the rule is unsupported here
    if len(out["queries"]) != 1:
        raise ValueError("rule converted to multiple queries; DRAFT expects one")
    return Converted(out["queries"][0], tuple(out["logsource"]),
                     {k: (v[0], v[1]) for k, v in out["detections"].items()})


def current_python_command(conv: Converter) -> list[str]:
    """Run the converter with DRAFT's own interpreter (for tests and converters already installed)."""
    return [sys.executable, "-I", str(SCRIPT)]
