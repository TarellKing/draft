"""An independent Sigma evaluator: the ground truth DRAFT's translated queries are scored against.

It shares no code with pySigma or DRAFT. It reads a Sigma rule and evaluates it over documents in Python,
following the Sigma specification (https://sigmahq.io/sigma-specification/):

  * strings match the whole value, case-insensitively, with `*` / `?` wildcards (`\\*`, `\\?`, `\\\\` escape)
  * modifiers: contains, startswith, endswith, all, cased, re (+ i/m/s), windash, exists, base64,
    base64offset, utf16le/utf16be/wide, gt/gte/lt/lte; `null` means the field is missing
  * conditions: and / or / not / parentheses / `1 of x*` / `all of x*` / `them`; a list of conditions is OR

A rule that uses anything else (keyword search, cidr, fieldref, expand, correlation) is skipped, not guessed.
Field names map to where *this lab* stores the data (SIGMA_TO_LAB). A Sigma field the lab doesn't collect is
missing on every document, which is exactly what a real deployment would see.
"""

from __future__ import annotations

import base64
import re
from functools import lru_cache

SIGMA_TO_LAB = {
    "Image": "process.executable",
    "OriginalFileName": "process.pe.original_file_name",  # not collected by the lab
    "CommandLine": "process.command_line",
    "CurrentDirectory": "process.working_directory",
    "User": "user.name",
    "ParentImage": "process.parent.executable",
    "ParentCommandLine": "process.parent.command_line",
    "ProcessId": "process.pid",
    "ParentProcessId": "process.parent.pid",
    "sha256": "process.hash.sha256",
    "ScriptBlockText": "powershell.file.script_block_text",
}

LOGSOURCES = {  # (product, category) -> (index kind, filter on event.code)
    ("windows", "process_creation"): ("sysmon", "1"),
    ("windows", "ps_script"): ("powershell", "4104"),
}


class Unsupported(Exception):
    pass


def get(doc: dict, path: str):
    cur = doc
    for k in path.split("."):
        if not isinstance(cur, dict) or k not in cur:
            return None
        cur = cur[k]
    return cur


# ---------------------------------------------------------------- values
DASHES = "-/–—―"


def _wild_to_regex(value: str, windash: bool) -> str:
    out, i = [], 0
    while i < len(value):
        c = value[i]
        if c == "\\" and i + 1 < len(value) and value[i + 1] in "*?\\":
            out.append(re.escape(value[i + 1])); i += 2; continue
        if c == "*":
            out.append(".*")
        elif c == "?":
            out.append(".")
        elif windash and c in "-/" and (i == 0 or not value[i - 1].isalnum()):
            out.append("[" + re.escape(DASHES) + "]")
        else:
            out.append(re.escape(c))
        i += 1
    return "".join(out)


def _b64offset(raw: bytes) -> list[str]:
    out = []
    for i in range(3):
        enc = base64.b64encode(b" " * i + raw).decode()
        start = (0, 2, 3)[i]
        end = (None, -3, -2)[(len(raw) + i) % 3]
        out.append(enc[start:end])
    return out


def _encode(value: str, mods: list[str]) -> list[str]:
    """Apply utf16/wide and base64 transformations. Returns the plain strings to match."""
    raw: bytes | None = None
    if "utf16le" in mods or "wide" in mods:
        raw = value.encode("utf-16le")
    elif "utf16be" in mods:
        raw = value.encode("utf-16be")
    elif "utf16" in mods:
        raw = b"\xff\xfe" + value.encode("utf-16le")
    if "base64offset" in mods:
        return _b64offset(raw if raw is not None else value.encode())
    if "base64" in mods:
        return [base64.b64encode(raw if raw is not None else value.encode()).decode()]
    if raw is not None:
        raise Unsupported("utf16 without base64")
    return [value]


@lru_cache(maxsize=None)
def _compile(pattern: str, flags: int) -> re.Pattern:
    return re.compile(pattern, flags)


def _matcher(mods: list[str], value):
    """A predicate over one document field value, for one Sigma value."""
    known = {"contains", "startswith", "endswith", "all", "cased", "re", "i", "m", "s", "windash", "exists",
             "base64", "base64offset", "utf16le", "utf16be", "utf16", "wide", "gt", "gte", "lt", "lte"}
    if bad := [m for m in mods if m not in known]:
        raise Unsupported(f"modifier {bad}")
    if "exists" in mods:
        want = bool(value)
        return lambda v: (v is not None and v != "") == want
    if value is None:
        return lambda v: v is None or v == ""
    for op in ("gt", "gte", "lt", "lte"):
        if op in mods:
            n = float(value)
            cmp = {"gt": float.__gt__, "gte": float.__ge__, "lt": float.__lt__, "lte": float.__le__}[op]
            return lambda v: v is not None and _num(v) is not None and cmp(_num(v), n)
    if "re" in mods:
        flags = (re.IGNORECASE if "i" in mods else 0) | (re.MULTILINE if "m" in mods else 0) | (re.DOTALL if "s" in mods else 0)
        rx = _compile(str(value), flags)
        return lambda v: v is not None and rx.search(str(v)) is not None
    if isinstance(value, bool):
        value = str(value).lower()
    if isinstance(value, (int, float)):
        return lambda v: v is not None and str(v) == str(value)
    pats = []
    for s in _encode(str(value), mods):
        body = _wild_to_regex(s, "windash" in mods)
        if "contains" in mods:
            body = f".*{body}.*"
        elif "startswith" in mods:
            body = f"{body}.*"
        elif "endswith" in mods:
            body = f".*{body}"
        pats.append(_compile(f"^(?:{body})$", (0 if "cased" in mods else re.IGNORECASE) | re.DOTALL))
    return lambda v: v is not None and any(p.match(str(v)) for p in pats)


def _num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _field_pred(key: str, values, cased: bool = False):
    name, *mods = key.split("|")
    if cased and "re" not in mods:
        mods.append("cased")
    if not name:
        raise Unsupported("keyword search")
    path = SIGMA_TO_LAB.get(name)
    vals = values if isinstance(values, list) else [values]
    if any(isinstance(v, (dict, list)) for v in vals):
        raise Unsupported("nested value")
    if "expand" in mods or "cidr" in mods or "fieldref" in mods:
        raise Unsupported(f"modifier in {key}")
    preds = [_matcher(mods, v) for v in vals]
    join = all if "all" in mods else any

    def pred(doc):
        v = get(doc, path) if path else None
        items = v if isinstance(v, list) else [v]
        return join(any(p(x) for x in items) for p in preds)
    return pred


def _item_pred(item, cased: bool = False):
    if isinstance(item, dict):
        preds = [_field_pred(k, v, cased) for k, v in item.items()]
        return lambda d: all(p(d) for p in preds)
    if isinstance(item, list):
        if not all(isinstance(x, dict) for x in item):
            raise Unsupported("keyword search")
        preds = [_item_pred(x, cased) for x in item]
        return lambda d: any(p(d) for p in preds)
    raise Unsupported("keyword search")


# ---------------------------------------------------------------- conditions
_TOK = re.compile(r"\s*(\(|\)|[A-Za-z0-9_*]+)")


def _parse(cond: str, items: dict):
    toks = _TOK.findall(cond)
    if "".join(toks).replace(" ", "") != re.sub(r"\s+", "", cond):
        raise Unsupported(f"condition {cond!r}")
    pos = [0]

    def peek():
        return toks[pos[0]].lower() if pos[0] < len(toks) else None

    def take():
        pos[0] += 1
        return toks[pos[0] - 1]

    def names(pattern):
        if pattern == "them":
            return [n for n in items if not n.startswith("_")]
        rx = re.compile("^" + re.escape(pattern).replace(r"\*", ".*") + "$")
        found = [n for n in items if rx.match(n)]
        if not found:
            raise Unsupported(f"no detection items match {pattern!r}")
        return found

    def atom():
        t = peek()
        if t == "(":
            take(); e = expr()
            if take() != ")":
                raise Unsupported("unbalanced parentheses")
            return e
        if t == "not":
            take(); e = atom()
            return lambda d: not e(d)
        if t == "all" or (t and t.isdigit()):
            q = take().lower()
            if peek() != "of":
                raise Unsupported(f"condition {cond!r}")
            take()
            ps = [items[n] for n in names(take())]
            if q == "all":
                return lambda d: all(p(d) for p in ps)
            k = int(q)
            return lambda d: sum(1 for p in ps if p(d)) >= k
        name = take()
        if name not in items:
            raise Unsupported(f"unknown detection item {name!r}")
        return items[name]

    def conj():
        e = atom()
        while peek() == "and":
            take(); a, b = e, atom(); e = (lambda a, b: lambda d: a(d) and b(d))(a, b)
        return e

    def expr():
        e = conj()
        while peek() == "or":
            take(); a, b = e, conj(); e = (lambda a, b: lambda d: a(d) or b(d))(a, b)
        return e

    out = expr()
    if pos[0] != len(toks):
        raise Unsupported(f"trailing tokens in {cond!r}")
    return out


def compile_rule(rule: dict, case_sensitive: bool = False):
    """-> (index kind, event code, predicate). Raises Unsupported.

    case_sensitive=True evaluates the rule the way a case-sensitive backend runs it (every string match
    `|cased`), which separates "DRAFT measured the translated query wrong" from "the translation itself
    loses Sigma's case-insensitivity"."""
    if "correlation" in rule:
        raise Unsupported("correlation rule")
    ls = rule.get("logsource") or {}
    key = (ls.get("product"), ls.get("category"))
    if key not in LOGSOURCES or ls.get("service"):
        raise Unsupported(f"logsource {ls}")
    det = dict(rule["detection"])
    conds = det.pop("condition")
    det.pop("timeframe", None)
    items = {n: _item_pred(v, case_sensitive) for n, v in det.items()}
    conds = conds if isinstance(conds, list) else [conds]
    if any("|" in c for c in conds):
        raise Unsupported("aggregation condition")
    preds = [_parse(c, items) for c in conds]
    kind, code = LOGSOURCES[key]
    return kind, code, (lambda d: any(p(d) for p in preds))
