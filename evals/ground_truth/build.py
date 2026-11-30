"""Build DRAFT's ground-truth corpus in the ai-soc-lab Elasticsearch.

    soclab-gt-sysmon, soclab-gt-powershell  =  the lab's benign baseline (copied as-is)
                                            +  planted attack events with known counts

Planted events come from two public sources:

  * Atomic Red Team (MIT, redcanaryco/atomic-red-team): every Windows `command_prompt` / `powershell` test of
    the chosen techniques, rendered with its default arguments and emulated as the Sysmon EID 1 events (and,
    for PowerShell, the 4104 script block) that running it with Invoke-AtomicTest produces. Emulated, not
    executed: this tests DRAFT's translation and measurement, not Sysmon's fidelity.
  * OTRF Security-Datasets (MIT): real Sysmon EID 1 and 4104 records captured while the attack ran on Windows.

Every planted doc carries `lab.scenario = "gt:<source>:<id>"` so the oracle and the report can trace it.
The lab's own indices are never modified.

    python evals/ground_truth/build.py --atomics ~/draft-gt-sources/atomic-red-team/atomics \
        --otrf ~/draft-gt-sources/otrf --lab ~/Desktop/Github/ai-soc-lab [--dry-run]
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import yaml

HERE = Path(__file__).resolve().parent
TECHNIQUES = ["T1105", "T1059.001", "T1027", "T1140", "T1218.011", "T1003.001", "T1047"]
SRC = {"sysmon": "soclab-sysmon", "powershell": "soclab-powershell"}
DST = {"sysmon": "soclab-gt-sysmon", "powershell": "soclab-gt-powershell"}
WINDOW_START = datetime(2026, 7, 21, 8, 0, tzinfo=timezone.utc)  # lab data covers 2026-07-21 .. 07-27
RUNNER = "art-runner"

S32 = r"C:\Windows\System32"
POWERSHELL = rf"{S32}\WindowsPowerShell\v1.0\powershell.exe"
BINARIES = {  # first token of a command line -> where Windows keeps that binary
    "cmd": rf"{S32}\cmd.exe", "powershell": POWERSHELL, "pwsh": r"C:\Program Files\PowerShell\7\pwsh.exe",
    "certutil": rf"{S32}\certutil.exe", "bitsadmin": rf"{S32}\bitsadmin.exe", "wmic": rf"{S32}\wbem\WMIC.exe",
    "rundll32": rf"{S32}\rundll32.exe", "curl": rf"{S32}\curl.exe", "certreq": rf"{S32}\certreq.exe",
    "finger": rf"{S32}\finger.exe", "replace": rf"{S32}\replace.exe", "expand": rf"{S32}\expand.exe",
    "reg": rf"{S32}\reg.exe", "mshta": rf"{S32}\mshta.exe", "regsvr32": rf"{S32}\regsvr32.exe",
    "msiexec": rf"{S32}\msiexec.exe", "schtasks": rf"{S32}\schtasks.exe", "net": rf"{S32}\net.exe",
    "whoami": rf"{S32}\whoami.exe", "findstr": rf"{S32}\findstr.exe", "cscript": rf"{S32}\cscript.exe",
    "wscript": rf"{S32}\wscript.exe", "esentutl": rf"{S32}\esentutl.exe", "sc": rf"{S32}\sc.exe",
    "taskkill": rf"{S32}\taskkill.exe", "tasklist": rf"{S32}\tasklist.exe", "cmstp": rf"{S32}\cmstp.exe",
    "rdrleakdiag": rf"{S32}\rdrleakdiag.exe", "makecab": rf"{S32}\makecab.exe", "extrac32": rf"{S32}\extrac32.exe",
    "mpcmdrun": r"C:\Program Files\Windows Defender\MpCmdRun.exe", "cmdl32": rf"{S32}\cmdl32.exe",
    "printbrm": rf"{S32}\spool\tools\PrintBrm.exe", "sqlcmd": r"C:\Program Files\Microsoft SQL Server\Client SDK\ODBC\170\Tools\Binn\SQLCMD.EXE",
    "scp": rf"{S32}\OpenSSH\scp.exe", "sftp": rf"{S32}\OpenSSH\sftp.exe", "nslookup": rf"{S32}\nslookup.exe",
    "forfiles": rf"{S32}\forfiles.exe", "comsvcs": None,
}


# ---------------------------------------------------------------- Atomic Red Team
def _render(cmd: str, test: dict) -> str:
    for name, arg in (test.get("input_arguments") or {}).items():
        cmd = cmd.replace(f"#{{{name}}}", str(arg.get("default", "")))
    cmd = cmd.replace("PathToAtomicsFolder", r"C:\AtomicRedTeam\atomics")
    return (cmd.replace("$env:TEMP", r"C:\Users\art-runner\AppData\Local\Temp").replace("%temp%", r"C:\Users\art-runner\AppData\Local\Temp")
               .replace("%TEMP%", r"C:\Users\art-runner\AppData\Local\Temp").replace("$env:windir", r"C:\Windows")
               .replace("%windir%", r"C:\Windows").replace("%SystemRoot%", r"C:\Windows"))


def _binary(line: str) -> tuple[str, str] | None:
    """(executable path, command line) if this line launches a process Sysmon would log."""
    s = line.strip().lstrip("&").strip()
    m = re.match(r'^"([^"]+)"|^(\S+)', s)
    if not m:
        return None
    tok = (m.group(1) or m.group(2)).strip()
    stem = re.sub(r"\.exe$", "", tok.split("\\")[-1], flags=re.IGNORECASE).lower()
    if tok.lower().endswith(".exe") and ("\\" in tok):
        return tok, s
    path = BINARIES.get(stem)
    return (path, s) if path else None


_NESTED = re.compile(r"^\S+?\s+(?:/c|/k|-c|-command)\s+(.*)$", re.IGNORECASE | re.DOTALL)


def _spawn(line: str, parent: str, parent_cmd: str, depth: int = 0) -> list[dict]:
    """The process a command line starts, plus what `cmd /c X` / `powershell -c X` starts in turn."""
    b = _binary(line)
    if not b:
        return []
    out = [dict(image=b[0], cmdline=b[1], parent=parent, parent_cmdline=parent_cmd)]
    stem = b[0].split("\\")[-1].lower()
    if depth < 3 and stem in ("cmd.exe", "powershell.exe") and (m := _NESTED.match(b[1])):
        for part in re.split(r"\s+&&?\s+", m.group(1).strip().strip('"')):
            out += _spawn(part, b[0], b[1], depth + 1)
    return out


def atomic_events(atomics_dir: Path) -> list[dict]:
    out = []
    for tech in TECHNIQUES:
        f = atomics_dir / tech / f"{tech}.yaml"
        if not f.exists():
            continue
        for n, t in enumerate(yaml.safe_load(f.read_text())["atomic_tests"], 1):
            ex = t.get("executor") or {}
            if "windows" not in t["supported_platforms"] or ex.get("name") not in ("command_prompt", "powershell"):
                continue
            cmd = _render(ex.get("command") or "", t).strip()
            if not cmd:
                continue
            lines = [ln for ln in cmd.splitlines() if ln.strip() and not ln.strip().startswith(("#", "REM ", "rem "))]
            gid = f"art:{tech}:{n}:{t['auto_generated_guid'][:8]}"
            procs, scripts = [], []
            if ex["name"] == "command_prompt":
                joined = " & ".join(ln.strip() for ln in lines)
                procs.append(dict(image=BINARIES["cmd"], cmdline=f'"cmd.exe" /c {joined}', parent=POWERSHELL,
                                  parent_cmdline=f'"{POWERSHELL}" -NoProfile Invoke-AtomicTest {tech} -TestNumbers {n}'))
                parts = [p for ln in lines for p in re.split(r"\s+&&?\s+", ln)]
                parent, parent_cmd = BINARIES["cmd"], procs[0]["cmdline"]
            else:
                ps_cmd = f'"{POWERSHELL}" & {{{cmd}}}'
                procs.append(dict(image=POWERSHELL, cmdline=ps_cmd, parent=POWERSHELL,
                                  parent_cmdline=f'"{POWERSHELL}" -NoProfile Invoke-AtomicTest {tech} -TestNumbers {n}'))
                scripts.append(cmd)
                parts, parent, parent_cmd = lines, POWERSHELL, ps_cmd
            for p in parts:
                procs += _spawn(p, parent, parent_cmd)
            out.append({"id": gid, "source": "atomic-red-team", "technique": tech, "name": t["name"],
                        "procs": procs, "scripts": scripts})
    return out


def variants(atomic: list[dict]) -> list[dict]:
    """Evasion variants of one atomic: same behaviour, changed case or a renamed binary."""
    base = next((a for a in atomic if a["technique"] == "T1105" and "certutil download (urlcache)" in a["name"]), None)
    if not base:
        return []
    child = next(p for p in base["procs"] if p["image"].lower().endswith("certutil.exe"))
    upper = dict(child, image=child["image"].replace("certutil.exe", "CERTUTIL.EXE"),
                 cmdline=child["cmdline"].replace("certutil", "CERTUTIL").replace("-urlcache", "-URLCache"))
    renamed = dict(child, image=r"C:\Users\Public\cu.exe", cmdline=child["cmdline"].replace("certutil", "cu.exe", 1))
    return [{"id": "variant:T1105:certutil-uppercase", "source": "variant", "technique": "T1105",
             "name": "certutil urlcache, upper-case image and flag", "procs": [upper], "scripts": []},
            {"id": "variant:T1105:certutil-renamed", "source": "variant", "technique": "T1105",
             "name": "certutil urlcache, binary copied to cu.exe", "procs": [renamed], "scripts": []}]


# ---------------------------------------------------------------- OTRF
def otrf_events(otrf_dir: Path) -> list[dict]:
    out = []
    for f in sorted(glob.glob(str(otrf_dir / "*" / "*.json"))):
        rows = [json.loads(ln) for ln in open(f) if ln.strip()]
        procs = [dict(image=r["Image"], cmdline=r.get("CommandLine") or "", parent=r.get("ParentImage") or "",
                      parent_cmdline=r.get("ParentCommandLine") or "", cwd=r.get("CurrentDirectory"),
                      user=(r.get("User") or "").split("\\")[-1] or None)
                 for r in rows if r.get("Channel") == "Microsoft-Windows-Sysmon/Operational" and r.get("EventID") == 1]
        scripts = [r["ScriptBlockText"] for r in rows
                   if r.get("EventID") == 4104 and r.get("ScriptBlockText")]
        name = Path(f).parent.name
        out.append({"id": f"otrf:{name}", "source": "otrf", "technique": None, "name": name,
                    "procs": procs, "scripts": scripts})
    return out


# ---------------------------------------------------------------- Okta (identity, no hosts)
OKTA_INDEX = "soclab-gt-okta"
OKTA_MAPPING = {"dynamic": "strict", "properties": {
    "@timestamp": {"type": "date"},
    "event": {"properties": {k: {"type": "keyword"} for k in ("dataset", "module", "action", "kind", "category", "outcome")}},
    "user": {"properties": {"name": {"type": "keyword"}}},
    "source": {"properties": {"ip": {"type": "ip"}}},
    "lab": {"properties": {"scenario": {"type": "keyword"}, "note": {"type": "keyword"}}},
    "okta": {"properties": {
        "uuid": {"type": "keyword"}, "event_type": {"type": "keyword"}, "display_message": {"type": "keyword"},
        "actor": {"properties": {"alternate_id": {"type": "keyword"}, "display_name": {"type": "keyword"}, "type": {"type": "keyword"}}},
        "outcome": {"properties": {"result": {"type": "keyword"}}},
        "security_context": {"properties": {"is_proxy": {"type": "boolean"}}},
        "client": {"properties": {"ip": {"type": "ip"}}},
    }},
}}
OKTA_BENIGN = [("user.session.start", "User login to Okta", 300), ("user.authentication.sso", "User single sign on to app", 220),
               ("policy.evaluate_sign_on", "Evaluation of sign-on policy", 150),
               ("user.authentication.auth_via_mfa", "Authentication of user via MFA", 80)]
OKTA_PLANTED = [  # (event_type, display message, is_proxy, id)
    ("user.mfa.factor.deactivate", "Deactivate factor for user", False, "okta:mfa-deactivate-1"),
    ("user.mfa.factor.deactivate", "Deactivate factor for user", False, "okta:mfa-deactivate-2"),
    ("user.mfa.factor.reset_all", "Reset all factors for user", False, "okta:mfa-reset-all"),
    ("user.account.privilege.grant", "Grant user privilege", False, "okta:priv-grant-user"),
    ("group.privilege.grant", "Grant group privilege", False, "okta:priv-grant-group"),
    ("user.session.start", "User login to Okta", True, "okta:session-via-proxy-1"),
    ("user.session.start", "User login to Okta", True, "okta:session-via-proxy-2"),
    ("system.api_token.create", "Create API token", False, "okta:api-token-create"),
]


def okta_docs() -> list[dict]:
    users = [f"user{i:02d}@corp.lab" for i in range(30)]
    docs, n = [], 0

    def doc(et, msg, proxy, user, scenario=None):
        nonlocal n
        n += 1
        ts = WINDOW_START + timedelta(minutes=(n * 53) % (6 * 24 * 60 + 600))
        d = {"@timestamp": ts.isoformat().replace("+00:00", "Z"),
             "event": {"dataset": "okta.system", "module": "okta", "action": et, "kind": "event",
                       "category": "authentication", "outcome": "success"},
             "user": {"name": user}, "source": {"ip": f"203.0.113.{n % 250 + 1}"},
             "okta": {"uuid": hashlib.sha1(f"okta{n}".encode()).hexdigest(), "event_type": et, "display_message": msg,
                      "actor": {"alternate_id": user, "display_name": user.split("@")[0], "type": "User"},
                      "outcome": {"result": "SUCCESS"}, "security_context": {"is_proxy": proxy},
                      "client": {"ip": f"203.0.113.{n % 250 + 1}"}}}
        if scenario:
            d["lab"] = {"scenario": f"gt:{scenario}", "note": msg}
        return d

    for et, msg, count in OKTA_BENIGN:
        docs += [doc(et, msg, False, users[i % len(users)]) for i in range(count)]
    docs += [doc(et, msg, proxy, users[i * 3 % len(users)], sid) for i, (et, msg, proxy, sid) in enumerate(OKTA_PLANTED)]
    return docs


# ---------------------------------------------------------------- ECS docs
def _ecs_host(h: dict) -> dict:
    return {k: h[k] for k in ("name", "hostname", "domain", "ip", "type", "os") if k in h}


def to_docs(scenarios: list[dict], hosts: list[dict]) -> dict[str, list[dict]]:
    docs = {"sysmon": [], "powershell": []}
    for i, sc in enumerate(scenarios):
        host = hosts[(i * 7) % len(hosts)]
        t0 = WINDOW_START + timedelta(hours=(i * 37) % (24 * 6 + 12), minutes=i % 60)
        pid = 20000 + i * 50
        for j, p in enumerate(sc["procs"]):
            ts = t0 + timedelta(seconds=j)
            uid = hashlib.sha1(f"{sc['id']}:{j}".encode()).hexdigest()
            image, name = p["image"], p["image"].split("\\")[-1]
            docs["sysmon"].append({
                "@timestamp": ts.isoformat().replace("+00:00", "Z"),
                "event": {"dataset": "sysmon", "kind": "event", "category": ["process"], "type": ["start"],
                          "action": "process-created", "outcome": "success", "code": "1", "module": "sysmon",
                          "provider": "Microsoft-Windows-Sysmon", "severity": 1},
                "host": _ecs_host(host), "user": {"name": p.get("user") or RUNNER, "domain": host.get("domain")},
                "process": {"name": name, "executable": image, "command_line": p["cmdline"], "pid": pid + j,
                            "entity_id": uid, **({"working_directory": p["cwd"]} if p.get("cwd") else {}),
                            "parent": {"name": (p["parent"] or "").split("\\")[-1] or None,
                                       "executable": p["parent"] or None,
                                       "command_line": p["parent_cmdline"] or None}},
                "lab": {"scenario": f"gt:{sc['id']}", "note": sc["name"][:200]},
                "message": f"Process Create: {name}",
            })
        for j, text in enumerate(sc["scripts"]):
            docs["powershell"].append({
                "@timestamp": (t0 + timedelta(seconds=30 + j)).isoformat().replace("+00:00", "Z"),
                "event": {"dataset": "powershell", "kind": "event", "category": ["process"], "type": ["info"],
                          "action": "execute-pipeline", "code": "4104", "provider": "Microsoft-Windows-PowerShell",
                          "severity": 2},
                "host": _ecs_host(host), "user": {"name": RUNNER, "domain": host.get("domain")},
                "winlog": {"event_id": "4104", "channel": "Microsoft-Windows-PowerShell/Operational"},
                "process": {"name": "powershell.exe", "executable": POWERSHELL, "pid": pid},
                "powershell": {"id": f"{host['name']}-{pid}", "file": {"script_block_text": text[:30000]}},
                "lab": {"scenario": f"gt:{sc['id']}", "note": sc["name"][:200]},
                "message": "Creating Scriptblock text (1 of 1)",
            })
    return docs


# ---------------------------------------------------------------- Elasticsearch
def _clean(d):
    if isinstance(d, dict):
        return {k: _clean(v) for k, v in d.items() if v is not None}
    return d


def admin_client(lab: Path) -> httpx.Client:
    env = {}
    for ln in (lab / ".env").read_text().splitlines():
        if "=" in ln and not ln.lstrip().startswith("#"):
            k, _, v = ln.partition("=")
            env[k.strip()] = v.strip().strip('"').strip("'")
    url = os.environ.get("ELASTIC_URL") or env.get("ELASTIC_URL", "http://localhost:9200")
    if not url.startswith(("http://localhost", "http://127.0.0.1")):
        sys.exit(f"refusing to write to a non-local cluster: {url}")
    return httpx.Client(base_url=url, auth=("elastic", env["ELASTIC_PASSWORD"]), timeout=60)


def windows_hosts(es: httpx.Client) -> list[dict]:
    r = es.post(f"/{SRC['sysmon']}/_search", json={
        "size": 0, "query": {"term": {"host.os.family": "windows"}},
        "aggs": {"h": {"terms": {"field": "host.name", "size": 500, "order": {"_key": "asc"}},
                       "aggs": {"doc": {"top_hits": {"size": 1, "_source": ["host"]}}}}}})
    r.raise_for_status()
    return [b["doc"]["hits"]["hits"][0]["_source"]["host"] for b in r.json()["aggregations"]["h"]["buckets"]]


def load(es: httpx.Client, docs: dict[str, list[dict]]) -> dict:
    counts = {}
    for kind, src in SRC.items():
        dst = DST[kind]
        mapping = es.get(f"/{src}/_mapping").raise_for_status().json()[src]["mappings"]
        es.delete(f"/{dst}")  # ours to recreate; 404 on first run is fine
        es.put(f"/{dst}", json={"mappings": mapping, "settings": {"number_of_replicas": 0}}).raise_for_status()
        r = es.post("/_reindex?refresh=true&wait_for_completion=true", json={"source": {"index": src}, "dest": {"index": dst}})
        r.raise_for_status()
        body = "".join(json.dumps({"index": {"_index": dst}}) + "\n" + json.dumps(_clean(d)) + "\n" for d in docs[kind])
        if body:
            r = es.post("/_bulk?refresh=true", content=body, headers={"Content-Type": "application/x-ndjson"})
            r.raise_for_status()
            errs = [i["index"]["error"] for i in r.json()["items"] if "error" in i["index"]]
            if errs:
                sys.exit(f"bulk errors in {dst}: {errs[:3]}")
        counts[dst] = {"baseline": r_count(es, src), "planted": len(docs[kind]), "total": r_count(es, dst)}
    okta = okta_docs()
    es.delete(f"/{OKTA_INDEX}")
    es.put(f"/{OKTA_INDEX}", json={"mappings": OKTA_MAPPING, "settings": {"number_of_replicas": 0}}).raise_for_status()
    body = "".join(json.dumps({"index": {"_index": OKTA_INDEX}}) + "\n" + json.dumps(d) + "\n" for d in okta)
    r = es.post("/_bulk?refresh=true", content=body, headers={"Content-Type": "application/x-ndjson"})
    r.raise_for_status()
    if r.json()["errors"]:
        sys.exit(f"bulk errors in {OKTA_INDEX}: {[i for i in r.json()['items'] if 'error' in i['index']][:2]}")
    counts[OKTA_INDEX] = {"baseline": len(okta) - len(OKTA_PLANTED), "planted": len(OKTA_PLANTED), "total": r_count(es, OKTA_INDEX)}
    return counts


def r_count(es, index):
    return es.get(f"/{index}/_count").raise_for_status().json()["count"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--atomics", type=Path, required=True)
    ap.add_argument("--otrf", type=Path, required=True)
    ap.add_argument("--lab", type=Path, default=Path("~/Desktop/Github/ai-soc-lab").expanduser())
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()

    arts = atomic_events(a.atomics.expanduser())
    scenarios = arts + variants(arts) + otrf_events(a.otrf.expanduser())
    es = admin_client(a.lab.expanduser())
    hosts = windows_hosts(es)
    docs = to_docs(scenarios, hosts)
    manifest = {"techniques": TECHNIQUES, "scenarios": [
        {k: s[k] for k in ("id", "source", "technique", "name")} | {"procs": len(s["procs"]), "scripts": len(s["scripts"])}
        for s in scenarios]}
    print(f"{len(scenarios)} scenarios ({len(arts)} atomic, {len(scenarios) - len(arts)} variant/otrf); "
          f"{len(docs['sysmon'])} sysmon + {len(docs['powershell'])} powershell planted docs on {len(hosts)} hosts")
    if a.dry_run:
        return
    manifest["counts"] = load(es, docs)
    (HERE / "manifest.json").write_text(json.dumps(manifest, indent=1))
    print(json.dumps(manifest["counts"], indent=1))


if __name__ == "__main__":
    main()
