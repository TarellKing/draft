# DRAFT card: Certutil Used to Download a Remote File

**Not ready to deploy. Best fit: soc-lab-elastic, after the fixes below.** soc-lab-elastic scores TUNE FIRST with 100.0% host coverage.

> The rule needs Sysmon process creation with image path and command line, which soc-lab-elastic provides on 100% of its 50 hosts, but OriginalFileName is not collected and the translated ES|QL is case-sensitive, so renamed or case-varied certutil use is missed. It produced 0 hits in 7 days (quiet, but unvalidated); approve the executable mapping, validate with a test download, and ideally add case-insensitive matching or OriginalFileName collection before relying on it.

| Target | Role | Verdict | Queries run by |
|---|---|---|---|
| soc-lab-elastic | siem | TUNE FIRST | DRAFT |

Rule `rules/windows/process_creation/certutil_remote_download.yml` (6b9c2a51-3f0e-4d8b-9a3c-1e2f5d7a8b01), level high, tags attack.command-and-control, attack.t1105. Model your coding agent (via draft mcp). Generated 2026-11-26T23:14:53+00:00.

## soc-lab-elastic (siem, elastic) — TUNE FIRST

_Queries executed by DRAFT._

| Dimension | Score | Source | Why |
|---|---|---|---|
| Coverage | medium | code | alternative field `process.pe.original_file_name` populated on 0.0% of events; that branch of the rule is mostly blind |
| Precision | high | code | 0.0 hits / 1k hosts / day |
| Robustness (STP) | 2/5 | **model** | The rule keys on behaviour of a pre-existing tool (certutil -urlcache), nominally STP level 3. As translated on this target it is weaker: the OriginalFileName clause has no field here (accepted gap, process.pe.original_file_name 0% events/hosts), so renaming certutil.exe defeats selection_img; and both remaining clauses are case-sensitive ES|QL (ends_with on process.executable after the translator mapping from .caseless, and LIKE on process.command_line), so a case change such as -URLCache or CERTUTIL.EXE evades. Per elastic.md, the trivially case-evadable clause is the one an attacker would target, so the level is lowered to 2. Event robustness is good: Sysmon process creation (kernel-sourced callback, 100% of 50 log-source hosts). |

**Translation** (pySigma)

- Backend: pySigma-backend-elasticsearch (ESQLBackend); pipelines: ecs_windows (pySigma-backend-elasticsearch); source: `soclab-sysmon`
- Mapping `process.executable.caseless` → `process.executable` (**proposed by translator, needs approval**): process.executable.caseless is only a lowercase-normalized sub-field of process.executable; this index has no .caseless sub-field, and process.executable (the full path of the created process image, Sysmon EID 1 Image) is 100% populated. — side effect: Loses case-insensitivity: ends_with(process.executable, "\\certutil.exe") will not match C:\Windows\System32\CERTUTIL.EXE or CertUtil.exe written with different casing.
- ⚠️ Fields this target doesn't have: `process.pe.original_file_name`. pySigma's query **would fail to run here as-is**; DRAFT measured it with them treated as absent (never matching).
- Blind: `process.pe.original_file_name` has no equivalent on this target (Searched schema for "original", "pe.", "file" and "process.": no PE-metadata field exists (only url.original, file.* for file events, process.name/executable for the on-disk name). process.name is the current on-disk name, not the PE OriginalFileName, so mapping it would defeat the purpose of the clause (catching renamed certutil). The Sysmon pipeline here does not ingest OriginalFileName.)
- Translator notes: Mapped process.executable.caseless -> process.executable (no .caseless sub-field in this index; loses case-insensitivity; needs human approval). process.pe.original_file_name has no equivalent (searched original, pe., file, process.) and was accepted as a gap.

```
(ends_with(process.executable, "\\certutil.exe") or process.pe.original_file_name=="CertUtil.exe") and (process.command_line like "*-urlcache*" or process.command_line like "*/urlcache*")
```

**Coverage.** Fleet 50 hosts; 50 send this source (100.0%).

| Field | % events | % hosts | Evidence |
|---|---|---|---|
| `process.executable` | 100.0% | 100.0% | q7 |
| `process.pe.original_file_name` | 0.0% | 0.0% | q7 |
| `process.command_line` | 100.0% | 100.0% | q7 |

**Backtest** (7 days): 0 hits → **0.0** per 1k hosts/day; 0 hosts, 0 users.

**Evasions on this target**
- Change flag case: certutil -URLCache -split -f http://... (command_line LIKE is case-sensitive)
- Invoke with different path casing: C:\Windows\System32\CERTUTIL.EXE (ends_with on process.executable is case-sensitive after mapping)
- Copy/rename certutil.exe (e.g. to update.exe); OriginalFileName is not collected here so the rename is invisible
- Use -verifyctl -f or -split variants without urlcache, or a different LOLBin (bitsadmin, curl.exe, PowerShell Invoke-WebRequest)
- Insert characters Windows tolerates in arguments (e.g. unicode dash variants) to break the literal substring match

<details><summary>Evidence: queries run on soc-lab-elastic</summary>

**q1** capability probe (1 rows, 0.056s)
```
FROM soclab-sysmon,soclab-winsecurity,soclab-powershell,soclab-dns,soclab-firewall,soclab-linuxauth | WHERE `@timestamp` >= TO_DATETIME("2026-07-28T00:00:00Z") - 1 days AND `@timestamp` < TO_DATETIME("2026-07-28T00:00:00Z") | STATS fleet_hosts = COUNT_DISTINCT(`host.name`) | LIMIT 1000
```
**q2** schema discovery (DRAFT keeps field names only and discards the row) (1 rows, 0.016s)
```
FROM soclab-sysmon | WHERE `@timestamp` >= TO_DATETIME("2026-07-28T00:00:00Z") - 7 days AND `@timestamp` < TO_DATETIME("2026-07-28T00:00:00Z") | LIMIT 1
```
**q3** fleet host count (windows hosts) (1 rows, 0.011s)
```
FROM soclab-sysmon,soclab-winsecurity,soclab-powershell,soclab-dns,soclab-firewall,soclab-linuxauth | WHERE `@timestamp` >= TO_DATETIME("2026-07-28T00:00:00Z") - 7 days AND `@timestamp` < TO_DATETIME("2026-07-28T00:00:00Z") | WHERE host.os.family == "windows" | STATS fleet_hosts = COUNT_DISTINCT(`host.name`) | LIMIT 1000
```
**q4** log source + field coverage (1 rows, 0.019s)
```
FROM soclab-sysmon | WHERE `@timestamp` >= TO_DATETIME("2026-07-28T00:00:00Z") - 7 days AND `@timestamp` < TO_DATETIME("2026-07-28T00:00:00Z") | EVAL `process.executable.caseless` = TO_STRING(NULL), `process.pe.original_file_name` = TO_STRING(NULL) | WHERE event.code == "1" AND event.provider == "Microsoft-Windows-Sysmon" | STATS events = COUNT(*), hosts = COUNT_DISTINCT(`host.name`), f0_events = COUNT(`process.executable.caseless`), f0_hosts = COUNT_DISTINCT(`host.name`) WHERE `process.executable.caseless` IS NOT NULL, f1_events = COUNT(`process.pe.original_file_name`), f1_hosts = COUNT_DISTINCT(`host.name`) WHERE `process.pe.original_file_name` IS NOT NULL, f2_events = COUNT(`process.command_line`), f2_hosts = COUNT_DISTINCT(`host.name`) WHERE `process.command_line` IS NOT NULL | LIMIT 1000
```
**q5** candidate field population (1 rows, 0.013s)
```
FROM soclab-sysmon | WHERE `@timestamp` >= TO_DATETIME("2026-07-28T00:00:00Z") - 7 days AND `@timestamp` < TO_DATETIME("2026-07-28T00:00:00Z") | WHERE event.code == "1" AND event.provider == "Microsoft-Windows-Sysmon" | STATS events = COUNT(*), hosts = COUNT_DISTINCT(`host.name`), f0_events = COUNT(`process.executable`), f0_hosts = COUNT_DISTINCT(`host.name`) WHERE `process.executable` IS NOT NULL | LIMIT 1000
```
**q6** fleet host count (windows hosts) (1 rows, 0.014s)
```
FROM soclab-sysmon,soclab-winsecurity,soclab-powershell,soclab-dns,soclab-firewall,soclab-linuxauth | WHERE `@timestamp` >= TO_DATETIME("2026-07-28T00:00:00Z") - 7 days AND `@timestamp` < TO_DATETIME("2026-07-28T00:00:00Z") | WHERE host.os.family == "windows" | STATS fleet_hosts = COUNT_DISTINCT(`host.name`) | LIMIT 1000
```
**q7** log source + field coverage (1 rows, 0.023s)
```
FROM soclab-sysmon | WHERE `@timestamp` >= TO_DATETIME("2026-07-28T00:00:00Z") - 7 days AND `@timestamp` < TO_DATETIME("2026-07-28T00:00:00Z") | EVAL `process.pe.original_file_name` = TO_STRING(NULL) | WHERE event.code == "1" AND event.provider == "Microsoft-Windows-Sysmon" | STATS events = COUNT(*), hosts = COUNT_DISTINCT(`host.name`), f0_events = COUNT(`process.executable`), f0_hosts = COUNT_DISTINCT(`host.name`) WHERE `process.executable` IS NOT NULL, f1_events = COUNT(`process.pe.original_file_name`), f1_hosts = COUNT_DISTINCT(`host.name`) WHERE `process.pe.original_file_name` IS NOT NULL, f2_events = COUNT(`process.command_line`), f2_hosts = COUNT_DISTINCT(`host.name`) WHERE `process.command_line` IS NOT NULL | LIMIT 1000
```
**q8** backtest (probe window) (1 rows, 0.031s)
```
FROM soclab-sysmon | WHERE `@timestamp` >= TO_DATETIME("2026-07-28T00:00:00Z") - 1 days AND `@timestamp` < TO_DATETIME("2026-07-28T00:00:00Z") | EVAL `process.pe.original_file_name` = TO_STRING(NULL) | WHERE event.code == "1" AND event.provider == "Microsoft-Windows-Sysmon" | WHERE ((ends_with(process.executable, "\\certutil.exe") or process.pe.original_file_name=="CertUtil.exe") and (process.command_line like "*-urlcache*" or process.command_line like "*/urlcache*")) | STATS hits = COUNT(*), hosts = COUNT_DISTINCT(`host.name`), users = COUNT_DISTINCT(`user.name`), first_seen = MIN(`@timestamp`), last_seen = MAX(`@timestamp`) | LIMIT 1000
```
**q9** backtest (full window) (1 rows, 0.011s)
```
FROM soclab-sysmon | WHERE `@timestamp` >= TO_DATETIME("2026-07-28T00:00:00Z") - 7 days AND `@timestamp` < TO_DATETIME("2026-07-28T00:00:00Z") | EVAL `process.pe.original_file_name` = TO_STRING(NULL) | WHERE event.code == "1" AND event.provider == "Microsoft-Windows-Sysmon" | WHERE ((ends_with(process.executable, "\\certutil.exe") or process.pe.original_file_name=="CertUtil.exe") and (process.command_line like "*-urlcache*" or process.command_line like "*/urlcache*")) | STATS hits = COUNT(*), hosts = COUNT_DISTINCT(`host.name`), users = COUNT_DISTINCT(`user.name`), first_seen = MIN(`@timestamp`), last_seen = MAX(`@timestamp`) | LIMIT 1000
```
**q10** explore: Check whether certutil executions exist at all and in which path casing, to judge whether zero hits reflects no activity or the case-sensitive match. (0 rows, 0.069s)
```
FROM soclab-sysmon | WHERE `@timestamp` >= TO_DATETIME("2026-07-28T00:00:00Z") - 7 days AND `@timestamp` < TO_DATETIME("2026-07-28T00:00:00Z") | WHERE TO_LOWER(process.executable) LIKE "*certutil*" | STATS hits = COUNT(*), hosts = COUNT_DISTINCT(host.name) BY process.executable | SORT hits DESC | LIMIT 50
```
**q11** explore: Check for any urlcache usage regardless of image name or casing (renamed binary or case variants the translated rule would miss). (0 rows, 0.045s)
```
FROM soclab-sysmon | WHERE `@timestamp` >= TO_DATETIME("2026-07-28T00:00:00Z") - 7 days AND `@timestamp` < TO_DATETIME("2026-07-28T00:00:00Z") | WHERE TO_LOWER(process.command_line) LIKE "*urlcache*" | STATS hits = COUNT(*) BY process.name | LIMIT 50
```
</details>

## ADS (model-written from the evidence above)

**Goal.** Detect use of the signed Windows binary certutil.exe to download remote files via the -urlcache option (ingress tool transfer).

**Categorization.** MITRE ATT&CK Command and Control (TA0011), T1105 Ingress Tool Transfer.

**Strategy abstract.** Alert on a process creation where the image path ends with \certutil.exe (or the PE OriginalFileName is CertUtil.exe) and the command line contains -urlcache or /urlcache.

**Technical context.** Data source: Sysmon process creation in index soclab-sysmon on soc-lab-elastic. Log source seen on 50 of 50 fleet hosts (100%), 782 events in the coverage window. process.executable and process.command_line are 100% populated by events and hosts. The ES|QL backend emitted process.executable.caseless, which does not exist here; a translator mapping to process.executable (pending human approval) was applied, losing case-insensitivity. process.pe.original_file_name is not in the schema (0%), accepted as a gap.

**Blind spots and assumptions**
- Renamed certutil copies: OriginalFileName is not collected on this target, so only the on-disk path is checked.
- Case variants: ES|QL ends_with and LIKE are case-sensitive here, so -URLCache, /UrlCache or CERTUTIL.EXE do not match.
- Download options other than urlcache (e.g. -verifyctl) and other LOLBins are out of scope.
- Hosts not shipping Sysmon to soclab-sysmon are invisible (currently 50/50 report).
- No true positive observed in the 7-day window, so end-to-end firing is unverified.

**False positives**
- None observed: 0 hits in 7 days and no certutil executions at all in the explore checks.
- Expected benign sources: administrative scripts that fetch certificates or CRLs with certutil -urlcache.

**Validation.** Run Atomic Red Team T1105 test 'certutil download (urlcache)': certutil.exe -urlcache -split -f https://example.com/test.txt %TEMP%\test.txt on a lab host, confirm one hit; repeat with -URLCache to confirm the documented case-sensitivity blind spot.

**Priority.** High: certutil -urlcache is a well-known payload download technique and the rule produced 0 hits/1k hosts/day here, so alerts should be rare and worth immediate triage.

**Response**
- Review the full command line: extract the URL and the output path.
- Check the URL/domain reputation and whether the downloaded file still exists; hash and detonate it if so.
- Identify the parent process and user; an Office app, script host or unusual user is high suspicion.
- Look for follow-on execution of the downloaded file and network connections from the host around the alert time.
- If the activity is an admin CRL/cert fetch, document the script and source host; otherwise isolate the host and escalate.

---
_Coverage, precision, verdicts and the deploy recommendation are computed by DRAFT code. Translation uses pySigma's published pipelines; translator-proposed mappings are listed for approval. Robustness and ADS text are model judgment. A human decides whether to deploy._
