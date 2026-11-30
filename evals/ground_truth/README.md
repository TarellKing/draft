# Ground-truth eval

Are DRAFT's numbers *correct*, not just repeatable? This eval plants attacks with known counts into a real
Elasticsearch, evaluates every SigmaHQ Windows process-creation and PowerShell rule with an independent
Sigma evaluator, and compares the result with what DRAFT measures.

| File | What |
|---|---|
| `build.py` | Builds `soclab-gt-sysmon` / `soclab-gt-powershell` in the [ai-soc-lab](../../profiles/ai-soc-lab.yaml) Elasticsearch: the lab's benign baseline plus planted attack events. Never touches the lab's own indices. |
| `oracle.py` | Independent Sigma evaluator (shares no code with pySigma or DRAFT). Tested against the spec in `tests/test_gt_oracle.py`. |
| `compare.py` | Rule-by-rule: oracle vs the exact guarded pySigma query DRAFT runs. |
| `controls.py` | Verdict level: DRAFT's full measurement path with no model, on rules with known expected verdicts; every input number checked against Elasticsearch query DSL and the oracle. |
| `okta_discovery.py` | Log-source discovery on live data: Okta rules on a profile that maps no Okta source. A model's tool calls, replayed; asserts verification and exact hits. |
| `manifest.json` | What was planted, from where, and the index counts. |

## Corpus

- **Baseline:** the ai-soc-lab week (2026-07-21..27, 50 Windows hosts): 1,554 Sysmon and 233 PowerShell 4104 events.
- **[Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)** (MIT): all 103 Windows `command_prompt` /
  `powershell` tests of T1105, T1059.001, T1027, T1140, T1218.011, T1003.001 and T1047, rendered with their default
  arguments and emulated as the process tree (`cmd /c` and `powershell -c` nesting) and 4104 script blocks that
  Invoke-AtomicTest produces. **Emulated, not executed**: this tests translation and measurement, not Sysmon.
- **[OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets)** (MIT): 4 real recordings (bitsadmin
  download, mshta, comsvcs LSASS dump, PowerShell HTTP listener).
- **Evasion variants:** certutil with an upper-case image and flag; certutil copied to `cu.exe`.
- 191 Sysmon + 45 PowerShell planted docs, each tagged `lab.scenario = gt:<source>:<id>`.

## Run

```bash
git clone --depth 1 https://github.com/SigmaHQ/sigma ~/draft-gt-sources/sigma
git clone --depth 1 --filter=blob:none --sparse https://github.com/redcanaryco/atomic-red-team ~/draft-gt-sources/atomic-red-team
(cd ~/draft-gt-sources/atomic-red-team && git sparse-checkout set atomics/T1105 atomics/T1059.001 atomics/T1027 atomics/T1140 atomics/T1218.011 atomics/T1003.001 atomics/T1047)
# OTRF: unzip each dataset into ~/draft-gt-sources/otrf/<name>/ (see build.py)

uv run python evals/ground_truth/build.py --atomics ~/draft-gt-sources/atomic-red-team/atomics --otrf ~/draft-gt-sources/otrf
uv run python evals/ground_truth/compare.py --sigma ~/draft-gt-sources/sigma
uv run python evals/ground_truth/controls.py --sigma ~/draft-gt-sources/sigma     # exits 1 on any failure
```

## Results (2026-11-28, SigmaHQ `ddf1d4f`, Atomic Red Team `a0e3f9b`, Elasticsearch 9.1.4, pySigma 1.5.1 + elasticsearch backend 2.1.1)

DRAFT runs pySigma's translation unmodified. 1,357 rules evaluated; 108 fire on the corpus.

| Rules that fire (108) | pySigma's ES\|QL, as measured by DRAFT |
|---|---|
| Exact (hits, hosts and which planted attacks) | 50 |
| Query fails on Elasticsearch 9 → the model may propose a fix (`propose_query_fix`) | 31 |
| Runs, but counts differently from Sigma semantics | 27 |

Wherever pySigma's query runs, DRAFT's counts equal what that query matches; the gaps are in the
translation, in three groups:

1. **Fails to run (loud).** ES|QL decodes the string literal before LIKE reads the pattern, so any `contains`
   with a backslash (`\Temp\`, `\Software\...`) is rejected: about 330 of the 1,357 rules. Also regexes using
   features Lucene lacks (`\b`), and a few that exceed Elasticsearch limits. This is where the model steps in.
2. **Runs, but wrong (silent).** `selection and not filter` drops every event whose filter field is missing
   (`not NULL` is `NULL` in ES|QL), so a noisy rule can read 0 hits and READY. RLIKE is anchored, and Lucene
   reads `\d`, `(?:`, `(?i)` differently, so regex rules can under-match. Nothing errors, so nothing prompts
   the model; only this eval shows them.
3. **Case.** ES|QL matching is case-sensitive; Sigma's isn't. `CERTUTIL -URLCache` evades a certutil rule.

**Controls: 6/7 pass.** The failure is group 2: `posh_ps_web_request_cmd_and_cmdlets` measures 0 hits (truth
218) because its filter names a field the lab lacks, so DRAFT scores it READY.

### Log-source discovery (Okta)

`soclab-gt-okta` holds a week of Okta System Log events shaped like Elastic's Okta integration (750 benign, 8
planted attacks, no `host.name`). The profile maps no Okta source. For 3 SigmaHQ Okta rules, the translator
found the index with `list_sources`, DRAFT verified it on the data (758 events), the translator mapped
`eventType` → `okta.event_type` after `sample_values` showed the rule's vocabulary in that field, and the
backtest returned **exactly the planted attacks** (3/3 MFA resets, 2/2 privilege grants, 2/2 proxied sessions).
The live run also caught a bug the fake SIEM couldn't: every query named `host.name`, which an Okta index
doesn't have.

### What the eval found and fixed in DRAFT

1. **Filter fields counted as required coverage** (`translate._negated_only`). A field used only in a `not`
   selection made DRAFT score coverage FAIL / NOT READY. It's now a caveat: the filter's exclusions never apply.
2. **Elastic coverage counted values, not events** (`COUNT(field)` counts each value of a multi-value field and
   counts `""`). Now matches Defender's `isnotempty()`.
3. **Sources without hosts** (Okta) broke every query that named `host.name`, and scored "log source not found".

### Open: case sensitivity

Sigma matches strings case-insensitively. pySigma's ES\|QL output is case-sensitive unless the data has
`.caseless` sub-fields, and pySigma maps only image paths to `.caseless`, never `CommandLine`. So `CERTUTIL -URLCache`
evades a certutil rule on any Elastic cluster. DRAFT measures what the translated rule matches; the controls
report the gap (`lost to case-sensitive matching`). Making it visible in the card, or making the translation
case-insensitive, is a design decision still to take.

### Caveats

- Thresholds aren't calibrated for small fleets: 2 true attack hits on 50 hosts in 7 days is 5.7 hits / 1k hosts /
  day, just over the 5.0 "high precision" line, so a quiet rule scores TUNE FIRST.
- The backtest treats every hit as noise. In this corpus some hits are the planted attacks.
- Defender XDR (KQL) is not covered: it needs a tenant or the Kusto emulator.
