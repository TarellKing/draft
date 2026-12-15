# DRAFT — Detection Readiness Assessment Framework & Tooling

**Is this Sigma rule ready for *my* environment, and should it run in my SIEM or my EDR?** DRAFT answers
that before you deploy.

Converters such as [pySigma](https://github.com/SigmaHQ/pySigma) and sigma-cli already turn a Sigma rule
into your SIEM's query language, so DRAFT doesn't rebuild them. It answers the question they don't:
does your environment have the data this rule needs, how noisy will it be here, what would you tune,
and how easy is it to evade? You get a card with the evidence, and **you decide**.

You're in the Sigma repo, you see an Okta or AWS rule you think fits your environment, and you ask. DRAFT tests
that theory with real counts from your own SIEM/EDR:

```
/draft okta mfa reset                     (a rule name, a path, or a GitHub URL)

  finds rules/identity/okta/okta_mfa_reset_or_deactivated.yml
  draft start …            elastic: needs_translator (no index mapped for okta/okta)
  draft-translator         draft sources → draft logsource → draft sample → draft map → draft translator-done
  ⏸ approve                index logs-okta.system-* (verified to have events) · eventType → okta.event_type
  draft-analyst            draft backtest → draft top → draft findings
  draft recommend          Deploy on: elastic
  draft-card-writer        draft facts → narrative.json → draft card

Card: ~/.draft/cards/okta_mfa_reset_or_deactivated.md
```

## Add DRAFT to Claude Code

You need [uv](https://docs.astral.sh/uv/) and Claude Code. Three steps, once.

**1. Install the `draft` command** (in a terminal). It's the part that talks to your SIEM/EDR:

```bash
uv tool install git+https://github.com/TarellKing/draft
```

**2. Connect your SIEM/EDR** (in a terminal, because you type keys here, never into a chat):

```bash
draft init          # which SIEM/EDR, how to reach it (MCP server or API), a read-only key
draft probe         # check: each target should say "tier": 1
```

**3. Add the plugin** (in Claude Code):

```
/plugin install draft --marketplace TarellKing/draft
```

On Claude Code versions without that one-line form: `/plugin marketplace add TarellKing/draft`, then
`/plugin install draft@draft`. Restart Claude Code (or `/reload-plugins`) and `/draft` is there, in every project.

Then open Claude Code in your Sigma checkout, or anywhere, and point at a rule:

```
/draft okta mfa reset
/draft rules/cloud/aws/cloudtrail/aws_cloudtrail_disable_logging.yml
/draft https://github.com/SigmaHQ/sigma/blob/master/rules/identity/okta/okta_mfa_reset_or_deactivated.yml
```

Claude finds the file; DRAFT does the rest. Runs and cards go to `~/.draft/`, never into your checkout. There's no
model or API key to set up: the agents run on your Claude Code session's model and plan.

To update later: `uv tool upgrade draft-detect`, and `/plugin update draft@draft` in Claude Code.

### Why step 2?

DRAFT runs every query against your SIEM/EDR **itself**, through its query guard (read-only commands, a forced time
window, row caps, a query budget), so the model never holds your keys or a raw query tool. `draft init` is where
you tell DRAFT where your SIEM/EDR is. It asks only what you have to answer: which SIEM/EDR, how DRAFT reaches it
(a shipped MCP preset, its API, or any other MCP server), and the keys. It writes:

- `~/.draft/profiles/<name>.local.yaml`: the targets, no secrets (keys appear only as `${VAR}`)
- `~/.draft/.env`: the keys, chmod 600. Choose **"No"** at "Enter keys and connect now?" to get it with every key
  named and labelled, blank, to fill in later:

  ```
  # Datadog API key  <- fill in
  DD_API_KEY=
  ```

DRAFT remembers that profile, so `/draft` never asks for it. `draft config` shows it; `draft config --profile
<file>` switches, for example to the ai-soc-lab Elastic stack:

```bash
draft config --profile <your draft checkout>/profiles/ai-soc-lab.yaml
draft probe
```

DRAFT works out the rest itself:

- **The query tool:** when it connects to an MCP server, DRAFT lists the tools and picks the one that takes a
  query, preferring read-only tools and never a destructive one. It also detects that tool's query and
  time-range arguments. `draft probe` shows what it picked. To override it, set `query_tool` in the profile.
- **Your log sources:** the translator agent finds where each Sigma log source lives during an assessment,
  checks the data has events, and shows each mapping for you to approve. Pin approved mappings under
  `logsources:` in the profile to skip that step next time.

`draft translate <rule>` runs offline: no model and no queries. It uses the same pySigma converters as
`sigma convert`, so you don't need sigma-cli.

### Working on DRAFT itself

```bash
git clone https://github.com/TarellKing/draft && cd draft
uv sync && uv run pytest                     # fake SIEM; no network or model
uv tool install --editable .                 # your `draft` runs this checkout
claude plugin marketplace add .              # and Claude Code uses this checkout's plugin/
```

`draft install` (or `draft install --project`) writes the same agents, skill and hooks straight into `~/.claude`
(or `./.claude`) without the plugin system.

## Supported SIEMs and EDRs

Everything SIEM-specific ships inside DRAFT as a **pack** (`src/draft/platforms/packs/<name>/`). Each pack
holds the pySigma converter and pipelines to use, plus DRAFT's fixed counting queries in that language.
You never write query-language config yourself.

| Pack | Language | Converter | Status | MCP presets | Direct API |
|---|---|---|---|---|---|
| `elastic` | ES\|QL | `pySigma-backend-elasticsearch` + `ecs_windows` | stable, validated against ground truth | `agent_builder` (Kibana) | ✓ |
| `defender_xdr` | KQL | `pySigma-backend-kusto` + `microsoft_xdr` | implemented, not yet run against a tenant | — | ✓ (Graph) |
| `splunk` | SPL | `pySigma-backend-splunk` + `splunk_windows` | experimental (fake-SIEM tested) | — | — |
| `datadog` | log search | `pySigma-backend-datadog` (runs in its own environment) | conversion only | — | — |

You can connect to any MCP server whose query tool runs the pack's language. `draft init` sets that up even
without a preset. A pack whose language DRAFT has no parser for (Splunk, Datadog) runs **only** DRAFT's own
templated queries, so ad-hoc `explore` isn't available there.

## How it works

DRAFT is two parts: a deterministic engine you call as `draft <command>`, and an agent pack that runs in
your coding agent and decides which command to call next.

```
/draft <rule> (orchestrator skill, your Claude Code session)
  ├─ draft-translator subagent ─┐
  ├─ draft-analyst subagent ────┼─→ draft <step> ─→ DRAFT engine (translate, guard, run, math) ─→ your SIEM/EDR
  └─ draft-card-writer subagent ┘        │            ├─ pack: the SIEM's language                  (read-only key)
                                         │            └─ connection: MCP server or API
                                   └─ ~/.draft/runs/<rule>-<ts>/: every decision, measurement and query, on disk
```

| Step | Who | Commands |
|---|---|---|
| Find the rule (name, path or GitHub URL) | the orchestrator | Glob / Grep in your checkout |
| Probe, translate, measure coverage | code (`draft start`) | — |
| Find the source (if unmapped) | **Translator subagent** | `draft sources`, `draft logsource`: DRAFT accepts it only if the data has events |
| Fix gaps (only if needed) | **Translator subagent** | `draft schema`, `draft population`, `draft sample`, `draft map` (applied by pySigma) |
| Approve mappings | **you** | the orchestrator stops and shows them |
| Measure | **Analyst subagent**, one per target | `draft backtest`, `draft top`, `draft tune`, `draft fix-query`, `draft explore`, `draft findings` |
| Decide where | code (`draft recommend`) | — |
| Explain | **Card writer subagent** | `draft facts` → `narrative.json` → `draft card` |

- **Code measures.** Every number is an aggregation your SIEM computes (counts, distinct hosts, top
  values), run by the `draft` process. DRAFT never pulls raw logs into the model, and the model can't
  produce a number or change the verdict.
- **The model interprets.** It fixes field-mapping gaps, picks tuning fields, judges robustness with
  MITRE CTID's [Summiting the Pyramid](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/),
  and writes the card in Palantir's [ADS](https://github.com/palantir/alerting-detection-strategy-framework) format.
- **A human decides.** DRAFT is read-only. It has no write, deploy or silence commands.
- **Steps happen in order.** Each target has a state (`needs_translator`, `needs_analyst`, `assessed`, …) and a
  command for the wrong state is refused with the next legal step.

### Driving a run by hand

The agents only ever call `draft` commands, so you can do the same, from a shell, without a model:

```bash
draft start rules/windows/process_creation/certutil_remote_download.yml   # or a GitHub URL
draft status                          # every target's state and the next step
draft show --target elastic           # translation, coverage, query budget, the rule
draft backtest --target elastic
draft top process.parent.executable --target elastic
draft tune process.parent.executable --target elastic --exclude 'C:\Program Files\Backup\agent.exe' \
      --rationale 'backup agent' --tradeoff 'an attacker could run from that path'
draft findings --target elastic --level 3 --rationale '…' --notes '…'
draft recommend
```

Every command prints one JSON object. `--run` defaults to the latest run, `--target` to the only target.

### What DRAFT checks, in order (per target)

| # | Check | If it fails |
|---|---|---|
| 1 | **Does the log source have data?** Event and host counts for the rule's index and filter over the backtest window | **0 events: stop.** The target is **NOT READY** ("log source has no events in the backtest window"). No field mapping, no backtest. Usually the profile's index or filter is wrong, or that telemetry isn't collected |
| 2 | **Are the rule's fields in the SIEM?** After pySigma maps them: fields missing from the schema, and fields present but never populated | The translator step: search the schema, check population, then propose a mapping (pySigma applies it, and the card marks it *needs approval*) or accept the gap (the card lists it as a blind spot) |
| 3 | **Coverage.** % of hosts sending the source, % of events with each field | Below the thresholds: NOT READY or NEEDS DATA |
| 4 | **Backtest and tuning.** Hits per 1k hosts per day, top values, measured exclusions | Noisy: TUNE FIRST, with tuning candidates |

Verdict (code): **READY**, **TUNE FIRST**, **NEEDS DATA**, **NOT READY**, or **INCONCLUSIVE**. Thresholds are
in [`src/draft/framework/thresholds.yaml`](src/draft/framework/thresholds.yaml).

**On a real environment:** start with one rule and `backtest_days: 7`, and use read-only keys. If a target
stops on check 1, run `draft translate` and compare its source and filter with where the data really is,
then fix that `logsources` entry.

## Other coding agents

The `draft` commands work from any agent that can run a shell, and by hand. `draft install` (Claude Code) is the
only installer today; the agents are plain markdown in [`src/draft/agent/`](src/draft/agent/), with
[`src/draft/framework/*.md`](src/draft/framework/) inlined into the [`plugin/`](plugin/). Codex and Gemini installers can come later if they're wanted.

## Safety

The boundary is that only the `draft` process holds your SIEM keys and runs queries. Enforced in code
([`guardrails.py`](src/draft/guardrails.py)):

- **One tool per MCP server:** DRAFT's client can call only the profile's query tool on each MCP server.
- **Query checks:** ES|QL and KQL queries pass a command allowlist (no joins, unions, external data or
  management commands). Every query gets a forced time window and row cap, and each run has a query budget.
  For pack languages without a parser (Splunk, Datadog), the guard accepts only queries DRAFT rendered from
  the pack's templates.
- **Untrusted output:** SIEM output is wrapped as untrusted data, so text injected into logs isn't followed.
- **No secrets on disk in runs:** a run stores decisions and measurements; the target is re-read from the
  profile each time, and the translation is recomputed by pySigma, never loaded from the run.

Defence in depth, as Claude Code hooks ([`hooks.py`](src/draft/hooks.py)):

- **Per-subagent allowlist:** the translator, analyst and card writer can each run only their own `draft`
  subcommands, one per call, with no shell operators, and no MCP tools.
- **No side doors:** no agent reads DRAFT's profile or its `.env`, and while `/draft` runs, MCP servers that look
  like a SIEM are denied (`~/.claude/draft-guard.json` lists the patterns). Your other projects are untouched.
- **Checked output:** `narrative.json` must match the card schema, and a run the conversation started can't be
  dropped half-done without saying so.

## Add a SIEM

A pack is YAML, not code. Copy [`packs/splunk/pack.yaml`](src/draft/platforms/packs/splunk/pack.yaml) to
`packs/<name>/pack.yaml` and fill in:

- **`converter`:** the pySigma backend and pipelines. Use `isolated: {packages: [...]}` if the backend needs a
  pySigma version DRAFT can't install alongside its own.
- **`output`:** a regex that splits pySigma's output into the source and the condition.
- **`fields`:** quoting style plus the timestamp, host and user fields.
- **`guard`:** `esql` / `kql` reuse a full parser. `template` runs only DRAFT's own queries and needs
  `time_filter`.
- **`templates`:** the counting queries: fleet hosts, coverage, backtest, top values, exclusion, schema, plus
  optional discovery templates.

Packs never contain detection logic. The condition always comes from pySigma.

An MCP preset is about 10 lines in `packs/<name>/mcp/<preset>.yaml`: the tool name, the argument that holds
the query, time-range arguments, and the env vars `draft init` should ask for. See
[`elastic/mcp/agent_builder.yaml`](src/draft/platforms/packs/elastic/mcp/agent_builder.yaml).

Add a test that drives the pack with a fake SIEM (see `tests/test_packs.py`), and a dialect notes file in
`src/draft/framework/siem/<name>.md` for the agents (add an include line for it in `src/draft/agent/agents/*.md`,
then `uv run draft install --plugin-dir plugin`).

## Validation

[`evals/ground_truth`](evals/ground_truth/README.md) plants 109 Atomic Red Team and OTRF attacks into a real
Elasticsearch, then checks DRAFT's measurements of pySigma's queries against an independent Sigma evaluator on
1,357 SigmaHQ rules. 108 of those rules fire, and pySigma's ES|QL for them breaks down as:

- **50 exact.**
- **31 fail to run** on Elasticsearch 9. The model can then propose a fix, shown for approval.
- **27 run but count differently, silently:** case-sensitive matching, and filters or regexes ES|QL reads
  differently.

Okta rules on a profile with no Okta mapping: the model found and verified the source and fields, and the
backtests matched the planted attacks exactly.

[`evals/agent_e2e`](evals/agent_e2e/run.py) types `/draft certutil remote download` in headless Claude Code, in a
Sigma-like checkout, against two fake SIEMs over MCP, through the installed agent pack and hooks. It checks that
the agent found the live rule by name, that the card and recommendation are right, that nothing was written into
the checkout, and that the guard refused nothing.

## Status

v0.2. The agent pack (`/draft`) is tested end to end against fake SIEMs; its first run against the ai-soc-lab
Elastic stack is next. Elastic's measurements are validated against ground truth. Defender XDR is implemented but not yet run against a tenant.
Splunk is experimental. Datadog converts rules today; its counting queries come next, once they're checked
against a real Datadog MCP server.

## License

Apache-2.0.
