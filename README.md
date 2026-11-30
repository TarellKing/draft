# DRAFT — Detection Readiness Assessment Framework & Tooling

**Is this Sigma rule ready for *my* environment, and should it run in my SIEM or my EDR?** DRAFT answers
that before you deploy.

Converters such as [pySigma](https://github.com/SigmaHQ/pySigma) and sigma-cli already turn a Sigma rule
into your SIEM's query language, so DRAFT doesn't rebuild them. It answers the question they don't:
does your environment have the data this rule needs, how noisy will it be here, what would you tune,
and how easy is it to evade? You get a card with the evidence, and **you decide**.

```
draft assess rules/windows/process_creation/certutil_remote_download.yml
[elastic] siem / elastic
  fields missing or empty after pySigma mapping: ['process.executable.caseless'] → translator
  [elastic/translator] → propose_mapping
  [elastic/analyst] → run_backtest → top_values → test_tuning → submit_findings
[defender] edr / defender_xdr
  [defender/analyst] → run_backtest → submit_findings
  [writer] → finalize_card

Deploy on: defender — cards/certutil_remote_download.md
```

## Architecture

| Step | Who | Tools |
|---|---|---|
| Translate | pySigma's published pipelines (Elastic `ecs_windows`, Kusto `microsoft_xdr`) | — |
| Find the source (if unmapped) | **Translator agent** | `list_sources`, `propose_logsource`: DRAFT accepts it only if the data has events |
| Fix gaps (only if needed) | **Translator agent** | schema search, field population, `sample_values`, `propose_mapping` (applied by pySigma) |
| Measure | **Analyst agent**, one per target | backtest, top values, tuning tests, guarded explore |
| Decide where | code | — |
| Explain | **Card writer agent** | none |

## How it works

- **Code measures.** Every number is an aggregation your SIEM computes (counts, distinct hosts, top
  values). DRAFT never pulls raw logs into the model, and the model can't produce a number or change the
  verdict.
- **The model interprets.** It fixes field-mapping gaps, picks tuning fields, judges robustness with
  MITRE CTID's [Summiting the Pyramid](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/),
  and writes the card in Palantir's [ADS](https://github.com/palantir/alerting-detection-strategy-framework) format.
- **A human decides.** DRAFT is read-only. It has no write, deploy or silence tools.

| Dimension | Question | Source |
|---|---|---|
| Coverage | Do enough hosts send this log source, with the fields populated? | code |
| Precision | Hits per 1k hosts per day; does one value dominate? | code |
| Robustness | STP level 1–5: how hard is it to evade? | model, with rationale |

Verdict (code): **READY**, **TUNE FIRST**, **NOT READY**, or **INCONCLUSIVE**. Thresholds are in
[`framework/thresholds.yaml`](framework/thresholds.yaml).

## Two ways to run it

| | **Strands agent** (`draft assess`) | **MCP server** (`draft mcp`) |
|---|---|---|
| Model | Any API key: Anthropic, OpenAI, OpenRouter, Bedrock, any OpenAI-compatible server, LiteLLM, or local Ollama | Your **Claude Code / Codex subscription**: your coding agent is the model |
| Who runs SIEM/EDR queries | DRAFT | Per target: DRAFT (**connected**) or your coding agent's own MCP servers (**relay**) |
| Numbers, verdicts, translation | DRAFT code | DRAFT code |

**Which mode?** DRAFT infers it per target: a target with an `mcp:` or `direct:` block in the profile is
connected, and one without is relayed. Override it for a run with a flag:

```bash
draft mcp                    # inferred per target
draft mcp --relay            # every target through your coding agent
draft mcp --relay defender   # just Defender relayed
```

**Relay mode** means no credentials in DRAFT: your coding agent already has your SIEM and EDR MCP servers
connected, so DRAFT hands it guarded queries, the agent runs them, and DRAFT computes everything from
the raw results. DRAFT rejects results for queries it didn't issue, and the card labels each target
"executed by DRAFT" or "relayed by your agent." Use read-only keys on your own MCP servers.

### Claude Code

```bash
claude mcp add draft -- uv --directory /path/to/draft run draft mcp --profile profiles/relay.yaml
```
Then ask: *"Assess rules/windows/process_creation/certutil_remote_download.yml with DRAFT"*, or run the
`/mcp__draft__assess` prompt.

### Codex

```toml
# ~/.codex/config.toml
[mcp_servers.draft]
command = "uv"
args = ["--directory", "/path/to/draft", "run", "draft", "mcp", "--profile", "profiles/relay.yaml"]
```

Rule paths are relative to the DRAFT repo (or absolute). Cards are written to `cards/`.

## Bring your own SIEM and model

**SIEM and EDR:** any MCP server that can run the target's query language. A profile names each server
and its read-only query tool. Supported: Elastic (ES|QL) and Microsoft Defender XDR (KQL advanced hunting).

### Models

DRAFT doesn't depend on any one model provider. With `draft mcp`, your coding agent is the model, so you sign in with your Claude Code or
Codex subscription and need no API key. With `draft assess`, pick a provider in the profile or with
`--model provider:model_id`:

| Provider | Credentials | Example |
|---|---|---|
| `anthropic` (default) | `ANTHROPIC_API_KEY` | `--model anthropic:claude-opus-5-5` |
| `openai` | `OPENAI_API_KEY` | `--model openai:gpt-5` |
| `openrouter` | `OPENROUTER_API_KEY` | `--model openrouter:anthropic/claude-opus-5-5` |
| `bedrock` | your AWS credentials (`AWS_PROFILE` / `AWS_REGION`) | `--model bedrock:<bedrock-model-id>` |
| `openai` + `base_url` | whatever the server needs | any OpenAI-compatible server: vLLM, LM Studio, Groq, Together, Azure OpenAI |
| `ollama` | none (local) | `uv sync --extra ollama`, then `--model ollama:qwen3` |
| `litellm` | per LiteLLM provider | `uv sync --extra litellm`, then `--model litellm:<provider>/<model>` |

Anthropic, OpenAI, OpenRouter and Bedrock work right after `uv sync`. To set the model in a profile:

```yaml
model:
  provider: openrouter
  model_id: anthropic/claude-opus-5-5
  max_tokens: 16000
  # api_key: ${MY_KEY_VAR}            # optional; defaults to the provider's usual env var
  # base_url: http://localhost:8000/v1  # OpenAI-compatible endpoint (provider: openai)
  # region: us-west-2                   # bedrock
  # params: {}                          # extra provider-specific request params
```

`--model` with a different provider than the profile's drops the profile's provider-specific `params`,
`base_url` and `api_key`, so Anthropic-only settings never reach OpenAI.

Every number and verdict comes from DRAFT code whatever model you choose. The model only decides field
mappings, the robustness rationale and the card text, and those are what can vary between models.

## Safety

Enforced in code ([`guardrails.py`](src/draft/guardrails.py)): an allowlisted MCP query tool per target,
ES|QL and KQL command allowlists (no joins, unions, external data or management commands), a forced time window and row cap on every query, a per-run query budget, and SIEM
output wrapped as untrusted data so injected text in logs isn't followed.

## Quick start

```bash
uv sync
uv run pytest                     # no SIEM or LLM needed
export KIBANA_URL=... ELASTIC_API_KEY=...                            # SIEM
export AZURE_TENANT_ID=... AZURE_CLIENT_ID=... AZURE_CLIENT_SECRET=...  # EDR (ThreatHunting.Read.All)
export ANTHROPIC_API_KEY=...        # or OPENAI_API_KEY / OPENROUTER_API_KEY / AWS creds (see Models)
uv run draft translate rules/windows/process_creation/certutil_remote_download.yml   # offline
uv run draft probe
uv run draft assess rules/windows/process_creation/certutil_remote_download.yml
uv run draft assess <rule> --model openrouter:anthropic/claude-opus-5-5   # any provider
```

## Using it on your environment

### 1. Write a profile

Copy [`profiles/relay.yaml`](profiles/relay.yaml) and point it at your data. For each target, map each
Sigma logsource the rules use (`windows/process_creation`, `windows/ps_script`, ...) to the index and filter
where those events live:

```yaml
targets:
  - name: elastic
    role: siem
    platform: elastic
    relay_hint: "your Elastic MCP server's ES|QL tool"
    pipelines: [ecs_windows]
    fleet_source: logs-*
    backtest_days: 7
    logsources:
      windows/process_creation:
        index: logs-windows.sysmon_operational-*
        filter: 'event.code == "1"'
```

Check the translation before you touch any data. This runs offline, with no model and no queries:

```bash
uv run draft translate rules/<your_rule>.yml --profile profiles/mine.yaml
```

`draft translate` uses the same pySigma backends and pipelines as `sigma convert` (sigma-cli), so you don't
need sigma-cli installed. It's still a handy cross-check outside DRAFT.

### 2. Run it

```bash
# Claude Code / Codex (your subscription): queries relayed through your own SIEM/EDR MCP servers
claude mcp add draft -- uv --directory /path/to/draft run draft mcp --profile profiles/mine.yaml
# then ask: "Assess rules/<your_rule>.yml with DRAFT"

# or standalone, with an API key and DRAFT's own read-only connection
uv run draft probe --profile profiles/mine.yaml
uv run draft assess rules/<your_rule>.yml --profile profiles/mine.yaml [--target elastic]
```

### 3. What DRAFT checks, in order (per target)

| # | Check | If it fails |
|---|---|---|
| 1 | **Does the log source have data?** Event and host counts for the rule's index and filter over the backtest window | **0 events: stop.** The target is **NOT READY** ("log source has no events in the backtest window"). No field mapping, no backtest. Usually the index or filter in your profile is wrong, or that telemetry isn't collected |
| 2 | **Are the rule's fields in the SIEM?** After pySigma maps them: fields missing from the schema, and fields present but never populated | The translator step: search the schema, check population, propose a mapping (pySigma applies it; the card marks it *needs approval*), or accept the gap (the card lists it as a blind spot) |
| 3 | **Coverage.** % of hosts sending the source, % of events with each field | Below the thresholds: NOT READY or NEEDS DATA |
| 4 | **Backtest and tuning.** Hits per 1k hosts per day, top values, measured exclusions | Noisy: TUNE FIRST, with tuning candidates |

In MCP mode, read `next` in each tool result (or call `draft_status`). It tells the agent which step comes
next. When it starts with `stop:`, that target is done. Call `draft_finalize` once every target is done,
with no findings for the stopped ones. The card is written to `cards/<rule>.md`.

**Trying it on a real environment:** start with one rule and a short `backtest_days` (7). Use read-only
keys. If a target stops on check 1, run `draft translate` and compare its source and filter with where the
data really is, then fix the profile's `logsources` entry.

## Validation

[`evals/ground_truth`](evals/ground_truth/README.md) plants 109 Atomic Red Team and OTRF attacks into a real
Elasticsearch and checks DRAFT's measurements of pySigma's queries against an independent Sigma evaluator on
1,357 SigmaHQ rules. Of the 108 rules that fire, pySigma's ES|QL is exact for 50; 31 fail to run on
Elasticsearch 9 (the model can then propose a fix, shown for approval); 27 run but count differently, silently
(case-sensitive matching, and filters or regexes ES|QL reads differently). Okta rules on a profile with no Okta mapping: the model found and
verified the source and fields, and the backtests matched the planted attacks exactly.

## Status

v0.1, MVP. Elastic validated against ground truth. Defender XDR is implemented but not yet run against a tenant. A
cross-model consistency eval is next.

## License

Apache-2.0.
