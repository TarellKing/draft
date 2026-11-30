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

## Quick start

```bash
git clone https://github.com/TarellKing/draft && cd draft
uv sync
uv tool install --editable .      # puts `draft` on your PATH (or prefix every command with `uv run`)

draft init                        # connect your SIEM/EDR, map log sources, pick a model
draft probe     --profile profiles/<name>.local.yaml
draft translate rules/windows/process_creation/certutil_remote_download.yml --profile profiles/<name>.local.yaml
draft assess    rules/windows/process_creation/certutil_remote_download.yml --profile profiles/<name>.local.yaml
```

`draft init` asks only what you have to answer: which SIEM/EDR, how DRAFT reaches it (a shipped MCP preset,
its API, or any other MCP server), the keys, and the model. Choose **"No"** at "Enter keys and connect now?"
to set up without credentials. Every key is then written to `.env` under a fixed name with a label, blank
for you to fill in later:

```
# Datadog API key  <- fill in
DD_API_KEY=
# Datadog application key (MCP Read only)  <- fill in
DD_APPLICATION_KEY=
```

The profile goes to `profiles/<name>.local.yaml` and the keys to `.env` (chmod 600). Both are gitignored, and the
profile only references the keys as `${VAR}`.

DRAFT works out the rest itself:

- **The query tool:** when it connects to an MCP server, DRAFT lists the tools and picks the one that takes a
  query, preferring read-only tools and never a destructive one. It also detects that tool's query and
  time-range arguments. `draft probe` shows what it picked. To override it, set `query_tool` in the profile.
- **Your log sources:** the translator agent finds where each Sigma log source lives during `draft assess`,
  checks the data has events, and lists each mapping on the card for you to approve. Pin approved mappings
  under `logsources:` in the profile to skip that step next time.

`draft translate` runs offline: no model and no queries. It uses the same pySigma converters as
`sigma convert`, so you don't need sigma-cli.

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

```
draft assess → agents (judgment) → DRAFT engine (translate, render, guard, run, math) → card
                                       ├─ pack: the SIEM's language
                                       └─ connection: MCP server or API → your SIEM/EDR (read-only key)
```

| Step | Who | Tools |
|---|---|---|
| Translate | pySigma, with the pack's pipelines | — |
| Find the source (if unmapped) | **Translator agent** | `list_sources`, `propose_logsource`: DRAFT accepts it only if the data has events |
| Fix gaps (only if needed) | **Translator agent** | schema search, field population, `sample_values`, `propose_mapping` (applied by pySigma) |
| Measure | **Analyst agent**, one per target | backtest, top values, tuning tests, guarded explore |
| Decide where | code | — |
| Explain | **Card writer agent** | none |

- **Code measures.** Every number is an aggregation your SIEM computes (counts, distinct hosts, top
  values). DRAFT never pulls raw logs into the model, and the model can't produce a number or change the
  verdict.
- **The model interprets.** It fixes field-mapping gaps, picks tuning fields, judges robustness with
  MITRE CTID's [Summiting the Pyramid](https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/),
  and writes the card in Palantir's [ADS](https://github.com/palantir/alerting-detection-strategy-framework) format.
- **A human decides.** DRAFT is read-only. It has no write, deploy or silence tools.

### What DRAFT checks, in order (per target)

| # | Check | If it fails |
|---|---|---|
| 1 | **Does the log source have data?** Event and host counts for the rule's index and filter over the backtest window | **0 events: stop.** The target is **NOT READY** ("log source has no events in the backtest window"). No field mapping, no backtest. Usually the profile's index or filter is wrong, or that telemetry isn't collected |
| 2 | **Are the rule's fields in the SIEM?** After pySigma maps them: fields missing from the schema, and fields present but never populated | The translator step: search the schema, check population, then propose a mapping (pySigma applies it, and the card marks it *needs approval*) or accept the gap (the card lists it as a blind spot) |
| 3 | **Coverage.** % of hosts sending the source, % of events with each field | Below the thresholds: NOT READY or NEEDS DATA |
| 4 | **Backtest and tuning.** Hits per 1k hosts per day, top values, measured exclusions | Noisy: TUNE FIRST, with tuning candidates |

Verdict (code): **READY**, **TUNE FIRST**, **NEEDS DATA**, **NOT READY**, or **INCONCLUSIVE**. Thresholds are
in [`framework/thresholds.yaml`](framework/thresholds.yaml).

**On a real environment:** start with one rule and `backtest_days: 7`, and use read-only keys. If a target
stops on check 1, run `draft translate` and compare its source and filter with where the data really is,
then fix that `logsources` entry.

## Models

DRAFT doesn't depend on any one model provider. Pick one in `draft init`, in the profile, or for one run with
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

```yaml
model:
  provider: openrouter
  model_id: anthropic/claude-opus-5-5
  max_tokens: 16000
  # api_key: ${MY_KEY_VAR}            # defaults to the provider's usual env var
  # base_url: http://localhost:8000/v1  # OpenAI-compatible endpoint (provider: openai)
  # region: us-west-2                   # bedrock
  # params: {}                          # extra provider-specific request params
```

If `--model` names a different provider from the profile's, DRAFT drops the profile's provider-specific
`params`, `base_url` and `api_key`. Every number and verdict comes from DRAFT's code whatever model you
choose. The model only decides field mappings, the robustness rationale and the card text, and those are
what can vary between models.

## Safety

Enforced in code ([`guardrails.py`](src/draft/guardrails.py)):

- **One tool per MCP server:** DRAFT's client can call only the profile's query tool on each MCP server.
- **Query checks:** ES|QL and KQL queries pass a command allowlist (no joins, unions, external data or
  management commands). Every query gets a forced time window and row cap, and each run has a query budget.
  For pack languages without a parser (Splunk, Datadog), the guard accepts only queries DRAFT rendered from
  the pack's templates.
- **Untrusted output:** SIEM output is wrapped as untrusted data, so text injected into logs isn't followed.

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
`framework/siem/<name>.md` for the analyst agent.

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

## Status

v0.2. Elastic is validated against ground truth. Defender XDR is implemented but not yet run against a tenant.
Splunk is experimental. Datadog converts rules today; its counting queries come next, once they're checked
against a real Datadog MCP server.

## License

Apache-2.0.
