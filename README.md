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
| Fix gaps (only if needed) | **Translator agent** | schema search, field population, `propose_mapping` (applied by pySigma) |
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
| Model | Any API key: Anthropic, Bedrock, OpenAI, LiteLLM, or local Ollama | Your **Claude Code / Codex subscription**: your coding agent is the model |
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

- **SIEM and EDR:** any MCP server that can run the target's query language. A profile names each server
  and its read-only query tool. Supported: Elastic (ES|QL) and Microsoft Defender XDR (KQL advanced hunting).
- **Model:** your coding agent's subscription via `draft mcp`, or anything [Strands](https://strandsagents.com)
  supports: Anthropic, Bedrock, OpenAI, Ollama (fully local), LiteLLM.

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
export ANTHROPIC_API_KEY=...
uv run draft translate rules/windows/process_creation/certutil_remote_download.yml   # offline
uv run draft probe
uv run draft assess rules/windows/process_creation/certutil_remote_download.yml
uv run draft assess <rule> --model ollama:qwen3   # any provider
```

## Status

v0.1, MVP. Elastic + Defender XDR. Lab-validated example cards, more rules, and a cross-model consistency eval
are next.

## License

Apache-2.0.
