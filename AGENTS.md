# AGENTS.md

Instructions for AI coding agents working in this repository (Claude Code, Codex, Cursor, etc.).

## What this repo is

DRAFT (Detection Readiness Assessment Framework & Tooling) answers one question for a Sigma rule:
**is it ready to deploy in *this* environment, and where: SIEM or EDR?**

Code orchestrates three Strands sub-agents per run:
1. **Translator** (per target, only when needed): pySigma's published pipelines translate the rule; if a
   field is missing or empty, the translator proposes field mappings that pySigma applies. Schema-only tools.
2. **Analyst** (per target): runs fixed, guarded aggregation queries and judges robustness.
3. **Card writer**: writes the ADS narrative. No data tools.

Code computes every number, each target's verdict, and the deploy recommendation. A human decides.

Everything SIEM-specific is a **pack** (`src/draft/platforms/packs/<name>/pack.yaml`): which pySigma converter
and pipelines translate a rule, and DRAFT's fixed counting queries in that language. MCP presets
(`packs/<name>/mcp/*.yaml`) say how to call a SIEM's MCP server. DRAFT always runs queries itself, over the
SIEM's MCP server or its API; `draft init` writes the profile and a `.env` for the keys.

## Layout

| Path | What |
|---|---|
| `framework/` | The methodology. Source of truth, loaded verbatim as the agent's instructions |
| `framework/thresholds.yaml` | Scoring thresholds (machine-readable twin of `metrics.md`) |
| `src/draft/agent.py` | Orchestration (code) and the three sub-agents |
| `src/draft/session.py` | Per-target state: issue/complete/ingest, and each sub-agent's tool set |
| `src/draft/init.py` | `draft init`: interactive setup (connection, tool discovery, log-source checks, model) |
| `src/draft/translate.py` | pySigma translation + mapping record |
| `src/draft/scoring.py` | Deterministic scores and verdict |
| `src/draft/guardrails.py` | Query allowlist, forced time window, row caps, budget, untrusted-data wrapper |
| `src/draft/platforms/pack.py` | `PackPlatform`: one class that renders every pack; `isolated.py` runs clashing converters in their own env |
| `src/draft/platforms/packs/` | SIEM packs (`pack.yaml`) and MCP presets (`mcp/*.yaml`): elastic, defender_xdr, splunk, datadog |
| `src/draft/adapters/` | How queries reach a target (DRAFT's MCP client, or a direct read-only API) |
| `profiles/` | Targets (SIEM + EDR) and the model |
| `rules/` | Plain Sigma rules |
| `cards/` | Generated cards |
| `evals/ground_truth/` | Ground-truth eval: planted Atomic Red Team / OTRF attacks, an independent Sigma oracle, rule-by-rule and verdict-level comparison |

## Rules for changes

- **Translation comes from pySigma.** Never hand-write or string-edit detection logic. Field fixes are
  pySigma `FieldMappingTransformation` stages, validated against the target's schema.
- **Numbers come from code.** Never add a path where the model computes or asserts a metric. New metrics
  go in a platform's query templates + `metrics.py`, with a test.
- **Packs hold counting queries, never detection logic.** A new SIEM is a `pack.yaml` (+ MCP preset) and a
  fake-SIEM test, not a Python class. A `template` guard pack runs only queries it rendered; keep it that way.
- **Read-only, always.** Don't add tools that write, deploy, silence or modify anything. Don't give the
  model the MCP client or a raw query tool that bypasses `QueryGuard`.
- **Keep `framework/*.md` and `thresholds.yaml` in sync** with `scoring.py`.
- **pySigma's output is measured as-is.** Don't patch or subclass its backends. When pySigma's query fails on a
  target, the model may propose a corrected condition (`propose_query_fix`); DRAFT runs it and the card shows
  pySigma's query, its error and the fix side by side for human approval.
- Run `uv run pytest` before finishing. Tests use a fake SIEM; no network or LLM needed.
- Don't commit or push unless asked.

## Running

```bash
uv sync
uv run pytest
uv run draft translate rules/windows/process_creation/certutil_remote_download.yml   # offline, no model
uv run draft probe
uv run draft assess rules/windows/process_creation/certutil_remote_download.yml
uv run draft init                                   # interactive setup → profiles/<name>.local.yaml + .env
```
