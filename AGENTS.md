# AGENTS.md

Instructions for AI coding agents working in this repository (Claude Code, Codex, Cursor, etc.).

## What this repo is

DRAFT (Detection Readiness Assessment Framework & Tooling) answers one question for a Sigma rule:
**is it ready to deploy in *this* environment, and where: SIEM or EDR?**

Two parts:

- **The engine**, a deterministic CLI. Each `draft <step>` command loads a run from `runs/<rule>-<ts>/`, takes
  one guarded step on one target (DRAFT runs the query itself), saves, and prints one JSON object. A per-target
  state machine (`needs_translator` → `needs_analyst` → `assessed`, …) refuses steps out of order.
- **The agent pack** (`src/draft/agent/`), shipped to Claude Code as the plugin in `plugin/` (or written into
  `~/.claude` by `draft install`): the `/draft <rule>`
  orchestrator skill (it turns a rule name into a path; `draft start` takes a path or a GitHub URL) and three subagents that call `draft` commands:
  1. **Translator** (per target, only when needed): finds the log source and proposes field mappings that
     pySigma applies.
  2. **Analyst** (per target): backtests, top values, tuning tests, robustness judgment.
  3. **Card writer**: writes the ADS narrative from `draft facts`. No queries.

Code computes every number, each target's verdict, and the deploy recommendation. A human decides. DRAFT has
no model client and no model configuration: the model is whatever runs the coding agent.

Everything SIEM-specific is a **pack** (`src/draft/platforms/packs/<name>/pack.yaml`): which pySigma converter
and pipelines translate a rule, and DRAFT's fixed counting queries in that language. MCP presets
(`packs/<name>/mcp/*.yaml`) say how to call a SIEM's MCP server. DRAFT always runs queries itself, over the
SIEM's MCP server or its API; `draft init` writes the profile and a `.env` for the keys.

## Layout

| Path | What |
|---|---|
| `src/draft/framework/` | The methodology. Source of truth, loaded verbatim as the agent's instructions |
| `src/draft/framework/thresholds.yaml` | Scoring thresholds (machine-readable twin of `metrics.md`) |
| `src/draft/commands.py` | The `draft` step commands, the state machine, results, recommendation, card |
| `src/draft/run.py` | A run on disk: per-target snapshots (decisions, measurements, query log, budget), locks |
| `src/draft/session.py` | Per-target state: issue/complete/ingest (all the math) |
| `src/draft/hooks.py` | Claude Code hooks: per-subagent command allowlist, secret/MCP denial, narrative + stop checks |
| `src/draft/install.py` | `draft install`: inlines `framework/*.md` into the agent files and writes `~/.claude/`; `--plugin-dir plugin` regenerates the plugin |
| `src/draft/init.py` | `draft init`: interactive setup (connection, tool discovery, keys) |
| `src/draft/agent/` | The agent pack sources: `skills/draft/SKILL.md` (orchestrator), `agents/draft-*.md` (subagents) |
| `plugin/` | The Claude Code plugin, **generated** from the two directories above; never edit it by hand |
| `.claude-plugin/marketplace.json` | Makes this repo a plugin marketplace: `/plugin install draft --marketplace TarellKing/draft` |
| `src/draft/home.py` | `~/.draft/` ($DRAFT_HOME): the remembered profile, runs, cards, fetched rules |
| `src/draft/find.py` | A rule from a local path or a GitHub URL (fetched read-only into ~/.draft/rules/) |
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
| `evals/agent_e2e/` | `/draft <rule name>` in headless Claude Code against fake SIEMs over MCP (needs a logged-in `claude`) |

## Rules for changes

- **Translation comes from pySigma.** Never hand-write or string-edit detection logic. Field fixes are
  pySigma `FieldMappingTransformation` stages, validated against the target's schema.
- **Numbers come from code.** Never add a path where the model computes or asserts a metric. New metrics
  go in a platform's query templates + `metrics.py`, with a test.
- **Packs hold counting queries, never detection logic.** A new SIEM is a `pack.yaml` (+ MCP preset) and a
  fake-SIEM test, not a Python class. A `template` guard pack runs only queries it rendered; keep it that way.
- **Read-only, always.** Don't add commands that write, deploy, silence or modify anything. Every query goes
  through `TargetRun.issue` → `QueryGuard`; never add a command or agent path that reaches a SIEM another way.
- **Agents act only through `draft` commands.** A new step is a `commands.py` function + CLI subcommand + its
  state precondition, added to the right subagent's allowlist in `hooks.AGENT_COMMANDS` and its prompt.
- **Runs never hold secrets or query text the model wrote as detection logic.** Snapshots store decisions and
  measurements; the target comes from the profile and the translation is recomputed by pySigma on load.
- **`framework/*.md` is the agents' instructions.** `agent/**/*.md` include it with `{{include: …}}`; don't copy
  framework text into the agent files. After changing either, run `uv run draft install --plugin-dir plugin`
  (a test fails while `plugin/` is stale).
- **Keep `framework/*.md` and `thresholds.yaml` in sync** with `scoring.py`.
- **pySigma's output is measured as-is.** Don't patch or subclass its backends. When pySigma's query fails on a
  target, the model may propose a corrected condition (`propose_query_fix`); DRAFT runs it and the card shows
  pySigma's query, its error and the fix side by side for human approval.
- Run `uv run pytest` before finishing. Tests use a fake SIEM and drive the CLI the way the agents do; no
  network or LLM needed.
- Don't commit or push unless asked.

## Running

```bash
uv sync
uv run pytest
uv run draft translate rules/windows/process_creation/certutil_remote_download.yml   # offline, no model
uv run draft probe
uv run draft init                                   # interactive setup → profiles/<name>.local.yaml + .env
uv run draft install                                # then in Claude Code, anywhere: /draft <rule name, path or URL>
uv run draft start rules/windows/process_creation/certutil_remote_download.yml   # by hand (profile from init)
uv run draft status                                 # …then the step commands it suggests
```
