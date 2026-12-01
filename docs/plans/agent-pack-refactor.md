# Plan: DRAFT as a deterministic CLI + Claude Code agent pack

Status: implemented on `claude/draft-vs-agent-discussion-vnqwit` (Phases 1–6, plus the model-free half of 7)

| Phase | State |
|---|---|
| 0 Baseline eval with the Strands agent | **not done**: needs the ground-truth cluster |
| 1 Run state on disk | done: `src/draft/run.py` |
| 2 Step commands | done: `src/draft/commands.py`; commands are flat (`draft backtest`, not `draft t … backtest`) |
| 3 Agent pack | done: `agent/` |
| 4 Hooks | done: `src/draft/hooks.py`; Claude Code passes `agent_type` to hooks, so the allowlist is per subagent |
| 5 Install | done: `draft install --claude`; plugin packaging not done |
| 6 Remove the harness | done; the MCP adapter now has its own small sync client instead of Strands' |
| 7 Tests and evals | CI tests ported; `evals/agent_e2e` added and passing; ground-truth comparison with the agent **not run** |

## Why

DRAFT is two products wearing one coat:

| Engine (keep, this is the value) | Harness (drop, Claude Code does this better) |
|---|---|
| pySigma translation + validated `FieldMappingTransformation`s (`translate.py`) | Strands agent loop, nudges, callbacks (`agent.py`) |
| Packs of counting queries (`platforms/packs/`) | Five model providers, `ModelConfig`, `--model`, `draft init`'s model step |
| `QueryGuard`: allowlist, forced window, row caps, budget (`guardrails.py`) | `@tool` wrappers in `session.py` |
| Deterministic scores, verdict, recommendation (`scoring.py`, `card.recommend`) | API keys and token billing for the model |
| Adapters: SIEM MCP client, direct APIs (`adapters/`) | |
| Ground-truth evals (`evals/ground_truth/`) | |

The removed relay mode (`d2780db`) failed because the *model* shuttled queries to the SIEM and pasted results
back. This plan does not bring that back: **DRAFT still runs every query itself**. The model only ever calls
`draft …` commands, and gets back the results they print.

Reference: [tayontech/SCOPE](https://github.com/tayontech/SCOPE) runs deterministic Python for the facts, markdown
agents/subagents/skills inside the user's coding agent for the reasoning, and shell hooks as guardrails.

## Target architecture

```
Claude Code session (user's model, user's subscription)
  /draft:assess rules/…/certutil_remote_download.yml
    draft-assess (orchestrator agent)
      ├─ Bash: draft run start <rule>            → probe, translate, coverage (code)
      ├─ draft-translator subagent (per target, only if `next` says so)
      │     Bash: draft schema / population / sources / sample / map / logsource / translator-done
      ├─ ⏸ Gate 1: human approves proposed mappings + logsource
      ├─ draft-analyst subagent (per target)
      │     Bash: draft backtest / top / tune / fix-query / explore / findings
      ├─ Bash: draft recommend                   → deploy recommendation (code)
      ├─ draft-card-writer subagent              → writes narrative.json (no data commands)
      └─ Bash: draft card                        → validates narrative, renders cards/<rule>.{md,json}
  hooks: bash-guard (PreToolUse), siem-mcp-deny (PreToolUse), schema-validate (PostToolUse), artifact-check (Stop)
```

Invariants that survive, now enforced by code rather than by prompt:

- Numbers come from code: every metric is printed by a `draft` command; `draft card` rejects a narrative that
  cites a number not present in `state.json` (port the existing check, or add one).
- Read-only: only `draft` holds SIEM credentials and only `QueryGuard`-checked queries leave it.
- pySigma output is measured as-is; `fix-query` keeps the side-by-side for human approval.
- Log data printed to the model stays wrapped by `untrusted()`.

## Phases

### Phase 0 — Baseline (½ day)
- Tag current `main` as `v0-strands`.
- Run the ground-truth eval with the current Strands agent and save verdicts as the comparison baseline.

### Phase 1 — Persisted run state (2–3 days, the real work)
`TargetRun` lives in memory for one process today. A CLI needs it on disk.

- New `src/draft/run.py`: `RunState` (pydantic) at `runs/<rule-stem>-<ts>/state.json`, one entry per target.
- Store **decisions** (mappings, accepted gaps, logsource, query fix, robustness findings) and **measurements**
  (probe, coverage, backtest, top values, tuning tests, guard log + budget used).
- `TargetRun.load(run_dir, target)` rebuilds by re-running pySigma with the stored decisions (deterministic), then
  restores measurements. `save()` after every command. File lock for parallel subagents.
- Explicit state machine: each command checks preconditions (e.g. `findings` requires a backtest; `map` only while
  the translator is open) and fails closed with a JSON error + `next` hint.
- Tests: round-trip every field; budget can't be reset by reloading; replay gives an identical translation.

### Phase 2 — CLI tool surface (2 days)
One subcommand per current tool, JSON on stdout, `--run` defaults to the latest run, `--target` required where a
run has several. Docstrings move from `@tool` to `--help` text (the agents read it).

| Today (`session.py` tool) | New command |
|---|---|
| probe + translate + coverage (code in `assess_target`) | `draft run start <rule> --profile P` |
| `get_translation` / `get_context` | `draft show` |
| `search_schema` | `draft schema search <substr>` |
| `check_population` | `draft population <field>…` |
| `list_sources` / `propose_logsource` | `draft sources` / `draft logsource <index> [--filter] --reason` |
| `sample_values` | `draft sample <field>` |
| `propose_mapping` | `draft map <sigma_field> <target_field> --reason --side-effect` |
| `finish_translation` | `draft translator-done --notes` |
| `run_backtest` | `draft backtest` |
| `top_values` | `draft top <field>` |
| `test_tuning` | `draft tune <field> --exclude v… --rationale --tradeoff` |
| `propose_query_fix` | `draft fix-query --condition --reason` |
| `explore` | `draft explore --query --purpose` (still only where the pack has a parser) |
| `submit_findings` | `draft findings --level N --rationale --evasion… --notes` |
| `recommend()` | `draft recommend` |
| `finalize_card` + `render_markdown` | `draft card --narrative narrative.json` (schema = `Ads` + summary) |

`draft translate` and `draft probe` stay as they are. `draft init` keeps connection/keys/log sources.

### Phase 3 — Agent pack (2 days)
New top-level `agent/`:

```
agent/
  agents/draft-assess.md            orchestrator; gates; per-target fan-out
  agents/draft-translator.md        tools: Bash, Read  · body includes framework/translate.md, siem/<x>.md, safety.md
  agents/draft-analyst.md           tools: Bash, Read  · analyze.md, metrics.md, stp.md, siem/<x>.md, safety.md
  agents/draft-card-writer.md       tools: Read, Write · ads-card.md, safety.md (no draft data commands)
  skills/draft-assess/SKILL.md      the /draft:assess entry point
  skills/draft-batch/SKILL.md       assess a folder of rules, summarise verdicts
  hooks/*.sh
```

- `framework/*.md` stays the single source of truth; the installer inlines it (like SCOPE's `resolve_includes`),
  so prompts and the Python thresholds can't drift. Keep the `framework ↔ scoring.py` sync test.
- The prompts are mostly today's `system=` / `task=` strings from `agent.py`, plus the capability manifest, which
  becomes `draft show --manifest`.

### Phase 4 — Hooks (1 day)
- `bash-guard` (PreToolUse, Bash): inside DRAFT agents allow `draft …` and read-only file commands in the run
  dir. Block `curl`/`wget`/`python -c`, and reading `.env` or `*.local.yaml`.
- `siem-mcp-deny` (PreToolUse, `mcp__*`): deny the SIEM's MCP query tools to the model, so nothing bypasses
  `QueryGuard`.
- `schema-validate` (PostToolUse, Write): `narrative.json` must match the `Ads` schema.
- `artifact-check` (Stop): the orchestrator can't stop until each target is `assessed`/`unsupported`/`unreachable`
  and a card exists.
- Be honest in the docs: hooks are defense in depth. The real boundary is that only the `draft` process holds keys.

### Phase 5 — Install and packaging (1 day)
- `draft install --claude [--local|--global]` writes `.claude/agents`, `.claude/skills`, hooks in
  `.claude/settings.json`, and a permission allow for `Bash(draft:*)`.
- Then ship it as a Claude Code plugin (`.claude-plugin/plugin.json`) so installing is one command.
- Codex/Gemini later, only if asked: SCOPE shows that maintaining four runtimes costs a lot.

### Phase 6 — Remove the harness (½ day)
- Delete `agent.py`'s Strands code, `ModelConfig`, `--model`, `init.choose_model`, `tests/test_models.py`.
- Drop deps `strands-agents`, `anthropic`, `openai`, and the `ollama`/`litellm` extras.
- `Card.model` becomes `Card.runtime`: `draft card --runtime "claude-code:<model>"` passed by the orchestrator.
- Optional: keep `draft assess <rule>` as a thin wrapper over `claude -p "/draft:assess <rule>"` for batch/CI.

### Phase 7 — Tests, evals, docs (1–2 days)
- CI stays model-free: port `test_flow.py` to scripted command sequences against the fake SIEM (the "agent" is
  a list of `draft` calls). This also tests the state machine end to end.
- Ground-truth eval runs headless (`claude -p`) and compares to the Phase 0 baseline. **Ship gate:** same or
  better verdict agreement.
- Rewrite README quick start (`draft init` → `draft install --claude` → `/draft:assess`) and AGENTS.md rules.

Total: about 10–12 working days.

## Risks and open questions

1. **Reproducibility**: you no longer pin the model. Mitigation: the CLI does every number and every verdict,
   and the card records the runtime and model.
2. **Parallel subagents writing `state.json`**: per-target files (`state/<target>.json`) plus a lock.
3. **Users without Claude Code**: decide whether a headless `claude -p` wrapper is enough or whether Strands
   should stay as an optional extra for a while. Recommendation: drop it; a half-maintained second harness rots.
4. **Hook bypass**: a determined model could find another shell route. Keys outside the model's reach is the
   control that matters; keep `.env` unreadable by the agents (hook) and document it.
5. **Rejected alternative, a DRAFT MCP server with in-process state**: it would avoid Phase 1. But it hides the
   artifacts, is harder to script and replay in evals, and repeats the shape just removed. A CLI with a run dir is
   also something a human can drive by hand.
