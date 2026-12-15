# The DRAFT card (Palantir ADS)

The card's narrative follows Palantir's **Alerting and Detection Strategy (ADS)** framework. You write
these sections as `narrative.json` (schema: `draft card --schema`), grounded in what this run measured. Be concise: a reviewer should
read the whole card in two minutes.

| Section | Write | Ground it in |
|---|---|---|
| Goal | One sentence: what adversary behavior this detects | the rule |
| Categorization | ATT&CK tactic and technique IDs | rule tags |
| Strategy abstract | How the detection works, in plain words | the converted condition |
| Technical context | Data source, required fields, and how well this environment provides them | coverage numbers per target, translator mappings |
| Blind spots & assumptions | What this rule misses **here**: hosts not reporting, sparse fields, null-semantics in filters, assumptions about the telemetry | coverage gaps, field hosts % |
| False positives | Known benign sources, naming the top values you saw | `draft top`, `draft tune` |
| Validation | A concrete way to make it fire, e.g. an Atomic Red Team test ID or a command line | the technique |
| Priority | Suggested severity and why, considering precision and impact | precision score, rule level |
| Response | 3–6 triage steps an analyst can follow | the technique, the false-positive sources |

The `summary` is two sentences for someone who reads nothing else: what the rule needs, and how it
fits this environment.

Write facts, not filler. "Fires 412 times/day, 91% from `svc_backup` on 3 hosts" beats
"may generate some false positives".
