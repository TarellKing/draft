# Robustness: Summiting the Pyramid

DRAFT uses MITRE CTID's **Summiting the Pyramid (STP)** to judge how hard a rule is to evade. This is the
one score that comes from the model, so the card labels it as judgment and requires a rationale.

Coverage and precision are DRAFT's own dimensions, measured in your environment. STP is about the
rule's design and holds in any environment.

## Analytic robustness levels

Score the rule by the **weakest** observable it requires to match. If evading one clause defeats
the whole rule, that clause sets the level.

| Level | Name | The rule keys on... | Example |
|---|---|---|---|
| 1 | Ephemeral values | Values the attacker trivially changes | hash, IP, domain, a specific file name an attacker picks |
| 2 | Core to adversary-brought tool | Artifacts of a tool the attacker brought | a Mimikatz-specific string, a known C2 named pipe |
| 3 | Core to pre-existing tool | Behavior of a tool already on the host | `certutil.exe` with `-urlcache`; renaming the binary may evade unless the rule uses `OriginalFileName` |
| 4 | Core to some implementations of the technique | Behavior shared by several ways of doing the technique | any process writing to another process's memory via a common API |
| 5 | Core to the (sub-)technique | Something every implementation must do | a required kernel-level operation |

Also note **event robustness** in the rationale: does the data come from the application, user-mode or
kernel-mode telemetry? Kernel-mode sources (e.g. Sysmon/EDR process creation) are harder to tamper
with than application logs.

## How to score

1. List the rule's selections and what each observable is.
2. For each, ask: "Can the attacker change this without changing what they accomplish?"
3. The level is set by the clause an attacker would target first.
4. In `evasions`, list concrete evasions: rename the binary, use a different LOLBin, change argument
   order or case, use an alternate flag (`/urlcache` vs `-urlcache`), break up a command line,
   change the parent process.
5. Lower the level if the rule's own filters (`not ...`) exclude something an attacker can easily
   become, e.g. excluding a user name or a directory the attacker can write to.

**The level scores the rule's design, not this target's implementation.** Weaknesses that come from how
the rule was translated on this target (case-sensitive matching, a missing field, a mapping that lost
case-insensitivity) do **not** change the level. List each of them in `evasions`, prefixed
"Implementation:", and name them in the rationale. This keeps the level comparable across targets and
models; the target-specific weaknesses are still on the card.

Be calibrated. Most Sigma rules for LOLBin abuse are level 3 (pre-existing tool); level 2 is for artifacts of
a tool the attacker brings. Level 5 is rare.
