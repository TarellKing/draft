"""draft — Detection Readiness Assessment.

Setup (once):
  draft init                   connect your SIEM/EDR, enter its keys; remembered in ~/.draft/config.yaml
  draft install                put /draft and its agents into Claude Code (~/.claude)
Then, in Claude Code, from any directory (a SigmaHQ checkout, say):
  /draft okta mfa reset            (a name, a path, or a GitHub URL: Claude finds the file)

  draft probe                  check each connection
  draft translate <rule>       pySigma only: no model, no queries
  draft config                 show or change the remembered profile

An assessment, one guarded step per command (driven by the DRAFT agents, or by hand):
  draft start <rule>                      probe, translate, measure coverage; opens a run
  draft status | show                     where the run is; one target's translation, coverage, manifest
  translator: schema, population, sources, logsource, sample, map, translator-done
  analyst:    backtest, top, tune, fix-query, explore, findings
  draft recommend | facts | card          deploy recommendation, card-writer input, the card

<rule> is a path or a GitHub URL to a Sigma rule. Runs and cards go to ~/.draft/.
Every step command prints one JSON object. `--run` defaults to the latest run, `--target` to the only one."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path



def _adapters(profile, only=None):
    from .commands import connect
    return {t.name: connect(t) for t in profile.targets if not only or t.name in only}


def _step_parser(sub, name: str, help: str, *, target: bool = True) -> argparse.ArgumentParser:
    p = sub.add_parser(name, help=help, description=help)
    p.add_argument("--run", help="run directory or its name under runs/ (default: the latest)")
    p.add_argument("--runs-dir", help=argparse.SUPPRESS)
    if target:
        p.add_argument("--target", help="target name (default: the run's only target)")
    return p


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="draft", description="Detection Readiness Assessment",
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    sub = ap.add_subparsers(dest="cmd")

    sub.add_parser("init", help="interactive setup: connect your SIEM/EDR, keys, log sources")

    tr = sub.add_parser("translate", help="show pySigma translation per target (no model, no queries)")
    tr.add_argument("rule", help="path or GitHub URL of a Sigma rule")
    tr.add_argument("--profile", help="default: the one `draft init` remembered")

    p = sub.add_parser("probe", help="check each target's connection and capability tier")
    p.add_argument("--profile", help="default: the one `draft init` remembered")

    cf = sub.add_parser("config", help="show or change what DRAFT remembers (~/.draft/config.yaml)")
    cf.add_argument("--profile", help="the SIEM/EDR profile to use by default")

    ins = sub.add_parser("install", help="install /draft and its agents and hooks into Claude Code")
    ins.add_argument("--claude", action="store_true", help="Claude Code (the default)")
    ins.add_argument("--project", action="store_true", help="install into ./.claude instead of ~/.claude")
    ins.add_argument("--dest", help=argparse.SUPPRESS)
    ins.add_argument("--plugin-dir", help=argparse.SUPPRESS)   # maintainers: regenerate the repo's plugin/

    hk = sub.add_parser("hook", help=argparse.SUPPRESS)        # Claude Code hooks: draft hook guard|narrative|stop
    hk.add_argument("name", choices=["guard", "narrative", "stop"])

    # ---- the run ----
    s = sub.add_parser("start", help="open a run: probe, pySigma translate and measure coverage on every target")
    s.add_argument("rule", help="path or GitHub URL of a Sigma rule")
    s.add_argument("--profile", help="default: the one `draft init` remembered")
    s.add_argument("--target", action="append", help="only these targets (repeatable)")
    s.add_argument("--as-of", help="end of the time window (ISO-8601), for historical or replayed data")
    s.add_argument("--runs-dir", help=argparse.SUPPRESS)

    _step_parser(sub, "status", "every target's status and the next step", target=False)
    _step_parser(sub, "show", "one target: status, manifest, translation, coverage, backtest, rule")

    # ---- translator ----
    x = _step_parser(sub, "schema", "translator: search this target's field names (schema only, no log data)")
    x.add_argument("contains", help='case-insensitive substring, e.g. "command" or "executable"')
    x = _step_parser(sub, "population", "translator: how often candidate fields are populated in the rule's "
                                        "log source (aggregate counts only); use before `map`")
    x.add_argument("fields", nargs="+", help="1-8 field names from `draft schema`")
    _step_parser(sub, "sources", "translator: indices this target can read, with event and host counts")
    x = _step_parser(sub, "logsource", "translator: map the rule's Sigma logsource to an index; DRAFT verifies "
                                       "it holds events, then re-translates against it")
    x.add_argument("index", help='index name or pattern from `draft sources`, e.g. "logs-okta.system-*"')
    x.add_argument("--filter", default="", help="optional boolean expression selecting the rule's events in that index")
    x.add_argument("--reason", required=True)
    x = _step_parser(sub, "sample", "translator: top 20 values of a field across the rule's whole log source")
    x.add_argument("field")
    x = _step_parser(sub, "map", "translator: map a field of the translation to the target field holding the same "
                                 "data; pySigma applies it and DRAFT re-measures coverage")
    x.add_argument("source_field", help="field in the current translation")
    x.add_argument("target_field", help="existing field on this target with the same meaning")
    x.add_argument("--reason", required=True, help="why these hold the same data")
    x.add_argument("--side-effect", required=True, help='what changes in matching, e.g. "loses case-insensitivity"; "none"')
    x = _step_parser(sub, "translator-done", "translator: finish this target's translation (once, last)")
    x.add_argument("--notes", required=True, help="what you changed and what remains unresolved")

    # ---- analyst ----
    _step_parser(sub, "backtest", "analyst: run the rule over history (probe window, widened if fast): hits, "
                                  "hits per 1k hosts per day, distinct hosts and users")
    x = _step_parser(sub, "top", "analyst: top 10 values of a field among the rule's hits, with top-1/top-3 share")
    x.add_argument("field")
    x = _step_parser(sub, "tune", "analyst: measure how many hits an exclusion would remove; nothing is changed")
    x.add_argument("field")
    x.add_argument("--exclude", action="append", required=True,
                   help="exact value from `draft top` (repeatable); single-quote it to keep backslashes")
    x.add_argument("--rationale", required=True, help="why these values look benign")
    x.add_argument("--tradeoff", required=True, help="how an attacker could abuse this exclusion")
    x = _step_parser(sub, "fix-query", "analyst: only after pySigma's query failed here: a corrected condition "
                                       "keeping the rule's logic; the card shows both for approval")
    x.add_argument("--condition", required=True, help="the boolean expression after WHERE, same fields/values/logic")
    x.add_argument("--reason", required=True, help="what was wrong with pySigma's output and what you changed")
    x = _step_parser(sub, "explore", "analyst: one read-only ad-hoc query (window added, 50 rows max); "
                                     "only where the pack has a query parser")
    x.add_argument("--query", required=True)
    x.add_argument("--purpose", required=True)
    x = _step_parser(sub, "findings", "analyst: finish this target; DRAFT computes the scores (once, last)")
    x.add_argument("--level", type=int, required=True, help="Summiting the Pyramid level 1-5, as translated here")
    x.add_argument("--rationale", required=True, help="one or two sentences, citing dialect behavior")
    x.add_argument("--evasion", action="append", default=[], help="a concrete evasion that works here (repeatable)")
    x.add_argument("--notes", required=True, help="for the card writer, citing measured numbers")

    # ---- results ----
    _step_parser(sub, "recommend", "where to deploy, computed from every target's verdict", target=False)
    _step_parser(sub, "facts", "the card writer's input: rule, recommendation, every target's measurements",
                 target=False)
    x = _step_parser(sub, "card", "validate the card writer's narrative.json and render cards/<rule>.{md,json}",
                     target=False)
    x.add_argument("--narrative", help="path to narrative.json (default: <run>/narrative.json)")
    x.add_argument("--schema", action="store_true", help="print the narrative JSON schema and exit")
    x.add_argument("--out", help="default: ~/.draft/cards")
    x.add_argument("--model", default="unknown", help="the model that ran the agents, recorded on the card")
    return ap


def _step(args) -> int:
    from . import commands as c
    from .run import Run

    runs = Path(args.runs_dir) if getattr(args, "runs_dir", None) else None
    try:
        if args.cmd == "start":
            out = c.start(args.rule, args.profile, args.target, args.as_of, runs)
        elif args.cmd == "card" and args.schema:
            out = c.narrative_schema()
        else:
            run = Run.open(args.run, runs)
            t = getattr(args, "target", None)
            out = {
                "status": lambda: c.status(run),
                "show": lambda: c.show(run, t),
                "schema": lambda: c.schema(run, t, args.contains),
                "population": lambda: c.population(run, t, args.fields),
                "sources": lambda: c.sources(run, t),
                "logsource": lambda: c.logsource(run, t, args.index, args.filter, args.reason),
                "sample": lambda: c.sample(run, t, args.field),
                "map": lambda: c.map_field(run, t, args.source_field, args.target_field, args.reason, args.side_effect),
                "translator-done": lambda: c.translator_done(run, t, args.notes),
                "backtest": lambda: c.backtest(run, t),
                "top": lambda: c.top(run, t, args.field),
                "tune": lambda: c.tune(run, t, args.field, args.exclude, args.rationale, args.tradeoff),
                "fix-query": lambda: c.fix_query(run, t, args.condition, args.reason),
                "explore": lambda: c.explore(run, t, args.query, args.purpose),
                "findings": lambda: c.findings(run, t, args.level, args.rationale, args.evasion, args.notes),
                "recommend": lambda: c.recommend_cmd(run),
                "facts": lambda: c.facts(run),
                "card": lambda: c.card(run, args.narrative or str(run.dir / "narrative.json"), args.out, args.model),
            }[args.cmd]()
    except (c.Failed, *c.STEP_ERRORS, FileNotFoundError) as e:
        print(json.dumps({"error": str(e).strip("'\"")}))
        return 1
    print(c.render(out))
    return 0


STEP_COMMANDS = {"start", "status", "show", "schema", "population", "sources", "logsource", "sample", "map",
                 "translator-done", "backtest", "top", "tune", "fix-query", "explore", "findings",
                 "recommend", "facts", "card"}


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    if args.cmd is None:
        ap.print_help()
        print("\nNew here? `draft init` (connect your SIEM/EDR), `draft install`, then in Claude Code:\n"
              "  /draft <rule name, path or GitHub URL>")
        return 0
    if args.cmd == "init":
        from .init import Init
        try:
            Init().run()
        except (KeyboardInterrupt, EOFError):
            print("\ncancelled; nothing written", file=sys.stderr)
            return 1
        return 0
    if args.cmd == "install":
        from .install import build_plugin, install
        if args.plugin_dir:
            print("\n".join(str(p) for p in build_plugin(args.plugin_dir)))
            return 0
        return install(global_=not args.project, dest=args.dest)
    if args.cmd == "hook":
        from .hooks import main as hook_main
        return hook_main([args.name])
    if args.cmd == "config":
        from . import home
        if args.profile:
            if not Path(args.profile).expanduser().exists():
                print(f"error: {args.profile} not found", file=sys.stderr)
                return 1
            home.save_config(profile=str(Path(args.profile).expanduser().resolve()))
        print(json.dumps({"home": str(home.home()), **home.load_config()}, indent=1))
        return 0
    if args.cmd in STEP_COMMANDS:
        return _step(args)

    from .config import load_profile
    from .find import RuleNotFound, find_rule
    from .home import NoProfile, default_profile
    try:
        profile = load_profile(default_profile(args.profile))
        rule = find_rule(args.rule)[0] if args.cmd == "translate" else None
    except (NoProfile, RuleNotFound) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    if args.cmd == "translate":
        from .platforms import platform_for
        from .translate import translate
        y = rule.read_text()
        print(f"rule: {rule}")
        for t in profile.targets:
            pl = platform_for(t)
            x = translate(y, pl, schema_lookup=pl.static_schema)
            print(f"== {t.name} ({t.platform}) ==")
            if not x.supported:
                print(f"  unsupported: {x.unsupported_reason}")
                continue
            print(f"  source: {x.source.name}  fields: {x.fields}")
            if x.fields_not_in_schema:
                print(f"  not in schema: {x.fields_not_in_schema}")
            print(f"  {x.condition}")
        return 0

    if args.cmd == "probe":
        from .session import TargetRun
        ads = _adapters(profile)
        for t in profile.targets:
            ad = ads[t.name]
            via = {"via": ad.describe()} if hasattr(ad, "describe") else {}
            print(t.name, json.dumps({"mode": f"connected ({t.connection})", **via, **TargetRun(t, ad, "").do_probe()}))
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
