"""draft init                  interactive setup: SIEM/EDR connections, log sources, model
draft probe --profile P      check each connection
draft translate <rule.yml>   pySigma only: no model, no queries
draft assess <rule.yml>      the assessment; writes a card to cards/"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .config import load_profile


def _adapters(profile, only=None):
    from .adapters import make_adapter
    out = {}
    for t in profile.targets:
        if only and t.name not in only:
            continue
        try:
            out[t.name] = make_adapter(t)
        except Exception as e:  # unreachable target is a finding, not a crash
            print(f"warning: {t.name}: {e}", file=sys.stderr)
            from .adapters.base import SiemAdapter

            class Down(SiemAdapter):
                def run(self, q, timeout_s, _e=e):
                    raise RuntimeError(f"not connected: {_e}")
            out[t.name] = Down()
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="draft", description="Detection Readiness Assessment")
    sub = ap.add_subparsers(dest="cmd")

    sub.add_parser("init", help="interactive setup: connect your SIEM/EDR, map log sources, pick a model")

    a = sub.add_parser("assess", help="assess one Sigma rule against every target in the profile")
    a.add_argument("rule")
    a.add_argument("--profile", default="profiles/lab.yaml")
    a.add_argument("--target", action="append", help="only these targets (repeatable)")
    a.add_argument("--model", help="override model as provider:model_id, e.g. anthropic:claude-opus-5-5, openai:gpt-5, "
                        "openrouter:anthropic/claude-opus-5-5, bedrock:<model-id>, ollama:qwen3")
    a.add_argument("--out", default="cards")
    a.add_argument("--as-of", help="end of the time window (ISO-8601), for historical or replayed data")

    tr = sub.add_parser("translate", help="show pySigma translation per target (no model, no queries)")
    tr.add_argument("rule")
    tr.add_argument("--profile", default="profiles/lab.yaml")

    p = sub.add_parser("probe", help="check each target's connection and capability tier")
    p.add_argument("--profile", default="profiles/lab.yaml")

    args = ap.parse_args(argv)
    if args.cmd is None:
        ap.print_help()
        print("\nNew here? Start with `draft init` (connect your SIEM/EDR, map log sources, pick a model),\n"
              "then `draft assess <rule.yml> --profile profiles/<name>.local.yaml`.")
        return 0
    if args.cmd == "init":
        from .init import Init
        try:
            Init().run()
        except (KeyboardInterrupt, EOFError):
            print("\ncancelled; nothing written", file=sys.stderr)
            return 1
        return 0
    profile = load_profile(args.profile)

    if args.cmd == "translate":
        from .platforms import platform_for
        from .translate import translate
        y = Path(args.rule).read_text()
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

    if getattr(args, "as_of", None):
        profile.apply_as_of(args.as_of)
    if args.model:
        try:
            profile.model = profile.model.override(args.model)
        except ValueError as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
    if args.target:
        profile.targets = [t for t in profile.targets if t.name in args.target]

    from .agent import assess
    from .card import render_markdown

    ads = _adapters(profile)
    try:
        card = assess(args.rule, profile, ads)
    except RuntimeError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    finally:
        for ad in ads.values():
            ad.close()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    stem = Path(args.rule).stem
    (out / f"{stem}.json").write_text(card.model_dump_json(indent=2))
    (out / f"{stem}.md").write_text(render_markdown(card))
    d = card.deployment
    head = (f"Deploy on: {', '.join(d.recommended)}" if d.ready else
            f"Not ready. Best fit: {', '.join(d.recommended)}" if d.recommended else "Not deployable anywhere yet")
    print(f"\n{head} — {out / stem}.md")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
