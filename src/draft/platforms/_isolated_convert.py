"""Runs inside a converter's own environment (see isolated.py). Standalone: imports only pySigma.

stdin:  {"backend": "module:Class", "pipelines": ["module:function" | registry name], "stages": [[name, {a: b}, prio]],
         "rule": "<sigma yaml>"}
stdout: {"queries": [...], "logsource": [product, category, service], "detections": {name: [[fields], is_alt]}}
        or {"error": "..."} when pySigma rejects the rule.
"""

import importlib
import json
import sys


def resolve(spec):
    mod, _, attr = spec.partition(":")
    return getattr(importlib.import_module(mod), attr)


def fields(det, SigmaDetection):
    out = []
    for i in det.detection_items:
        out += fields(i, SigmaDetection) if isinstance(i, SigmaDetection) else ([i.field] if i.field else [])
    return out


def main():
    req = json.loads(sys.stdin.read())
    from sigma.collection import SigmaCollection
    from sigma.exceptions import SigmaError
    from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
    from sigma.processing.transformations import FieldMappingTransformation
    from sigma.rule import SigmaDetection

    pipe = ProcessingPipeline()
    for p in req["pipelines"]:
        if ":" in p:
            pipe = pipe + resolve(p)()
        else:
            from sigma.plugins import InstalledSigmaPlugins
            pipe = pipe + InstalledSigmaPlugins.autodiscover().pipelines[p]()
    for name, mapping, prio in req["stages"]:
        pipe = pipe + ProcessingPipeline(name=name, priority=prio, items=[
            ProcessingItem(identifier=name, transformation=FieldMappingTransformation(dict(mapping)))])
    try:
        rule = SigmaCollection.from_yaml(req["rule"]).rules[0]
        queries = resolve(req["backend"])(pipe).convert_rule(rule)
    except (SigmaError, ValueError) as e:
        print(json.dumps({"error": str(e).split("\n")[0][:400]}))
        return
    dets = {}
    for name, det in rule.detection.detections.items():
        alt = len(det.detection_items) > 1 and all(isinstance(i, SigmaDetection) for i in det.detection_items)
        dets[name] = [list(dict.fromkeys(fields(det, SigmaDetection))), alt]
    ls = rule.logsource
    print(json.dumps({"queries": [str(q) for q in queries], "logsource": [ls.product, ls.category, ls.service],
                      "detections": dets}))


if __name__ == "__main__":
    main()
