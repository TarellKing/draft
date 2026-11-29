"""Programmatic translation of a Sigma rule to one target, with a full record of what changed.

Order of field mapping, all applied BY pySigma (never by editing query text):
  1. the platform's published pipelines (e.g. Elastic `ecs_windows`, Kusto `microsoft_xdr`)
  2. field mappings a human approved in the profile (`field_mappings:`)
  3. field mappings the translator agent proposed this run (validated against the schema)
"""

from __future__ import annotations

from dataclasses import dataclass, field

from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaError
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import FieldMappingTransformation
from sigma.rule import SigmaDetection, SigmaRule

from .platforms import Platform, Source


@dataclass
class FieldGroup:
    selection: str
    mode: str  # "all": every field required; "any": alternatives, one is enough
    fields: list[str]


@dataclass
class Mapping:
    source: str
    target: str
    origin: str      # "profile" (human-approved) | "translator" (proposed this run)
    reason: str = ""
    side_effect: str = ""


@dataclass
class Translation:
    target: str
    platform: str
    backend: str
    pipelines: list[str]
    supported: bool
    unsupported_reason: str | None = None
    product: str | None = None
    source: Source | None = None
    baseline_condition: str | None = None   # platform pipelines only
    condition: str | None = None            # after all mappings
    fields: list[str] = field(default_factory=list)
    field_groups: list[FieldGroup] = field(default_factory=list)
    mappings: list[Mapping] = field(default_factory=list)
    schema: list[str] | None = None
    fields_not_in_schema: list[str] = field(default_factory=list)

    @property
    def absent_fields(self) -> list[str]:
        """Fields the query uses that this target doesn't have. As-is, the query would fail here."""
        return list(self.fields_not_in_schema) if self.schema is not None else []

    @property
    def unapproved(self) -> list[Mapping]:
        return [m for m in self.mappings if m.origin == "translator"]


def _mapping_stage(name: str, mapping: dict[str, str], priority: int) -> ProcessingPipeline:
    return ProcessingPipeline(name=name, priority=priority, items=[
        ProcessingItem(identifier=name, transformation=FieldMappingTransformation(dict(mapping)))])


def _fields(det: SigmaDetection) -> list[str]:
    out = []
    for i in det.detection_items:
        out += _fields(i) if isinstance(i, SigmaDetection) else ([i.field] if i.field else [])
    return out


def _groups(rule: SigmaRule) -> tuple[list[str], list[FieldGroup]]:
    fields, groups = [], []
    for name, det in rule.detection.detections.items():
        fs = list(dict.fromkeys(_fields(det)))
        fields += fs
        is_alt = len(det.detection_items) > 1 and all(isinstance(i, SigmaDetection) for i in det.detection_items)
        if fs:
            groups.append(FieldGroup(name, "any" if is_alt and len(fs) > 1 else "all", fs))
    return list(dict.fromkeys(fields)), groups


def _convert(rule_yaml: str, platform: Platform, extra: list[ProcessingPipeline]):
    rule = SigmaCollection.from_yaml(rule_yaml).rules[0]
    pipe = platform.build_pipeline()
    for p in extra:
        pipe = pipe + p
    out = platform.backend(pipe).convert_rule(rule)  # applies mappings to `rule` in place
    if len(out) != 1:
        raise ValueError("rule converted to multiple queries; DRAFT expects one")
    source, cond = platform.split_output(out[0], rule)
    fields, groups = _groups(rule)
    return source, cond, fields, groups


def translate(rule_yaml: str, platform: Platform, proposed: list[Mapping] | None = None,
              schema_lookup=None) -> Translation:
    """`schema_lookup(source) -> list[str] | None` returns the target's real field names."""
    t = platform.t
    try:
        product = SigmaCollection.from_yaml(rule_yaml).rules[0].logsource.product
    except Exception:
        product = None
    tr = Translation(target=t.name, platform=platform.name, backend=platform.backend_package, product=product,
                     pipelines=[f"{n} ({platform.pipelines[n][0]})" for n in platform.pipeline_names()
                                if n in platform.pipelines],
                     supported=True)
    try:
        _, base_cond, _, _ = _convert(rule_yaml, platform, [])
        tr.baseline_condition = base_cond
        stages, maps = [], []
        if t.field_mappings:
            stages.append(_mapping_stage("draft-profile-mappings", t.field_mappings, 100))
            maps += [Mapping(a, b, "profile") for a, b in t.field_mappings.items()]
        if proposed:
            stages.append(_mapping_stage("draft-translator-mappings", {m.source: m.target for m in proposed}, 110))
            maps += proposed
        source, cond, fields, groups = _convert(rule_yaml, platform, stages)
    except (SigmaError, ValueError) as e:
        tr.supported, tr.unsupported_reason = False, str(e).split("\n")[0][:400]
        return tr

    tr.source, tr.condition, tr.fields, tr.field_groups, tr.mappings = source, cond, fields, groups, maps
    if schema_lookup:
        tr.schema = schema_lookup(source)
        if tr.schema is not None:
            have = set(tr.schema)
            tr.fields_not_in_schema = [f for f in fields if f not in have]
    return tr
