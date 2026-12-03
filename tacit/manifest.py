"""The assumption manifest is data, never code.

Validation is deliberately strict: executable-looking keys are rejected, all
probe types come from a closed set, and every path a probe names is validated
by the one path validator before any filesystem effect.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional

from .artifacts import load_json_strict
from .errors import SchemaError
from .io_safe import read_external_text
from .limits import LimitPolicy
from .paths import LogicalPath

PROBE_TYPES = frozenset(
    {
        "file_contains",
        "json_path_equals",
        "regex_match",
        "version_pin",
        "image_ref",
        "env_default",
        "cross_source_agreement",
        "runtime_toolchain",
        "lockfile_version",
        "workflow_pin",
        "flag_default",
    }
)

_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._/-]{0,127}$")
_FORBIDDEN_KEYS = frozenset(
    {"command", "script", "shell", "exec", "eval", "code", "url", "uri", "fetch",
     "import", "module", "plugin", "env_expansion", "subprocess", "lambda"}
)
_ALLOWED_TOP = {"$schema", "schema_version", "defaults", "assumptions"}
_ALLOWED_DEFAULTS = {"severity", "owner", "required", "conflict_policy", "evidence_min_count"}
_ALLOWED_ASSUMPTION = {
    "id", "title", "description", "category", "severity", "owner", "required",
    "conflict_policy", "evidence_min_count", "probes", "derived_assumptions",
    "suppressed", "suppress_reason", "expires_at",
}
_RFC3339 = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$")
_ALLOWED_PROBE = {"id", "type", "target", "expect", "weight"}
_SEVERITIES = frozenset({"info", "low", "medium", "high", "critical"})
_POLICIES = frozenset({"block", "warn", "ignore"})
_CATEGORIES = frozenset({"runtime", "dependency", "configuration", "environment", "security", "other"})


@dataclass
class Probe:
    id: str
    type: str
    target: dict
    expect: dict
    weight: int = 1

    def path(self) -> Optional[str]:
        return self.target.get("path")


@dataclass
class Assumption:
    id: str
    title: str
    description: str
    category: str
    severity: str
    owner: str
    required: bool
    conflict_policy: str
    evidence_min_count: int
    probes: list[Probe]
    derived_assumptions: list = field(default_factory=list)
    suppressed: bool = False
    suppress_reason: str = ""
    expires_at: str = ""


@dataclass
class Manifest:
    schema_version: int
    assumptions: list[Assumption]
    defaults: dict
    raw: dict

    def probe_targets(self) -> list[str]:
        paths = []
        for assumption in self.assumptions:
            for probe in assumption.probes:
                path = probe.path()
                if path and path not in paths:
                    paths.append(path)
        return paths

    def facts(self) -> list[str]:
        facts = []
        for assumption in self.assumptions:
            for probe in assumption.probes:
                if probe.type == "cross_source_agreement":
                    fact = probe.target.get("fact")
                    if fact and fact not in facts:
                        facts.append(fact)
        return facts


def _check_forbidden(node: object, trail: str = "$") -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            if isinstance(key, str) and key.lower() in _FORBIDDEN_KEYS:
                raise SchemaError("manifest contains an executable-looking key", detail=f"{trail}.{key}")
            _check_forbidden(value, f"{trail}.{key}")
    elif isinstance(node, list):
        for index, value in enumerate(node):
            _check_forbidden(value, f"{trail}[{index}]")


def validate_manifest(raw: object, policy: LimitPolicy, *, strict: bool = False) -> Manifest:
    if not isinstance(raw, dict):
        raise SchemaError("manifest must be a JSON object")
    _check_forbidden(raw)
    unknown = set(raw) - _ALLOWED_TOP
    if unknown and strict:
        raise SchemaError("unknown top-level key in strict mode", detail=",".join(sorted(unknown)))
    version = raw.get("schema_version")
    if version != 1:
        raise SchemaError("unsupported schema_version", detail=str(version))
    defaults = raw.get("defaults", {})
    if not isinstance(defaults, dict):
        raise SchemaError("defaults must be an object")
    if set(defaults) - _ALLOWED_DEFAULTS:
        raise SchemaError("unknown key in defaults", detail=",".join(sorted(set(defaults) - _ALLOWED_DEFAULTS)))
    entries = raw.get("assumptions")
    if not isinstance(entries, list) or not entries:
        raise SchemaError("assumptions must be a non-empty array")

    assumptions: list[Assumption] = []
    probe_ids: set[str] = set()
    assumption_ids: set[str] = set()
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise SchemaError("assumption must be an object", detail=f"index={index}")
        unknown_fields = set(entry) - _ALLOWED_ASSUMPTION
        if unknown_fields and strict:
            raise SchemaError("unknown assumption field", detail=",".join(sorted(unknown_fields)))
        merged = {**defaults, **entry}
        aid = merged.get("id")
        if not isinstance(aid, str) or not _ID_RE.match(aid):
            raise SchemaError("invalid assumption id", detail=str(aid))
        if aid in assumption_ids:
            raise SchemaError("duplicate assumption id", detail=aid)
        assumption_ids.add(aid)
        for key in ("title", "description"):
            if not isinstance(merged.get(key), str) or not merged.get(key):
                raise SchemaError(f"assumption.{key} must be a non-empty string", detail=aid)
        category = merged.get("category", "other")
        severity = merged.get("severity", "medium")
        conflict_policy = merged.get("conflict_policy", "warn")
        if category not in _CATEGORIES:
            raise SchemaError("invalid category", detail=str(category))
        if severity not in _SEVERITIES:
            raise SchemaError("invalid severity", detail=str(severity))
        if conflict_policy not in _POLICIES:
            raise SchemaError("invalid conflict_policy", detail=str(conflict_policy))
        required = merged.get("required", True)
        if not isinstance(required, bool):
            raise SchemaError("required must be a boolean", detail=aid)
        min_count = merged.get("evidence_min_count", 1)
        if not isinstance(min_count, int) or isinstance(min_count, bool) or min_count < 1:
            raise SchemaError("evidence_min_count must be a positive integer", detail=aid)
        probes_raw = entry.get("probes")
        if not isinstance(probes_raw, list) or not probes_raw:
            raise SchemaError("probes must be a non-empty array", detail=aid)
        probes: list[Probe] = []
        for pindex, probe_raw in enumerate(probes_raw):
            if not isinstance(probe_raw, dict):
                raise SchemaError("probe must be an object", detail=f"{aid}[{pindex}]")
            unknown_probe = set(probe_raw) - _ALLOWED_PROBE
            if unknown_probe and strict:
                raise SchemaError("unknown probe field", detail=",".join(sorted(unknown_probe)))
            pid = probe_raw.get("id")
            if not isinstance(pid, str) or not _ID_RE.match(pid):
                raise SchemaError("invalid probe id", detail=str(pid))
            if pid in probe_ids:
                raise SchemaError("duplicate probe id", detail=pid)
            probe_ids.add(pid)
            ptype = probe_raw.get("type")
            if ptype not in PROBE_TYPES:
                raise SchemaError("unknown or unimplemented probe type", detail=str(ptype))
            target = probe_raw.get("target")
            expect = probe_raw.get("expect")
            if not isinstance(target, dict) or not isinstance(expect, dict):
                raise SchemaError("probe.target and probe.expect must be objects", detail=pid)
            weight = probe_raw.get("weight", 1)
            if weight != 1:
                raise SchemaError("probe.weight must be 1 in v0.1", detail=pid)
            path = target.get("path")
            if ptype != "cross_source_agreement":
                if not isinstance(path, str):
                    raise SchemaError("probe.target.path is required", detail=pid)
                try:
                    LogicalPath.parse(path, policy)
                except Exception as exc:
                    raise SchemaError("probe.target.path failed containment validation", detail=str(exc)) from exc
            probes.append(Probe(id=pid, type=ptype, target=dict(target), expect=dict(expect), weight=1))
        derived = entry.get("derived_assumptions", [])
        if derived:
            raise SchemaError("derived_assumptions must be empty in v0.1", detail=aid)
        suppressed = merged.get("suppressed", False)
        suppress_reason = merged.get("suppress_reason", "")
        expires_at = merged.get("expires_at", "")
        if not isinstance(suppressed, bool):
            raise SchemaError("suppressed must be a boolean", detail=aid)
        if not isinstance(suppress_reason, str):
            raise SchemaError("suppress_reason must be a string", detail=aid)
        if expires_at and (not isinstance(expires_at, str) or not _RFC3339.match(expires_at)):
            raise SchemaError("expires_at must be an RFC 3339 timestamp", detail=aid)
        if suppressed and not suppress_reason:
            raise SchemaError("a suppressed assumption must give suppress_reason", detail=aid)
        assumptions.append(
            Assumption(
                id=aid,
                title=merged["title"],
                description=merged["description"],
                category=category,
                severity=severity,
                owner=str(merged.get("owner", "")),
                required=required,
                conflict_policy=conflict_policy,
                evidence_min_count=min_count,
                probes=probes,
                derived_assumptions=[],
                suppressed=suppressed,
                suppress_reason=suppress_reason,
                expires_at=expires_at,
            )
        )
    return Manifest(schema_version=1, assumptions=assumptions, defaults=dict(defaults), raw=raw)


def read_manifest(path: str, policy: LimitPolicy, *, strict: bool = False) -> Manifest:
    text = read_external_text(path, policy, label="assumptions manifest")
    raw = load_json_strict(text, path, policy)
    return validate_manifest(raw, policy, strict=strict)


ASSUMPTION_SCHEMA = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "https://tacit.example/schemas/assumption-manifest/v1.json",
    "title": "tacit assumption manifest v1",
    "type": "object",
    "required": ["schema_version", "assumptions"],
    "properties": {
        "schema_version": {"const": 1},
        "defaults": {"type": "object"},
        "assumptions": {
            "type": "array",
            "minItems": 1,
            "items": {
                "type": "object",
                "required": ["id", "title", "description", "probes"],
                "properties": {
                    "id": {"type": "string", "pattern": "^[a-z0-9][a-z0-9._/-]{0,127}$"},
                    "severity": {"enum": sorted(_SEVERITIES)},
                    "conflict_policy": {"enum": sorted(_POLICIES)},
                    "required": {"type": "boolean"},
                    "evidence_min_count": {"type": "integer", "minimum": 1},
                    "probes": {
                        "type": "array",
                        "minItems": 1,
                        "items": {
                            "type": "object",
                            "required": ["id", "type", "target", "expect"],
                            "properties": {
                                "type": {"enum": sorted(PROBE_TYPES)},
                                "weight": {"const": 1},
                            },
                        },
                    },
                },
            },
        },
    },
}
