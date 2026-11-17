"""Compile observed evidence into a ready-to-run assumption manifest.

This closes the honesty gap between "scan emits drafts" and "scan derives
assumptions": every emitted probe is concrete, validated by the same schema as
a hand-written manifest, and can be passed straight to `tacit check`.
"""

from __future__ import annotations

import re
from typing import Optional

from .artifacts import Evidence, ScanResult, version_major

_ID_CLEAN = re.compile(r"[^a-z0-9._/-]+")


def _id(prefix: str, value: str) -> str:
    slug = _ID_CLEAN.sub("-", value.lower()).strip("-._/")[:90]
    return f"{prefix}.{slug}" if slug else prefix


def _probe(evidence: Evidence, index: int) -> Optional[dict]:
    path = evidence.source_path
    value = evidence.normalized_value
    base = {"path": path}

    if evidence.extractor == "dockerfile_from":
        target = dict(base)
        if value.get("stage"):
            target["stage"] = value["stage"]
        if isinstance(value.get("reference_index"), int):
            target["reference_index"] = value["reference_index"]
        expect = {"name": value.get("name")}
        if value.get("tag"):
            expect["tag"] = value["tag"]
        return {
            "id": _id("probe.dockerfile", f"{path}.{index}"),
            "type": "image_ref", "target": target, "expect": expect, "weight": 1,
        }

    if evidence.extractor == "github_actions_container_image":
        ref = value.get("name")
        if value.get("tag"):
            ref = f"{value['name']}:{value['tag']}"
        return {
            "id": _id("probe.workflow.image", f"{path}.{index}"),
            "type": "workflow_pin",
            "target": {**base, "kind": "github_actions_container_image"},
            "expect": {"reference": ref}, "weight": 1,
        }

    if evidence.extractor == "github_actions_uses":
        return {
            "id": _id("probe.workflow.action", f"{path}.{index}"),
            "type": "workflow_pin",
            "target": {**base, "kind": "github_actions_uses"},
            "expect": {"reference": value.get("reference")}, "weight": 1,
        }

    if evidence.extractor in ("nvmrc", "python_version", "tool_versions"):
        raw = str(value.get("value", ""))
        major = version_major(raw)
        if not major:
            return None
        return {
            "id": _id("probe.version", f"{path}.{index}"),
            "type": "version_pin", "target": dict(base),
            "expect": {"major": int(major)}, "weight": 1,
        }

    if evidence.extractor == "package_json_engines":
        constraint = str(value.get("constraint", ""))
        major = version_major(constraint)
        if not major:
            return None
        tool = evidence.normalized_fact.rsplit(".", 2)[-2] if evidence.normalized_fact.count(".") >= 2 else "node"
        return {
            "id": _id("probe.engines", f"{path}.{tool}.{index}"),
            "type": "version_pin",
            "target": {**base, "json_path": f"$.engines.{tool}"},
            "expect": {"major": int(major)}, "weight": 1,
        }

    if evidence.extractor in ("env_example", "github_actions_env"):
        return {
            "id": _id("probe.env", f"{path}.{value.get('key')}.{index}"),
            "type": "env_default", "target": dict(base),
            "expect": {"key": value.get("key"), "value": value.get("value")},
            "weight": 1,
        }

    if evidence.extractor == "json_flag_default":
        return {
            "id": _id("probe.flag", f"{path}.{value.get('key')}.{index}"),
            "type": "flag_default", "target": dict(base),
            "expect": {"key": value.get("key"), "value": value.get("enabled")},
            "weight": 1,
        }

    if (evidence.extractor in ("package_lock", "cargo_lock", "poetry_lock",
                               "requirements", "pipfile_lock")
            and evidence.normalized_fact == "dependency.package.version"):
        return {
            "id": _id("probe.lock", f"{path}.{value.get('package')}.{index}"),
            "type": "lockfile_version", "target": dict(base),
            "expect": {
                "ecosystem": value.get("ecosystem"),
                "package": value.get("package"),
                "version": value.get("version"),
            },
            "weight": 1,
        }
    return None


def build_manifest(scan: ScanResult) -> dict:
    """Return a schema-valid manifest derived only from observed evidence."""
    by_fact: dict[str, list[Evidence]] = {}
    for item in scan.evidence:
        by_fact.setdefault(item.normalized_fact, []).append(item)

    assumptions = []
    all_ids: set[str] = set()
    assumption_ids: set[str] = set()

    def unique(value: str) -> str:
        candidate = value
        counter = 2
        while candidate in all_ids:
            candidate = f"{value}.{counter}"
            counter += 1
        all_ids.add(candidate)
        return candidate

    for fact in sorted(by_fact):
        items = by_fact[fact]
        probes = []
        for index, item in enumerate(items):
            candidate = _probe(item, index)
            if candidate is None:
                continue
            candidate["id"] = unique(candidate["id"])
            probes.append(candidate)
        if not probes:
            continue

        aid = _id("derived", fact)
        while aid in assumption_ids:
            aid = f"{aid}.{len(assumption_ids) + 2}"
        assumption_ids.add(aid)
        assumptions.append({
            "id": aid,
            "title": f"Derived: {fact}",
            "description": (
                f"Automatically derived from {len(items)} observed artifact location(s) "
                f"by `tacit scan`. Every probe below is concrete and runnable."
            ),
            "category": "runtime" if fact.startswith("runtime.") else "configuration",
            "severity": "medium",
            "required": True,
            "conflict_policy": "warn",
            "evidence_min_count": 1,
            "probes": probes,
        })

    # One dedicated agreement assumption per shared fact. This is the
    # irreducible capability: conflicts are discovered automatically rather
    # than requiring a human to remember to declare an agreement probe, and
    # the same disagreement is not duplicated across every source group.
    shared_facts = sorted({key for item in scan.evidence for key in item.comparable
                           if key.startswith("runtime.")})
    for comparable_fact in shared_facts:
        sources = [item for item in scan.evidence if comparable_fact in item.comparable]
        if len(sources) < 2:
            continue
        aid = _id("derived.agreement", comparable_fact)
        while aid in assumption_ids:
            aid = f"{aid}.{len(assumption_ids) + 2}"
        assumption_ids.add(aid)
        assumptions.append({
            "id": aid,
            "title": f"Agreement: {comparable_fact}",
            "description": (
                f"Automatically generated because {len(sources)} artifacts assert "
                f"{comparable_fact}. A live disagreement blocks CI by default."
            ),
            "category": "runtime",
            "severity": "high",
            "required": True,
            "conflict_policy": "block",
            "evidence_min_count": 1,
            "probes": [{
                "id": unique(_id("probe.agreement", comparable_fact)),
                "type": "cross_source_agreement",
                "target": {"fact": comparable_fact},
                "expect": {"mode": "exact_major"},
                "weight": 1,
            }],
        })

    if not assumptions:
        # A manifest must be non-empty to be schema-valid. Emit one honest
        # observation probe rather than pretending a derivation happened.
        first = scan.evidence[0] if scan.evidence else None
        target = {"path": first.source_path} if first else {"path": "README.md"}
        assumptions.append({
            "id": "derived.no.artifacts",
            "title": "No supported artifacts found",
            "description": "scan found no high-confidence facts; this probe is a placeholder.",
            "category": "other", "severity": "info", "required": False,
            "conflict_policy": "ignore",
            "probes": [{
                "id": unique("probe.placeholder.file"),
                "type": "file_contains", "target": target,
                "expect": {"pattern": "^$"}, "weight": 1,
            }],
        })

    return {
        "$schema": "https://tacit.example/schemas/assumption-manifest/v1.json",
        "schema_version": 1,
        "defaults": {
            "severity": "medium", "required": True,
            "conflict_policy": "warn", "evidence_min_count": 1,
        },
        "assumptions": assumptions,
    }
