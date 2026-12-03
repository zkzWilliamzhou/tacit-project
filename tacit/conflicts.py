"""Automatic conflict detection.

This is the capability a policy linter cannot reproduce: Tacit groups evidence
by normalized fact across heterogeneous artifacts and reports when the same
fact is asserted differently in different places, with file:line lineage for
every assertion.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from .artifacts import ScanResult, version_major
from .manifest import Manifest
from .redact import redact_text


@dataclass
class Conflict:
    conflict_id: str
    fact: str
    status: str = "live"
    policy: str = "observe"
    assumption_id: str = ""
    sources: list[dict] = field(default_factory=list)
    values: dict = field(default_factory=dict)
    message: str = ""

    def to_dict(self) -> dict:
        return {
            "conflict_id": self.conflict_id,
            "fact": self.fact,
            "status": self.status,
            "policy": self.policy,
            "assumption_id": self.assumption_id,
            "sources": list(self.sources),
            "values": dict(self.values),
            "message": self.message,
        }


def _policy_for_fact(manifest: Manifest, fact: str) -> tuple[str, str]:
    for assumption in manifest.assumptions:
        for probe in assumption.probes:
            if probe.type == "cross_source_agreement" and probe.target.get("fact") == fact:
                return assumption.conflict_policy, assumption.id
    return "observe", ""


def detect_conflicts(scan: ScanResult, manifest: Manifest) -> list[Conflict]:
    facts = sorted({key for item in scan.evidence for key in item.comparable})
    conflicts: list[Conflict] = []
    for fact in facts:
        items = [e for e in scan.evidence if fact in e.comparable]
        if len(items) < 2:
            continue
        values: dict = {}
        for item in items:
            raw_value = str(item.comparable[fact])
            # version-shaped facts are compared at major granularity when the
            # value itself carries a suffix (e.g. "22-alpine" vs "20").
            value = version_major(raw_value) or raw_value if _version_shaped(raw_value) else raw_value
            values[f"{item.source_path}:{item.line}"] = value
        if len(set(values.values())) < 2:
            continue
        fingerprint = "|".join(
            [fact] + [f"{k}={values[k]}" for k in sorted(values)]
        )
        cid = "cf_" + hashlib.sha256(fingerprint.encode("utf-8", "surrogateescape")).hexdigest()[:16]
        policy, assumption_id = _policy_for_fact(manifest, fact)
        sources = []
        for item in sorted(items, key=lambda e: (e.source_path, e.line, e.extractor)):
            clean, _ = redact_text(item.raw)
            sources.append({
                "source_path": item.source_path,
                "line": item.line,
                "raw": clean,
                "extractor": item.extractor,
                "value": values[f"{item.source_path}:{item.line}"],
            })
        message = f"{len(items)} sources disagree on {fact}: " + ", ".join(
            f"{s['source_path']}:{s['line']}={s['value']}" for s in sources
        )
        conflicts.append(
            Conflict(
                conflict_id=cid, fact=fact, status="live", policy=policy,
                assumption_id=assumption_id, sources=sources,
                values=dict(sorted(values.items())), message=message,
            )
        )
    return sorted(conflicts, key=lambda c: (c.fact, c.conflict_id))


def _version_shaped(value: str) -> bool:
    return bool(value) and any(ch.isdigit() for ch in value) and (
        value[0].isdigit() or value[0] in "vV>=^~"
    )


def resolved_ids(previous_state: dict, current_conflicts: list[Conflict]) -> list[str]:
    live = {c.conflict_id for c in current_conflicts}
    prior = set(previous_state.get("conflicts_live", []))
    return sorted(prior - live)
