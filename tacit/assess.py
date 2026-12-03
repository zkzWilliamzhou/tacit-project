"""Assessment pipeline: scan -> probe -> truth state -> conflict -> history.

Everything here is pure with respect to repository content: no imports, no
shell, no network, no eval. The only mutation is the optional state write.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Optional

from . import VERSION, SCHEMA_VERSION
from .artifacts import scan
from .conflicts import Conflict, detect_conflicts, resolved_ids
from .errors import InputError, InternalError, ParseError
from .limits import LimitPolicy
from .manifest import Manifest, read_manifest
from .paths import Root
from .probes import evaluate
from .state import canonical_json, load_state, make_run_id, now_iso, record_run, save_state

TRUTH_STATES = ("documented", "checked", "verified", "falsified", "unknown")


@dataclass
class Assessment:
    report: dict
    exit_code: int
    payload: dict
    conflicts: list[Conflict] = field(default_factory=list)
    scan_result: object = None
    redactions: int = 0

    @property
    def should_persist(self) -> bool:
        return False


def _state_for(assumption, results: list) -> tuple[str, int]:
    verdicts = [item.result for item in results]
    evidence_count = sum(1 for verdict in verdicts if verdict == "PASS")
    if all(verdict == "UNKNOWN" for verdict in verdicts):
        return "unknown", evidence_count
    if "FAIL" in verdicts:
        return "falsified", evidence_count
    if "UNKNOWN" in verdicts:
        return "checked", evidence_count
    if evidence_count >= assumption.evidence_min_count:
        return "verified", evidence_count
    return "checked", evidence_count


def _diff_snapshots(before: list[dict], after: list[dict]) -> dict:
    before_by_id = {item["probe_id"]: item for item in before}
    after_by_id = {item["probe_id"]: item for item in after}
    changed = []
    for probe_id in sorted(set(before_by_id) | set(after_by_id)):
        old = before_by_id.get(probe_id, {})
        new = after_by_id.get(probe_id, {})
        if old.get("result") != new.get("result") or old.get("raw") != new.get("raw"):
            previous_raw = old.get("raw", "") or ""
            current_raw = new.get("raw", "") or ""
            previous_path = old.get("source_path", "") or ""
            current_path = new.get("source_path", "") or ""
            # A content change is meaningful only when both observations are
            # non-empty and come from the same artifact. An empty previous raw
            # is "evidence appeared", not "the file changed from nothing".
            content_change = bool(previous_raw and current_raw
                                  and previous_raw != current_raw
                                  and previous_path == current_path)
            changed.append({
                "probe_id": probe_id,
                "previous_result": old.get("result"),
                "current_result": new.get("result"),
                "previous_raw": previous_raw,
                "current_raw": current_raw,
                "source_path": current_path or previous_path,
                "previous_source_path": previous_path,
                "content_change": content_change,
                "line": new.get("line") or old.get("line", 0),
            })
    return {"changed_probes": changed}


def _reason_for(assumption_id: str, previous: str, current: str, diff: dict) -> str:
    changed = diff["changed_probes"]
    if not changed:
        return f"{assumption_id} moved from {previous} to {current} without an observed probe change."
    # Prefer a probe whose evidence stayed anchored in the same artifact.
    # Otherwise a cross-source probe that re-anchored to a different file would
    # let us falsely claim "file A changed from X to Y" when X came from B.
    real = [c for c in changed if c.get("content_change")] or changed
    first = real[0]
    location = f"{first['source_path']}:{first['line']}"
    if first.get("content_change"):
        return (
            f"{assumption_id} was {previous} because {first['probe_id']} observed "
            f"{first['previous_raw']!r}; it is {current} because {location} now observes "
            f"{first['current_raw']!r} (probe {first['probe_id']} changed "
            f"{first['previous_result']} -> {first['current_result']})."
        )
    return (
        f"{assumption_id} moved from {previous} to {current}. "
        f"Probe {first['probe_id']} at {location} changed "
        f"{first['previous_result']} -> {first['current_result']}; "
        f"its evidence anchor moved from {first.get('previous_source_path') or 'no artifact'} "
        f"to {first['source_path']}, so no single file text is claimed to have changed."
    )


def _is_expired(expires_at: str, now: str) -> bool:
    """Return True only when a suppression timestamp is strictly in the past."""
    if not expires_at:
        return False
    from datetime import datetime, timezone

    def parse(value: str):
        text = value.replace("Z", "+00:00")
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed

    end, current = parse(expires_at), parse(now)
    if end is None or current is None:
        return True  # an unparseable expiry cannot grant a permanent waiver
    return end <= current


def _run_fingerprint(manifest: dict, store, previous: dict) -> str:
    digest = hashlib.sha256()
    digest.update(canonical_json(manifest))
    digest.update(store.content_fingerprint().encode("ascii"))
    digest.update(str(len(previous.get("runs", []))).encode("ascii"))
    return digest.hexdigest()


def assess(
    *,
    root: Root,
    assumptions_path: str,
    state_path: str,
    policy: LimitPolicy,
    apply_state: bool = False,
    strict_derived: bool = False,
    baseline_path: Optional[str] = None,
    manifest: Optional[Manifest] = None,
) -> Assessment:
    manifest = manifest or read_manifest(assumptions_path, policy, strict=strict_derived)
    previous = load_state(baseline_path or state_path, policy)

    scan_result, store = scan(root, policy, manifest.probe_targets())
    parse_errors = scan_result.parse_errors
    # A malformed file is a hard input error only when a required, active
    # assumption actually depends on it. Optional or suppressed assumptions
    # may legitimately point at files that are absent or not yet valid.
    gating_paths = {
        probe.path()
        for assumption in manifest.assumptions
        if assumption.required and not assumption.suppressed
        for probe in assumption.probes
        if probe.path()
    }
    blocking = [err for err in parse_errors if err["path"] in gating_paths]
    if blocking:
        first = blocking[0]
        raise InputError(
            "a file required by a probe could not be parsed",
            detail=f"{first['path']}: {first['message']}",
        )

    assumption_rows = []
    all_conflicts: list[Conflict] = []
    events = []
    previous_assumptions = previous.get("assumptions", {})

    probe_parse_warnings: list[dict] = []
    for assumption in manifest.assumptions:
        probe_results = []
        for probe in assumption.probes:
            try:
                probe_results.append(evaluate(probe, scan_result, store, policy))
            except ParseError as exc:
                # Hard failures are reserved for files a required, active
                # assumption depends on. For optional probes the same file is
                # simply missing evidence (UNKNOWN).
                if probe.path() in gating_paths:
                    raise
                from .probes import ProbeResult

                probe_results.append(ProbeResult(
                    probe_id=probe.id, type=probe.type, result="UNKNOWN",
                    detail=f"target could not be parsed: {exc.message}",
                    source_path=probe.path() or "", line=0,
                ))
                probe_parse_warnings.append({
                    "category": exc.category, "path": probe.path() or "",
                    "message": f"probe {probe.id}: {exc.message}",
                })
        state_value, evidence_count = _state_for(assumption, probe_results)
        snapshots = [item.snapshot() for item in probe_results]
        evidence = []
        for item in probe_results:
            for ev in item.evidence:
                evidence.append(ev.to_dict())
        # de-duplicate evidence while preserving deterministic order
        seen = set()
        unique_evidence = []
        for item in evidence:
            key = (item["source_path"], item["line"], item["raw"], item["extractor"])
            if key not in seen:
                seen.add(key)
                unique_evidence.append(item)
        unique_evidence.sort(key=lambda x: (x["source_path"], x["line"], x["extractor"], x["raw"]))

        prior = previous_assumptions.get(assumption.id, {})
        previous_state = prior.get("state")
        diff = _diff_snapshots(prior.get("evidence", []), snapshots)
        event = None
        if previous_state is None:
            event = {
                "assumption_id": assumption.id,
                "previous_state": None,
                "new_state": state_value,
                "run_id": "",
                "started_at": now_iso(),
                "finished_at": now_iso(),
                "evidence_before": [],
                "evidence_after": snapshots,
                "changed_probes": [],
                "reason": f"first observation of {assumption.id}: {state_value}",
                "kind": "first_observation",
            }
        elif previous_state != state_value:
            event = {
                "assumption_id": assumption.id,
                "previous_state": previous_state,
                "new_state": state_value,
                "run_id": "",
                "started_at": now_iso(),
                "finished_at": now_iso(),
                "evidence_before": prior.get("evidence", []),
                "evidence_after": snapshots,
                "changed_probes": diff["changed_probes"],
                "reason": _reason_for(assumption.id, previous_state, state_value, diff),
                "kind": "falsification" if state_value == "falsified" else "transition",
            }
        if event is not None:
            events.append(event)

        expired = _is_expired(assumption.expires_at, now_iso())
        active = not (assumption.suppressed and not expired)
        row = {
            "id": assumption.id,
            "title": assumption.title,
            "description": assumption.description,
            "category": assumption.category,
            "state": state_value,
            "severity": assumption.severity,
            "owner": assumption.owner,
            "required": assumption.required,
            "active": active,
            "suppressed": assumption.suppressed and not expired,
            "suppress_reason": assumption.suppress_reason,
            "expires_at": assumption.expires_at,
            "conflict_policy": assumption.conflict_policy,
            "evidence_min_count": assumption.evidence_min_count,
            "evidence_count": evidence_count,
            "probes": [item.to_dict() for item in probe_results],
            "evidence": unique_evidence,
            "evidence_snapshot": snapshots,
            "conflict_ids": [],
            "falsification_diff": None,
        }
        if event and event["kind"] == "falsification":
            row["falsification_diff"] = {
                "previous_state": event["previous_state"],
                "new_state": event["new_state"],
                "previous_evidence": event["evidence_before"],
                "current_evidence": event["evidence_after"],
                "changed_probes": event["changed_probes"],
                "reason": event["reason"],
            }
        assumption_rows.append(row)

    all_conflicts = detect_conflicts(scan_result, manifest)
    # A live suppression is a deliberate, auditable waiver: it downgrades the
    # conflict's gate policy but keeps the conflict visible in the report.
    suppressed_ids = {row["id"] for row in assumption_rows if row["suppressed"]}
    for conflict in all_conflicts:
        if conflict.assumption_id in suppressed_ids:
            conflict.policy = "ignore"
    conflict_by_assumption: dict[str, list[str]] = {}
    for conflict in all_conflicts:
        if conflict.assumption_id:
            conflict_by_assumption.setdefault(conflict.assumption_id, []).append(conflict.conflict_id)
    for row in assumption_rows:
        row["conflict_ids"] = conflict_by_assumption.get(row["id"], [])

    summary = {state: 0 for state in TRUTH_STATES}
    for row in assumption_rows:
        summary[row["state"]] += 1
    summary.update({
        "assumptions": len(assumption_rows),
        "probes": sum(len(row["probes"]) for row in assumption_rows),
        "conflicts_live": len(all_conflicts),
        "conflicts_resolved": len(resolved_ids(previous, all_conflicts)),
        "parse_errors": len(parse_errors) + len(probe_parse_warnings),
        "files_scanned": scan_result.files_scanned,
    })

    # `ignore` is an explicit policy, and a suppressed assumption cannot gate
    # CI. strict-derived promotes warn to block but never overrides ignore.
    blocking_conflict = any(
        c.policy == "block" or (strict_derived and c.policy == "warn")
        for c in all_conflicts
        if c.policy != "ignore"
    )
    failing_assumption = any(
        row["required"] and row["active"] and row["state"] in ("falsified", "unknown")
        for row in assumption_rows
    )
    exit_code = 1 if (blocking_conflict or failing_assumption) else 0

    fingerprint = _run_fingerprint(manifest.raw, store, previous)
    run_id = make_run_id(fingerprint, len(previous.get("runs", [])))
    stamp = now_iso()
    for event in events:
        event["run_id"] = run_id
        event["started_at"] = stamp
        event["finished_at"] = stamp

    run = {
        "run_id": run_id,
        "started_at": stamp,
        "finished_at": stamp,
        "repository": root.display(),
        "commit": None,
        "exit_code": exit_code,
        "content_fingerprint": fingerprint,
        "summary": dict(summary),
    }

    report = {
        "tacit": VERSION,
        "schema_version": SCHEMA_VERSION,
        "run": run,
        "summary": summary,
        "assumptions": [
            {k: v for k, v in row.items() if k != "evidence_snapshot"}
            for row in assumption_rows
        ],
        "conflicts": [c.to_dict() for c in all_conflicts],
        "history_events": events,
        "warnings": [
            {"category": err["category"], "path": err["path"], "message": err["message"]}
            for err in parse_errors
        ] + probe_parse_warnings,
        "unsupported": scan_result.unsupported,
        "missing": scan_result.missing,
        "limits": policy.as_dict(),
        "redactions": policy.redaction_count,
        "sanitization": {
            "redacted_values": policy.redaction_count,
            "marker": "REDACTED",
            "policy": "high-confidence secret signatures are replaced with stable tokens; values never enter reports or state",
        },
    }

    payload = record_run(
        previous, run, assumption_rows,
        [c.conflict_id for c in all_conflicts], events,
    )
    if apply_state:
        try:
            save_state(state_path, payload)
        except OSError as exc:
            raise InternalError("could not persist state", detail=str(exc)) from exc

    return Assessment(
        report=report, exit_code=exit_code, payload=payload,
        conflicts=all_conflicts, scan_result=scan_result,
        redactions=policy.redaction_count,
    )
