"""Append-only truth-state history with a tamper-evident envelope.

The state file is the only mutable artifact. It is written atomically with mode
0600, canonical JSON, and a SHA-256 checksum. A corrupt state file produces
exit 3 and never a fabricated run.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from datetime import datetime, timezone
from typing import Optional

from . import VERSION
from .errors import StateCorruptError
from .io_safe import read_external_bytes, write_file_atomic
from .limits import LimitPolicy, MAX_EVENTS_PER_ASSUMPTION, MAX_RUNS_IN_STATE

_RFC3339 = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$")


def canonical_json(value: object) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("utf-8")


def now_iso() -> str:
    """Deterministic clock. Real time is opt-in via env, never implicit."""
    explicit = os.environ.get("TACIT_NOW")
    if explicit:
        if not _RFC3339.match(explicit):
            from .errors import UsageError

            raise UsageError("TACIT_NOW must be RFC 3339", detail=explicit)
        return explicit
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    if epoch and epoch.isdigit():
        return datetime.fromtimestamp(int(epoch), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return "1970-01-01T00:00:00Z"


def make_run_id(fingerprint: str, run_count: int) -> str:
    digest = hashlib.sha256(
        f"{fingerprint}|{run_count}".encode("utf-8", "surrogateescape")
    ).hexdigest()[:24]
    return "run_" + digest


def empty_state() -> dict:
    return {
        "schema_version": 1,
        "created_at": now_iso(),
        "updated_at": now_iso(),
        "runs": [],
        "assumptions": {},
        "conflicts_live": [],
        "events": [],
    }


def _reject_constant(value: str):
    raise StateCorruptError("state contains a non-finite number", detail=value)


def _reject_duplicates(pairs):
    seen = set()
    for key, _ in pairs:
        if key in seen:
            raise StateCorruptError("state contains a duplicate key", detail=key)
        seen.add(key)
    return dict(pairs)


def load_state(path: str, policy: LimitPolicy) -> dict:
    if not os.path.exists(path):
        return empty_state()
    data = read_external_bytes(path, policy, label="state file")
    if len(data) > policy.max_state_size:
        raise StateCorruptError("state file exceeds size limit", detail=str(len(data)))
    try:
        envelope = json.loads(
            data.decode("utf-8"), parse_constant=_reject_constant,
            object_pairs_hook=_reject_duplicates,
        )
    except StateCorruptError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise StateCorruptError("state file is not valid JSON", detail=str(exc)) from exc
    if not isinstance(envelope, dict):
        raise StateCorruptError("state envelope must be an object")
    for key in ("tool", "schema_version", "payload", "checksum", "bytes"):
        if key not in envelope:
            raise StateCorruptError("state envelope is missing a required field", detail=key)
    if envelope["tool"] != "tacit" or envelope["schema_version"] != 1:
        raise StateCorruptError("unsupported state envelope version")
    payload_bytes = canonical_json(envelope["payload"])
    expected = "sha256:" + hashlib.sha256(payload_bytes).hexdigest()
    if envelope["checksum"] != expected or envelope["bytes"] != len(payload_bytes):
        raise StateCorruptError("state checksum mismatch; refusing to trust this file")
    payload = envelope["payload"]
    if not isinstance(payload, dict) or payload.get("schema_version") != 1:
        raise StateCorruptError("unsupported state payload version")
    for key in ("runs", "assumptions", "conflicts_live", "events"):
        if key not in payload:
            raise StateCorruptError("state payload is missing a required field", detail=key)
    return payload


def save_state(path: str, payload: dict) -> None:
    payload_bytes = canonical_json(payload)
    envelope = {
        "tool": "tacit",
        "tool_version": VERSION,
        "schema_version": 1,
        "payload": payload,
        "checksum": "sha256:" + hashlib.sha256(payload_bytes).hexdigest(),
        "bytes": len(payload_bytes),
    }
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, mode=0o700, exist_ok=True)
    try:
        os.chmod(parent, 0o700)
    except OSError:
        pass
    write_file_atomic(path, canonical_json(envelope), mode=0o600)


def record_run(payload: dict, run: dict, results: list[dict], conflicts: list[str],
               events: list[dict]) -> dict:
    """Return a NEW payload. No in-place mutation of the loaded state."""
    next_payload = {
        "schema_version": 1,
        "created_at": payload.get("created_at", now_iso()),
        "updated_at": now_iso(),
        "runs": list(payload.get("runs", [])) + [run],
        "assumptions": {},
        "conflicts_live": sorted(conflicts),
        "events": list(payload.get("events", [])) + list(events),
    }
    next_payload["assumptions"] = {
        item["id"]: {
            "state": item["state"],
            "evidence": item.get("evidence_snapshot", []),
            "run_id": run["run_id"],
        }
        for item in results
    }
    next_payload["runs"] = next_payload["runs"][-MAX_RUNS_IN_STATE:]

    per_assumption: dict[str, int] = {}
    kept_events = []
    for event in reversed(next_payload["events"]):
        aid = event.get("assumption_id", "")
        per_assumption[aid] = per_assumption.get(aid, 0) + 1
        if per_assumption[aid] <= MAX_EVENTS_PER_ASSUMPTION:
            kept_events.append(event)
    next_payload["events"] = list(reversed(kept_events))
    return next_payload


STATE_SCHEMA = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "https://tacit.example/schemas/state/v1.json",
    "title": "tacit state envelope v1",
    "type": "object",
    "required": ["tool", "tool_version", "schema_version", "payload", "checksum", "bytes"],
    "properties": {
        "tool": {"const": "tacit"},
        "schema_version": {"const": 1},
        "checksum": {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"},
        "payload": {
            "type": "object",
            "required": ["schema_version", "runs", "assumptions", "conflicts_live", "events"],
        },
    },
}
