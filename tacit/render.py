"""Output renderers. Every repo-derived string passes through safe_display.

Per-sink encoding: text/terminal, JSON, JUnit XML, SARIF JSON. Encoders are
never shared across sinks, so an escape rule for one cannot silently become
the escape rule for another.
"""

from __future__ import annotations

import hashlib
import json

from . import VERSION
from . import display
from .redact import redact_mapping, safe_display

# Thin aliases keep every call site unchanged while the encoding rules now
# live behind one seam. This is intentional: behavior must not move.
_s = display.text
_xml_text = display.xml_text
_xml_attr = display.xml_attr
_cdata = display.cdata
_uri = display.uri


def render_text(report: dict) -> str:
    run = report["run"]
    summary = report["summary"]
    lines = [
        f"tacit {VERSION} — repository assumption check",
        "",
        "RUN",
        f"  run_id         {_s(run['run_id'])}",
        f"  repository     {_s(run['repository'])}",
        f"  assumptions    {summary['assumptions']}",
        f"  probes         {summary['probes']}",
        f"  started_at     {_s(run['started_at'])}",
        "",
    ]

    conflicts_by_id = {c["conflict_id"]: c for c in report["conflicts"]}
    for assumption in report["assumptions"]:
        evidence_present = len(assumption["evidence"])
        missing = len(report.get("missing", []))
        disagreement = len(assumption["conflict_ids"])
        lines += [
            "RESULT",
            f"  assumption     {_s(assumption['id'])}",
            f"  state          {_s(assumption['state'])}",
            f"  severity       {_s(assumption['severity'])}",
            f"  required       {str(assumption['required']).lower()}",
            f"  evidence       {evidence_present} present, {missing} missing, {disagreement} disagreement",
        ]
        for probe in assumption["probes"]:
            lines.append(
                f"  probe          {_s(probe['probe_id'])}  result={_s(probe['result'])}"
                f"  {_s(probe['source_path'])}:{probe['line']}"
            )
        diff = assumption.get("falsification_diff")
        if diff:
            lines += [
                "FALSIFICATION DIFF",
                f"  assumption      {_s(assumption['id'])}",
                f"  previous_state  {_s(diff['previous_state'])}",
                f"  new_state       {_s(diff['new_state'])}",
                "  previous_evidence",
            ]
            for item in diff["previous_evidence"]:
                lines.append(
                    f"    - {_s(item.get('source_path'))}:{item.get('line', 0)}"
                    f"  {_s(item.get('raw'))}  probe={_s(item.get('probe_id'))}"
                    f"  result={_s(item.get('result'))}"
                )
            lines.append("  current_evidence")
            for item in diff["current_evidence"]:
                lines.append(
                    f"    - {_s(item.get('source_path'))}:{item.get('line', 0)}"
                    f"  {_s(item.get('raw'))}  probe={_s(item.get('probe_id'))}"
                    f"  result={_s(item.get('result'))}"
                )
            lines += ["  change"]
            content_changes = [c for c in diff["changed_probes"] if c.get("content_change")]
            anchor_moves = [c for c in diff["changed_probes"]
                            if not c.get("content_change")
                            and (c.get("previous_raw") != c.get("current_raw")
                                 or c.get("previous_source_path") != c.get("source_path"))]
            for change in content_changes:
                lines.append(
                    f"    {_s(change.get('source_path'))}:{change.get('line', 0)} changed from"
                    f" {_s(change.get('previous_raw'))} to {_s(change.get('current_raw'))}"
                )
            for move in anchor_moves:
                lines.append(
                    f"    {_s(move.get('probe_id'))} evidence anchor moved to"
                    f" {_s(move.get('source_path'))}:{move.get('line', 0)}"
                )
            if not content_changes and not anchor_moves:
                lines.append("    (no artifact text changed; probe verdicts changed)")
            transitions = ", ".join(
                f"{_s(c.get('probe_id'))}:{_s(c.get('previous_result'))}->{_s(c.get('current_result'))}"
                for c in diff["changed_probes"]
            )
            lines += [f"  probe_transitions  {transitions}",
                      "  reason", f"    {_s(diff['reason']).replace(chr(10), ' ')}"]
        lines.append("")

    for conflict in report["conflicts"]:
        lines += [
            "CONFLICT",
            f"  conflict_id    {_s(conflict['conflict_id'])}",
            f"  fact           {_s(conflict['fact'])}",
            f"  status         {_s(conflict['status'])}",
            f"  policy         {_s(conflict['policy'])}",
            f"  sources        {len(conflict['sources'])}",
        ]
        for source in conflict["sources"]:
            lines.append(
                f"    - {_s(source['source_path'])}:{source['line']}"
                f"  {_s(source['value'])}  extractor={_s(source['extractor'])}"
            )
        lines.append("")

    for warning in report.get("warnings", []):
        lines.append(f"WARNING  {_s(warning['category'])}  {_s(warning['path'])}  {_s(warning['message'])}")

    lines += [
        "SUMMARY",
        f"  documented   {summary['documented']}",
        f"  checked      {summary['checked']}",
        f"  verified     {summary['verified']}",
        f"  falsified    {summary['falsified']}",
        f"  unknown      {summary['unknown']}",
        f"  conflicts    {summary['conflicts_live']} live, {summary['conflicts_resolved']} resolved",
        f"  redactions   {report.get('redactions', 0)}",
    ]
    if report.get("redactions", 0):
        lines.append(f"  notice       {report['redactions']} sensitive value(s) were REDACTED")
    lines += [
        "",
        f"exit={report['run']['exit_code']}",
    ]
    return "\n".join(lines) + "\n"


def render_json(report: dict) -> str:
    clean, _ = redact_mapping(report)
    return json.dumps(clean, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + "\n"


def render_junit(report: dict) -> str:
    assumptions = report["assumptions"]
    failures = sum(1 for a in assumptions if a["state"] == "falsified")
    errors = sum(1 for a in assumptions if a["state"] == "unknown" and a["required"])
    parts = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<testsuites name="tacit">',
        f'  <testsuite name="tacit" tests="{len(assumptions)}" failures="{failures}"'
        f' errors="{errors}" skipped="0" time="0">',
        f'    <system-out>{_xml_text("REDACTED sensitive values: " + str(report.get("redactions", 0)))}</system-out>',
    ]
    for assumption in assumptions:
        parts.append(
            f'    <testcase classname={_xml_attr("tacit." + assumption["id"])}'
            f' name={_xml_attr(assumption["id"])} time="0">'
        )
        if assumption["state"] == "falsified":
            conflict_ids = ",".join(assumption["conflict_ids"])
            message = (
                f"assumption={assumption['id']} state=falsified"
                f" conflicts={conflict_ids or 'none'}"
            )
            diff = assumption.get("falsification_diff") or {}
            body = diff.get("reason") or "assumption was falsified"
            parts.append(f'      <failure type="tacit:Falsified" message={_xml_attr(message)}>')
            parts.append(f"        {_cdata(body)}")
            parts.append("      </failure>")
        elif assumption["state"] == "unknown" and assumption["required"]:
            parts.append(
                f'      <error type="tacit:Unknown" message={_xml_attr("assumption=" + assumption["id"] + " state=unknown")}>'
            )
            parts.append(f"        {_cdata('required assumption has no usable evidence')}")
            parts.append("      </error>")
        parts.append("    </testcase>")
    parts += ["  </testsuite>", "</testsuites>", ""]
    return "\n".join(parts)


def _fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "surrogateescape")).hexdigest()[:16]


def render_sarif(report: dict) -> str:
    rules = []
    for assumption in report["assumptions"]:
        rules.append({
            "id": _s(assumption["id"]),
            "shortDescription": {"text": _s(assumption["title"])},
            "fullDescription": {"text": _s(assumption["description"])},
            "defaultConfiguration": {
                "level": "error" if assumption["conflict_policy"] == "block" else "warning"
            },
        })
    results = []
    for assumption in report["assumptions"]:
        if assumption["state"] not in ("falsified", "unknown"):
            continue
        level = "error" if assumption["required"] else "warning"
        diff = assumption.get("falsification_diff") or {}
        message_text = diff.get("reason") or (
            f"assumption {assumption['id']} is {assumption['state']}"
        )
        for conflict_id in assumption["conflict_ids"]:
            message_text += f" conflict={conflict_id}"
        locations = []
        for evidence in assumption["evidence"][:20]:
            locations.append({
                "physicalLocation": {
                    "artifactLocation": {"uri": _uri(evidence["source_path"])},
                    "region": {"startLine": int(evidence["line"])},
                }
            })
        if not locations:
            locations.append({
                "physicalLocation": {
                    "artifactLocation": {"uri": _uri("assumptions.json")},
                    "region": {"startLine": 1},
                }
            })
        results.append({
            "ruleId": _s(assumption["id"]),
            "level": level,
            "kind": "fail" if assumption["state"] == "falsified" else "review",
            "message": {"text": _s(message_text)},
            "partialFingerprints": {
                "assumptionId": _fingerprint(assumption["id"]),
                "stateId": _fingerprint(assumption["id"] + ":" + assumption["state"]),
            },
            "locations": locations,
        })
    sarif = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "tacit",
                    "version": VERSION,
                    "informationUri": "https://tacit.example",
                    "rules": rules,
                }
            },
            "results": results,
            "properties": {
                "redactedValues": int(report.get("redactions", 0)),
                "marker": "REDACTED",
            },
        }],
    }
    clean, _ = redact_mapping(sarif)
    return json.dumps(clean, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + "\n"


def render(report: dict, fmt: str) -> str:
    if fmt == "text":
        return render_text(report)
    if fmt == "json":
        return render_json(report)
    if fmt == "junit":
        return render_junit(report)
    if fmt == "sarif":
        return render_sarif(report)
    from .errors import UsageError

    raise UsageError("unknown output format", detail=fmt)


def render_history(payload: dict, assumption_id: str = "", limit: int = 100,
                   fmt: str = "text") -> str:
    events = list(payload.get("events", []))
    if assumption_id:
        events = [e for e in events if e.get("assumption_id") == assumption_id]
    events = events[-limit:] if limit > 0 else []
    if fmt == "json":
        clean, _ = redact_mapping({"schema_version": 1, "events": events})
        return json.dumps(clean, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + "\n"
    lines = ["tacit truth-state history", ""]
    if not events:
        lines.append("  no events recorded")
    for event in events:
        lines += [
            f"  {_s(event.get('started_at'))}  {_s(event.get('assumption_id'))}",
            f"    {_s(event.get('previous_state'))} -> {_s(event.get('new_state'))}"
            f"  kind={_s(event.get('kind'))}  run={_s(event.get('run_id'))}",
            f"    reason: {_s(event.get('reason')).replace(chr(10), ' ')}",
        ]
    lines.append("")
    return "\n".join(lines)


REPORT_SCHEMA = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": "https://tacit.example/schemas/report/v1.json",
    "title": "tacit report v1",
    "type": "object",
    "required": ["tacit", "schema_version", "run", "summary", "assumptions", "conflicts", "history_events"],
    "properties": {
        "tacit": {"type": "string"},
        "schema_version": {"const": 1},
        "run": {"type": "object"},
        "summary": {"type": "object"},
        "assumptions": {"type": "array", "items": {"type": "object"}},
        "conflicts": {"type": "array", "items": {"type": "object"}},
        "history_events": {"type": "array", "items": {"type": "object"}},
    },
}
