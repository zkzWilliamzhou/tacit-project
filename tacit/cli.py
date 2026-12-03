"""Command line interface. Read-only by default; writes require --apply.

Exit codes are a public contract:
  0 clean | 1 assumption failure | 2 usage/input error | 3 internal error
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Optional, Sequence

from . import VERSION
from .artifacts import load_json_strict, scan
from .assess import assess
from .draft import build_manifest
from .errors import InputError, TacitError, UsageError
from .io_safe import read_external_text, write_file_atomic
from .limits import LimitPolicy
from .manifest import ASSUMPTION_SCHEMA, read_manifest
from .paths import Root
from .redact import redact_mapping, safe_display
from .render import REPORT_SCHEMA, render, render_history, render_json
from .state import STATE_SCHEMA, empty_state, load_state, save_state

FORMATS = ("text", "json", "junit", "sarif")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tacit",
        description="tacit - prove the hidden assumptions your repository runs on",
    )
    parser.add_argument("--version", action="version", version=f"tacit {VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    def common(sp, *, needs_repo: bool = True) -> None:
        if needs_repo:
            sp.add_argument("--repo", required=True, help="repository root (resolved once)")
        sp.add_argument("--format", choices=FORMATS, default="text")
        sp.add_argument("--out", default="", help="write output to this path instead of stdout")

    p_init = sub.add_parser("init", help="create a stub manifest and state file")
    common(p_init)
    p_init.add_argument("--assumptions", default="")
    p_init.add_argument("--state", default="")
    p_init.add_argument("--apply", action="store_true", help="actually write files")
    p_init.add_argument("--force", action="store_true", help="overwrite an existing stub only")

    p_scan = sub.add_parser("scan", help="derive proposed assumptions from real artifacts")
    common(p_scan)
    p_scan.add_argument("--include-glob", action="append", default=[])
    p_scan.add_argument("--exclude-glob", action="append", default=[])
    p_scan.add_argument("--min-confidence", default="high", choices=["high"])
    p_scan.add_argument("--emit-manifest", default="",
                        help="write a ready-to-run derived assumptions.json to this path")

    p_check = sub.add_parser("check", help="evaluate every assumption and gate CI")
    common(p_check)
    p_check.add_argument("--assumptions", required=True)
    p_check.add_argument("--state", default="")
    p_check.add_argument("--baseline", default="")
    p_check.add_argument("--strict-derived", action="store_true")
    writes = p_check.add_mutually_exclusive_group()
    writes.add_argument("--apply", action="store_true", help="persist the new truth-state")
    writes.add_argument("--no-write", action="store_true", help="explicitly read-only (default)")

    p_hist = sub.add_parser("history", help="show persisted truth-state transitions")
    common(p_hist)
    p_hist.add_argument("--state", default="")
    p_hist.add_argument("--assumption-id", default="")
    p_hist.add_argument("--limit", type=int, default=100)

    p_report = sub.add_parser("report", help="render a previous JSON result without re-evaluating")
    common(p_report)
    p_report.add_argument("--input", required=True)
    p_report.add_argument("--exit-code", type=int, default=-1)

    p_schema = sub.add_parser("schema", help="print a versioned schema", add_help=True)
    p_schema.add_argument("--name", required=True, choices=("assumption", "state", "report"))
    p_schema.add_argument("--format", choices=("json",), default="json")
    p_schema.add_argument("--out", default="")

    return parser


def _emit(text: str, out_path: str, policy: LimitPolicy) -> None:
    data = text.encode("utf-8", "surrogateescape")
    if len(data) > policy.max_report_size:
        from .errors import ResourceError

        raise ResourceError("report exceeds size limit", detail=str(len(data)))
    if out_path:
        write_file_atomic(out_path, data, mode=0o644)
    else:
        sys.stdout.write(text)


def _error(exc: TacitError) -> int:
    payload = exc.as_dict()
    clean, _ = redact_mapping(payload)
    sys.stderr.write(json.dumps(clean, sort_keys=True, separators=(",", ":"),
                               ensure_ascii=True, allow_nan=False) + "\n")
    return exc.exit_code


def _paths(repo: str, assumptions: str, state: str) -> tuple[str, str]:
    manifest_path = assumptions or os.path.join(repo, "assumptions.json")
    state_path = state or os.path.join(repo, ".tacit", "state.json")
    return manifest_path, state_path


STUB_MANIFEST = {
    "$schema": "https://tacit.example/schemas/assumption-manifest/v1.json",
    "schema_version": 1,
    "defaults": {"severity": "medium", "required": True, "conflict_policy": "warn"},
    "assumptions": [
        {
            "id": "runtime.node.version",
            "title": "Node version agreement",
            "description": "Replace this stub with a probe set derived by `tacit scan`.",
            "category": "runtime",
            "probes": [
                {
                    "id": "probe.example.nvmrc",
                    "type": "version_pin",
                    "target": {"path": ".nvmrc"},
                    "expect": {"major": 20},
                    "weight": 1,
                }
            ],
        }
    ],
}


def cmd_init(args, policy: LimitPolicy) -> int:
    root = Root(args.repo)
    manifest_path, state_path = _paths(root.display(), args.assumptions, args.state)
    manifest_bytes = (json.dumps(STUB_MANIFEST, sort_keys=True, indent=2,
                                 ensure_ascii=True, allow_nan=False) + "\n").encode("utf-8")
    plan = {
        "command": "init",
        "repository": root.display(),
        "manifest": manifest_path,
        "state": state_path,
        "apply": bool(args.apply),
        "files": [manifest_path, state_path],
    }
    if not args.apply:
        sys.stdout.write("tacit init plan (read-only; pass --apply to write)\n")
        sys.stdout.write(json.dumps(plan, sort_keys=True, indent=2, ensure_ascii=True) + "\n")
        return 0
    existing = [path for path in (manifest_path, state_path) if os.path.exists(path)]
    if existing and not args.force:
        raise UsageError(
            "tacit init would overwrite existing files; use --force to replace both",
            detail=",".join(existing),
        )
    write_file_atomic(manifest_path, manifest_bytes, mode=0o644)
    save_state(state_path, empty_state())
    sys.stdout.write(json.dumps(plan, sort_keys=True, indent=2, ensure_ascii=True) + "\n")
    return 0


def cmd_scan(args, policy: LimitPolicy) -> int:
    root = Root(args.repo)
    result, _ = scan(root, policy, include_globs=args.include_glob or None,
                     exclude_globs=args.exclude_glob or None)
    grouped: dict[str, list] = {}
    for item in result.evidence:
        grouped.setdefault(item.normalized_fact, []).append(item)
    drafts = []
    for fact in sorted(grouped):
        drafts.append({
            "suggested_id": "derived." + "".join(
                ch if ch.isalnum() or ch in "._-" else "_" for ch in fact
            ),
            "fact": fact,
            "confidence": "high",
            "evidence": [e.ref() for e in grouped[fact]],
        })
    proposed_manifest = build_manifest(result)
    # Prove the derived manifest is schema-valid before we offer it to users.
    from .manifest import validate_manifest

    validate_manifest(proposed_manifest, policy)
    payload = {
        "tacit": VERSION,
        "schema_version": 1,
        "scan": {
            "repository": root.display(),
            "files_scanned": result.files_scanned,
            "evidence": [e.to_dict() for e in result.evidence],
            "proposed_assumptions": drafts,
            "proposed_manifest": proposed_manifest,
            "unsupported": result.unsupported,
            "missing": result.missing,
            "parse_errors": result.parse_errors,
            "limits": policy.as_dict(),
            "redactions": policy.redaction_count,
        },
    }
    if args.format == "json":
        text = render_json(payload)
    else:
        lines = [
            f"tacit {VERSION} — artifact scan",
            f"  repository     {safe_display(root.display())}",
            f"  files_scanned  {result.files_scanned}",
            f"  evidence       {len(result.evidence)}",
            f"  drafts         {len(drafts)}",
            f"  redactions     {policy.redaction_count}",
            "",
        ]
        for draft in drafts:
            lines.append(f"  DRAFT  {safe_display(draft['fact'])}  ({len(draft['evidence'])} sources)")
            for ref in draft["evidence"]:
                lines.append(
                    f"    - {safe_display(ref['source_path'])}:{ref['line']}"
                    f"  {safe_display(ref['raw'])}  [{safe_display(ref['extractor'])}]"
                )
        lines.append("")
        text = "\n".join(lines)
    _emit(text, args.out, policy)
    if args.emit_manifest:
        manifest_bytes = (json.dumps(proposed_manifest, sort_keys=True, indent=2,
                                     ensure_ascii=True, allow_nan=False) + "\n").encode("utf-8")
        write_file_atomic(args.emit_manifest, manifest_bytes, mode=0o644)
        sys.stderr.write(f"tacit: wrote derived manifest to {args.emit_manifest}\n")
    return 0


def cmd_check(args, policy: LimitPolicy) -> int:
    root = Root(args.repo)
    manifest_path, state_path = _paths(root.display(), args.assumptions, args.state)
    assessment = assess(
        root=root,
        assumptions_path=manifest_path,
        state_path=state_path,
        policy=policy,
        apply_state=bool(args.apply),
        strict_derived=bool(args.strict_derived),
        baseline_path=args.baseline or None,
    )
    text = render(assessment.report, args.format)
    _emit(text, args.out, policy)
    return assessment.exit_code


def cmd_history(args, policy: LimitPolicy) -> int:
    root = Root(args.repo)
    _, state_path = _paths(root.display(), "", args.state)
    payload = load_state(state_path, policy)
    if args.limit < 0:
        raise UsageError("--limit must be non-negative")
    text = render_history(payload, args.assumption_id, args.limit, args.format)
    _emit(text, args.out, policy)
    return 0


def _normalize_report(report: dict) -> None:
    """Fill optional fields a renderer may read. Never overwrite real data."""
    defaults = {
        "tacit": VERSION,
        "schema_version": 1,
        "warnings": [],
        "unsupported": [],
        "missing": [],
        "limits": {},
        "redactions": 0,
        "sanitization": {"redacted_values": 0, "marker": "REDACTED", "policy": ""},
    }
    for key, value in defaults.items():
        report.setdefault(key, value)
    row_defaults = {
        "id": "", "title": "", "description": "", "category": "other",
        "state": "unknown", "severity": "medium", "required": False,
        "active": True, "suppressed": False, "suppress_reason": "",
        "expires_at": "", "conflict_policy": "warn", "evidence_min_count": 1,
        "evidence_count": 0, "probes": [], "evidence": [],
        "conflict_ids": [], "falsification_diff": None,
    }
    for row in report["assumptions"]:
        if not isinstance(row, dict):
            raise InputError("each report.assumptions entry must be an object")
        for key, value in row_defaults.items():
            row.setdefault(key, value)
    for key in ("conflicts", "history_events"):
        if not isinstance(report[key], list):
            raise InputError(f"report.{key} must be an array")
    for row in report["assumptions"]:
        diff = row.get("falsification_diff")
        if isinstance(diff, dict):
            for key, value in {
                "previous_state": "", "new_state": "", "previous_evidence": [],
                "current_evidence": [], "changed_probes": [], "reason": "",
            }.items():
                diff.setdefault(key, value)
    for conflict in report["conflicts"]:
        if not isinstance(conflict, dict):
            raise InputError("each report.conflicts entry must be an object")
        for key, value in {
            "conflict_id": "", "fact": "", "status": "live", "policy": "observe",
            "assumption_id": "", "sources": [], "values": {}, "message": "",
        }.items():
            conflict.setdefault(key, value)


def cmd_report(args, policy: LimitPolicy) -> int:
    Root(args.repo)  # validates the repository root even though probes are not rerun
    text = read_external_text(args.input, policy, label="report input")
    report = load_json_strict(text, args.input, policy)
    if not isinstance(report, dict):
        raise InputError("report input must be a JSON object")
    for key in ("run", "summary", "assumptions", "conflicts", "history_events"):
        if key not in report:
            raise InputError("report input is missing a required section", detail=key)
    # A JSON file that has the top-level sections can still be missing the
    # nested fields the renderers read. Reject it as an input error (exit 2)
    # rather than letting a KeyError become an internal error (exit 3).
    run = report["run"]
    summary = report["summary"]
    if not isinstance(run, dict) or not isinstance(summary, dict):
        raise InputError("report.run and report.summary must be objects")
    for key in ("run_id", "repository", "started_at", "exit_code"):
        if key not in run:
            raise InputError("report.run is missing a required field", detail=key)
    for key in ("assumptions", "probes", "conflicts_live", "conflicts_resolved",
                "documented", "checked", "verified", "falsified", "unknown"):
        if key not in summary:
            raise InputError("report.summary is missing a required field", detail=key)
    _normalize_report(report)
    _emit(render(report, args.format), args.out, policy)
    if args.exit_code >= 0:
        return args.exit_code
    try:
        return int(report["run"].get("exit_code", 0))
    except (TypeError, ValueError):
        return 0


def cmd_schema(args, policy: LimitPolicy) -> int:
    schemas = {"assumption": ASSUMPTION_SCHEMA, "state": STATE_SCHEMA, "report": REPORT_SCHEMA}
    text = json.dumps(schemas[args.name], sort_keys=True, indent=2,
                      ensure_ascii=True, allow_nan=False) + "\n"
    _emit(text, args.out, policy)
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser()
    policy = LimitPolicy()
    try:
        args = parser.parse_args(argv)
        if args.command == "init":
            return cmd_init(args, policy)
        if args.command == "scan":
            return cmd_scan(args, policy)
        if args.command == "check":
            return cmd_check(args, policy)
        if args.command == "history":
            return cmd_history(args, policy)
        if args.command == "report":
            return cmd_report(args, policy)
        if args.command == "schema":
            return cmd_schema(args, policy)
        raise UsageError("unknown command", detail=str(args.command))
    except SystemExit as exc:
        # argparse help/version/error. Keep stdout/stderr as argparse wrote
        # them, but map the process status to the documented exit contract.
        if exc.code == 0:
            return 0
        return 2
    except TacitError as exc:
        return _error(exc)
    except KeyboardInterrupt:
        return 3
    except Exception as exc:  # pragma: no cover - last-resort containment
        return _error(TacitError("unexpected internal error", detail=f"{type(exc).__name__}: {exc}"))


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
