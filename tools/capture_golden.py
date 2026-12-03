#!/usr/bin/env python3
"""Capture characterization transcripts for behavior-preservation checks.

Uses a fresh temp repository, persists a verified baseline, bumps the
Dockerfile, then records text/json/junit/sarif output with the temp path
normalized to /GOLDEN_REPO. Run deliberately, never automatically on import.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tests.helpers import Sandbox, demo_manifest, fixture_repo  # noqa: E402
from tacit.cli import main  # noqa: E402


def main() -> int:
    golden = ROOT / "golden"
    golden.mkdir(exist_ok=True)
    box = Sandbox()
    try:
        os.environ["TACIT_NOW"] = "2026-11-10T09:14:02Z"
        fixture_repo(box, docker_tag="22-alpine")
        demo_manifest(box)
        base = ["check", "--repo", str(box.root),
                "--assumptions", str(box.path("assumptions.json")),
                "--state", str(box.path(".tacit/state.json"))]
        box.write("Dockerfile", "# syntax=docker/dockerfile:1.6\nFROM node:20 AS build\n")
        box.cli(*base, "--apply")
        box.write("Dockerfile", "# syntax=docker/dockerfile:1.6\nFROM node:22-alpine AS build\n")
        outputs = {
            "baseline_check.txt": ("text", ""),
            "baseline_check.json": ("json", ""),
            "baseline_check.xml": ("junit", ""),
            "baseline_check.sarif": ("sarif", ""),
        }
        for filename, (fmt, _) in outputs.items():
            code, out, err = box.cli(*base, "--format", fmt)
            if code != 1 or err:
                print(f"FAIL: {fmt} returned {code}: {err}", file=sys.stderr)
                return 1
            normalized = out.replace(str(box.root), "/GOLDEN_REPO")
            (golden / filename).write_text(normalized)
            print(f"captured {filename} ({len(normalized)} bytes)")
        (golden / "README.md").write_text(
            "# Golden characterization transcripts\n\n"
            "Captured with `TACIT_NOW=2026-11-10T09:14:02Z` and the six-file "
            "demo fixture after a verified Node 20 baseline followed by a "
            "Node 22 Dockerfile bump. Repository paths are normalized to "
            "`/GOLDEN_REPO`. Any byte difference after an architecture pass is "
            "a behavior change and must be reviewed explicitly.\n"
        )
        return 0
    finally:
        os.environ.pop("TACIT_NOW", None)
        box.close()


if __name__ == "__main__":
    raise SystemExit(main())
