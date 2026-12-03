"""Test helpers. Tests may use subprocess; the tacit package may not."""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


class Sandbox:
    def __init__(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="tacit-test-")
        self.root = Path(self._tmp.name)

    def close(self) -> None:
        self._tmp.cleanup()

    def path(self, rel: str) -> Path:
        return self.root / rel

    def write(self, rel: str, content, *, mode: int = 0o644) -> Path:
        target = self.path(rel)
        target.parent.mkdir(parents=True, exist_ok=True)
        data = content.encode("utf-8") if isinstance(content, str) else content
        target.write_bytes(data)
        os.chmod(target, mode)
        return target

    def symlink(self, rel: str, target: str) -> None:
        path = self.path(rel)
        path.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(target, path)

    def mkdir(self, rel: str) -> Path:
        path = self.path(rel)
        path.mkdir(parents=True, exist_ok=True)
        return path

    def cli(self, *argv, env=None):
        """Run the CLI in-process and capture (exit_code, stdout, stderr)."""
        from tacit.cli import main

        out, err = io.StringIO(), io.StringIO()
        old_env = dict(os.environ)
        if env:
            os.environ.update(env)
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = main(list(argv))
        finally:
            os.environ.clear()
            os.environ.update(old_env)
        return code, out.getvalue(), err.getvalue()

    def subprocess_cli(self, *argv, env=None, check=False):
        full_env = dict(os.environ)
        full_env["PYTHONPATH"] = str(REPO_ROOT)
        if env:
            full_env.update(env)
        proc = subprocess.run(
            [sys.executable, "-m", "tacit", *argv],
            cwd=str(REPO_ROOT), env=full_env, capture_output=True, text=True,
        )
        if check and proc.returncode != 0:
            raise AssertionError(f"CLI failed: {proc.returncode}\n{proc.stdout}\n{proc.stderr}")
        return proc

    def manifest(self, assumptions=None, *, path="assumptions.json", **defaults):
        data = {
            "schema_version": 1,
            "defaults": {"severity": "medium", "required": True,
                         "conflict_policy": "warn", **defaults},
            "assumptions": assumptions or [],
        }
        return self.write(path, json.dumps(data, indent=2))

    def assumption(self, probes, *, aid="a.one", **fields):
        base = {
            "id": aid,
            "title": "Test assumption",
            "description": "Why this matters",
            "category": "runtime",
            "probes": probes,
        }
        base.update(fields)
        return base

    def probe(self, pid, ptype, target, expect, *, weight=1):
        return {"id": pid, "type": ptype, "target": target, "expect": expect, "weight": weight}


def parse_stderr(stderr: str) -> dict:
    return json.loads(stderr.strip().splitlines()[-1])


def fixture_repo(box: Sandbox, *, docker_tag="20", bump=False) -> None:
    """Six-file demo fixture, optionally bumped to Node 22."""
    box.write("Dockerfile", f"# syntax=docker/dockerfile:1.6\nFROM node:{docker_tag} AS build\n")
    box.write(".nvmrc", "20\n")
    box.write(".github/workflows/ci.yml", """name: ci
on:
  push:
    branches: [main]
jobs:
  test:
    runs-on: ubuntu-latest
    container:
      image: node:20
    steps:
      - uses: actions/checkout@v4
""")
    box.write("package.json", '{"name":"svc","engines":{"node":"20"}}\n')
    box.write(".env.example", "NODE_VERSION=20\nNODE_ENV=production\n")


def demo_manifest(box: Sandbox, *, conflict_policy="block") -> None:
    assumptions = [{
        "id": "runtime.node.version",
        "title": "Node version agreement",
        "description": "All runtime artifacts must agree on Node 20.",
        "category": "runtime",
        "probes": [
            {"id": "probe.dockerfile.node", "type": "image_ref",
             "target": {"path": "Dockerfile", "stage": "build", "reference_index": 0},
             "expect": {"name": "node", "tag": "20"}, "weight": 1},
            {"id": "probe.workflow.node", "type": "workflow_pin",
             "target": {"path": ".github/workflows/ci.yml", "kind": "github_actions_container_image"},
             "expect": {"reference": "node:20"}, "weight": 1},
            {"id": "probe.engines.node", "type": "version_pin",
             "target": {"path": "package.json", "json_path": "$.engines.node"},
             "expect": {"major": 20}, "weight": 1},
            {"id": "probe.nvmrc.node", "type": "version_pin",
             "target": {"path": ".nvmrc"}, "expect": {"major": 20}, "weight": 1},
            {"id": "probe.node.version.agreement", "type": "cross_source_agreement",
             "target": {"fact": "runtime.node.version"},
             "expect": {"mode": "exact_major"}, "weight": 1},
        ],
    }]
    box.manifest(assumptions, conflict_policy=conflict_policy)
