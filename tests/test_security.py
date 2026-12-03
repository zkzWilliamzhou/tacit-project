"""Security gate tests: containment, ReDoS, injection, secrets, resources."""

from __future__ import annotations

import json
import os
import re
import unittest
from xml.etree import ElementTree

from tests.helpers import Sandbox, demo_manifest, fixture_repo, parse_stderr


class ContainmentTests(unittest.TestCase):
    def setUp(self):
        self.box = Sandbox()
        fixture_repo(self.box)
        demo_manifest(self.box)

    def tearDown(self):
        self.box.close()

    def args(self, **extra):
        base = ["check", "--repo", str(self.box.root),
                "--assumptions", str(self.box.path("assumptions.json")),
                "--state", str(self.box.path(".tacit/state.json"))]
        for key, value in extra.items():
            if value is True:
                base.append("--" + key.replace("_", "-"))
            else:
                base += ["--" + key.replace("_", "-"), str(value)]
        return base

    def test_S01_manifest_with_command_key_rejected(self):
        data = {"schema_version": 1, "assumptions": [self.box.assumption([
            self.box.probe("p", "file_contains", {"path": "a.txt"}, {"pattern": "x"})])],
            "command": "rm -rf /"}
        self.box.write("assumptions.json", json.dumps(data))
        code, out, err = self.box.cli(*self.args())
        self.assertEqual(code, 2)
        self.assertEqual(parse_stderr(err)["category"], "schema_error")

    def test_S02_traversal_probe_target_rejected(self):
        data = {"schema_version": 1, "assumptions": [self.box.assumption([
            self.box.probe("p", "file_contains", {"path": "../../etc/passwd"}, {"pattern": "root"})])]}
        self.box.write("assumptions.json", json.dumps(data))
        code, out, err = self.box.cli(*self.args())
        self.assertEqual(code, 2)
        self.assertEqual(parse_stderr(err)["category"], "schema_error")

    def test_S03_symlink_escape_never_reads_outside_file(self):
        outside = self.box.root.parent / "tacit-outside-secret.txt"
        outside.write_text("TOPSECRETVALUE\n")
        try:
            self.box.path("Dockerfile").unlink()
            self.box.symlink("Dockerfile", str(outside))
            code, out, err = self.box.cli(*self.args(format="json"))
            self.assertNotIn("TOPSECRETVALUE", out + err)
            self.assertNotEqual(code, 0)
        finally:
            outside.unlink(missing_ok=True)

    def test_S04_sensitive_probe_target_is_refused(self):
        self.box.write(".env", "SECRET=abc\n")
        data = {"schema_version": 1, "assumptions": [self.box.assumption([
            self.box.probe("p", "file_contains", {"path": ".env"}, {"pattern": "SECRET"})])]}
        self.box.write("assumptions.json", json.dumps(data))
        code, out, err = self.box.cli(*self.args())
        self.assertEqual(code, 2)
        self.assertEqual(parse_stderr(err)["category"], "path_rejected")

    def test_S05_unknown_probe_type_rejected(self):
        data = {"schema_version": 1, "assumptions": [self.box.assumption([
            self.box.probe("p", "exec_shell", {"path": "a"}, {"cmd": "x"})])]}
        self.box.write("assumptions.json", json.dumps(data))
        code, out, err = self.box.cli(*self.args())
        self.assertEqual(code, 2)
        self.assertEqual(parse_stderr(err)["category"], "schema_error")

    def test_S06_duplicate_probe_ids_rejected(self):
        p = self.box.probe("p", "file_contains", {"path": "a.txt"}, {"pattern": "x"})
        data = {"schema_version": 1, "assumptions": [self.box.assumption([p, p])]}
        self.box.write("assumptions.json", json.dumps(data))
        code, out, err = self.box.cli(*self.args())
        self.assertEqual(code, 2)

    def test_S07_weight_other_than_one_rejected(self):
        p = self.box.probe("p", "file_contains", {"path": "a.txt"}, {"pattern": "x"}, weight=7)
        self.box.write("assumptions.json", json.dumps(
            {"schema_version": 1, "assumptions": [self.box.assumption([p])]}))
        code, out, err = self.box.cli(*self.args())
        self.assertEqual(code, 2)

    def test_S08_edos_pattern_rejected(self):
        self.box.write("a.txt", "a" * 5000 + "\n")
        for pattern in ("(a+)+$", "(a|a)*b", "(\\w+\\s?)*$"):
            data = {"schema_version": 1, "assumptions": [self.box.assumption([
                self.box.probe("p", "regex_match", {"path": "a.txt"}, {"pattern": pattern})])]}
            self.box.write("assumptions.json", json.dumps(data))
            code, out, err = self.box.cli(*self.args())
            self.assertEqual(code, 2, pattern)
            self.assertEqual(parse_stderr(err)["category"], "probe_error", pattern)

    def test_S09_regex_input_cap_fails_closed(self):
        self.box.write("big.txt", "x" * (256 * 1024 + 1))
        data = {"schema_version": 1, "assumptions": [self.box.assumption([
            self.box.probe("p", "regex_match", {"path": "big.txt"}, {"pattern": "x"})])]}
        self.box.write("assumptions.json", json.dumps(data))
        code, out, err = self.box.cli(*self.args())
        self.assertEqual(code, 2)
        self.assertEqual(parse_stderr(err)["category"], "resource_exceeded")

    def test_S10_oversized_artifact_fails_closed(self):
        self.box.write("Dockerfile", "FROM node:20\n" + "#" * (9 * 1024 * 1024))
        code, out, err = self.box.cli(*self.args())
        self.assertEqual(code, 2)
        self.assertEqual(parse_stderr(err)["category"], "resource_exceeded")

    def test_S11_long_line_fails_closed(self):
        self.box.write(".env.example", "K=" + "v" * (70 * 1024) + "\n")
        code, out, err = self.box.cli(*self.args())
        self.assertEqual(code, 2)
        self.assertEqual(parse_stderr(err)["category"], "resource_exceeded")

    def test_S12_inline_regex_flags_rejected(self):
        data = {"schema_version": 1, "assumptions": [self.box.assumption([
            self.box.probe("p", "regex_match", {"path": "a.txt"}, {"pattern": "(?i)hello"})])]}
        self.box.write("a.txt", "HELLO\n")
        self.box.write("assumptions.json", json.dumps(data))
        code, out, err = self.box.cli(*self.args())
        self.assertEqual(code, 2)
        self.assertEqual(parse_stderr(err)["category"], "probe_error")


class SecretAndInjectionTests(unittest.TestCase):
    def setUp(self):
        self.box = Sandbox()

    def tearDown(self):
        self.box.close()

    def _setup_with_secret(self):
        fixture_repo(self.box)
        self.box.write(".env.example",
                       "NODE_VERSION=20\nAPI_KEY=ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789\n")
        demo_manifest(self.box)
        return ["check", "--repo", str(self.box.root),
                "--assumptions", str(self.box.path("assumptions.json")),
                "--state", str(self.box.path(".tacit/state.json"))]

    def test_S13_secret_never_appears_in_text_json_junit_sarif(self):
        args = self._setup_with_secret()
        secret = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
        for fmt in ("text", "json", "junit", "sarif"):
            code, out, err = self.box.cli(*args, "--format", fmt)
            self.assertNotIn(secret, out, fmt)
            self.assertNotIn(secret, err, fmt)
            self.assertIn("REDACTED", out, fmt)
        # state file must also be free of the literal secret
        self.box.cli(*args, "--apply")
        self.assertNotIn(secret, self.box.path(".tacit/state.json").read_text())

    def test_S14_redaction_count_is_reported(self):
        args = self._setup_with_secret()
        code, out, err = self.box.cli(*args, "--format", "json")
        report = json.loads(out)
        self.assertGreater(report["redactions"], 0)

    def test_S15_xml_injection_filename_is_escaped(self):
        self.box.write("a.txt", "hello\n")
        name = 'evil<>&".txt'
        self.box.write(name, "hello\n")
        data = {"schema_version": 1, "assumptions": [self.box.assumption([
            self.box.probe("p", "file_contains", {"path": name}, {"pattern": "hello"})])]}
        self.box.write("assumptions.json", json.dumps(data))
        args = ["check", "--repo", str(self.box.root),
                "--assumptions", str(self.box.path("assumptions.json")),
                "--state", str(self.box.path("state.json")), "--format", "junit"]
        code, out, err = self.box.cli(*args)
        self.assertEqual(code, 0, err)
        ElementTree.fromstring(out)  # must be well-formed XML

    def test_S16_control_characters_are_sanitized_in_text(self):
        self.box.write("a.txt", "hello\x1b[31mWORLD\n")
        data = {"schema_version": 1, "assumptions": [self.box.assumption([
            self.box.probe("p", "file_contains", {"path": "a.txt"}, {"pattern": "WORLD"})])]}
        self.box.write("assumptions.json", json.dumps(data))
        code, out, err = self.box.cli(
            "check", "--repo", str(self.box.root),
            "--assumptions", str(self.box.path("assumptions.json")),
            "--state", str(self.box.path("state.json")))
        self.assertEqual(code, 0, err)
        self.assertNotIn("\x1b", out)

    def test_S17_yaml_alias_bomb_rejected(self):
        self.box.write(".github/workflows/ci.yml", "a: &x [1]\nb: *x\nc: *x\n")
        self.box.write("a.txt", "x\n")
        data = {"schema_version": 1, "assumptions": [self.box.assumption([
            self.box.probe("p", "file_contains", {"path": "a.txt"}, {"pattern": "x"})])]}
        self.box.write("assumptions.json", json.dumps(data))
        code, out, err = self.box.cli(
            "check", "--repo", str(self.box.root),
            "--assumptions", str(self.box.path("assumptions.json")),
            "--state", str(self.box.path("state.json")), "--format", "json")
        report = json.loads(out)
        self.assertTrue(any(w["path"].endswith("ci.yml") for w in report["warnings"]))

    def test_S18_state_write_does_not_widen_permissions(self):
        args = self._setup_with_secret()
        self.box.cli(*args, "--apply")
        self.assertEqual(os.stat(self.box.path(".tacit/state.json")).st_mode & 0o777, 0o600)


class SupplyChainTests(unittest.TestCase):
    def test_S19_ast_proof_script_passes(self):
        import subprocess
        import sys
        from tests.helpers import REPO_ROOT

        proc = subprocess.run([sys.executable, str(REPO_ROOT / "tools/prove_stdlib.py")],
                              cwd=str(REPO_ROOT), capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("PASS", proc.stdout)

    def test_S20_package_has_no_forbidden_imports(self):
        import ast
        from pathlib import Path
        from tests.helpers import REPO_ROOT

        forbidden = {"subprocess", "socket", "urllib", "requests", "pickle", "yaml",
                     "importlib", "eval", "exec", "compile", "__import__"}
        for source in (REPO_ROOT / "tacit").glob("*.py"):
            tree = ast.parse(source.read_text(), filename=str(source))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name.split(".")[0], forbidden, source.name)
                elif isinstance(node, ast.ImportFrom):
                    self.assertNotIn((node.module or "").split(".")[0], forbidden, source.name)
                elif isinstance(node, ast.Name) and node.id in ("eval", "exec", "compile", "__import__"):
                    self.fail(f"forbidden name {node.id} in {source.name}")


if __name__ == "__main__":
    unittest.main()
