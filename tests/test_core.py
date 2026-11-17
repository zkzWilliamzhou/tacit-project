"""Core correctness: paths, extractors, probes, states, conflicts."""

from __future__ import annotations

import json
import os
import unittest

from tacit.artifacts import (
    extract_dockerfile, extract_env_example, extract_package_json,
    extract_workflow, load_json_strict, parse_image_ref, version_major,
)
from tacit.errors import ContainmentError, ParseError, ProbeError, ResourceError
from tacit.limits import LimitPolicy
from tacit.paths import LogicalPath, Root, is_artifact_path, safe_open_fd, walk_artifacts
from tacit.probes import compare_version, evaluate, resolve_json_path
from tests.helpers import Sandbox, demo_manifest, fixture_repo, parse_stderr


class PathTests(unittest.TestCase):
    def setUp(self):
        self.box = Sandbox()
        self.policy = LimitPolicy()
        self.root = Root(str(self.box.root))

    def tearDown(self):
        self.box.close()

    def test_01_valid_relative_paths(self):
        for value in ("Dockerfile", ".github/workflows/ci.yml", "a/b/c.json", "x"):
            self.assertEqual(LogicalPath.parse(value, self.policy).text, value)

    def test_02_absolute_paths_rejected(self):
        with self.assertRaises(ContainmentError):
            LogicalPath.parse("/etc/passwd", self.policy)

    def test_03_dotdot_rejected(self):
        for value in ("../secret", "a/../../secret", "..", "a/.."):
            with self.assertRaises(ContainmentError):
                LogicalPath.parse(value, self.policy)

    def test_04_dot_and_empty_segments_rejected(self):
        for value in ("./a", "a//b", "a/./b", ""):
            with self.assertRaises(ContainmentError):
                LogicalPath.parse(value, self.policy)

    def test_05_nul_backslash_drive_unc_rejected(self):
        for value in ("a\x00b", "a\\b", "C:/Windows", "\\\\server\\share", "//server/x"):
            with self.assertRaises(ContainmentError):
                LogicalPath.parse(value, self.policy)

    def test_06_control_characters_rejected(self):
        for value in ("a\nb", "a\tb", "a\x1bb"):
            with self.assertRaises(ContainmentError):
                LogicalPath.parse(value, self.policy)

    def test_07_non_string_rejected(self):
        with self.assertRaises(ContainmentError):
            LogicalPath.parse(b"Dockerfile", self.policy)

    def test_08_symlink_parent_is_rejected(self):
        self.box.mkdir("real")
        self.box.symlink("link", "real")
        logical = LogicalPath.parse("link/file.txt", self.policy)
        with self.assertRaises(ContainmentError):
            safe_open_fd(self.root, logical)

    def test_09_final_symlink_is_not_followed(self):
        self.box.write("outside.txt", "SECRET")
        self.box.symlink("inside.txt", str(self.box.path("outside.txt")))
        logical = LogicalPath.parse("inside.txt", self.policy)
        with self.assertRaises(ContainmentError):
            safe_open_fd(self.root, logical)

    def test_10_directory_as_file_rejected(self):
        self.box.mkdir("dir")
        logical = LogicalPath.parse("dir", self.policy)
        with self.assertRaises(ContainmentError):
            safe_open_fd(self.root, logical)

    def test_11_walk_does_not_follow_directory_symlink(self):
        self.box.mkdir("outside_dir")
        self.box.write("outside_dir/Dockerfile", "FROM node:20\n")
        self.box.symlink("escape", str(self.box.path("outside_dir")))
        found, unsupported = walk_artifacts(self.root, self.policy)
        self.assertEqual(found, [])
        self.assertTrue(any(u["kind"] == "symlink" for u in unsupported))

    def test_12_sensitive_paths_are_excluded(self):
        for value in (".env", "id_rsa", "cert.pem", ".aws/credentials", "db.secret"):
            self.assertFalse(is_artifact_path(LogicalPath.parse(value, self.policy)))
        self.assertTrue(is_artifact_path(LogicalPath.parse(".env.example", self.policy)))

    def test_13_invalid_utf8_filename_round_trip(self):
        raw_name = b"bad\xff.txt"
        fd = os.open(os.path.join(os.fsencode(str(self.box.root)), raw_name),
                     os.O_WRONLY | os.O_CREAT, 0o644)
        os.write(fd, b"hello\n")
        os.close(fd)
        logical = LogicalPath.parse("bad\udcff.txt", self.policy)
        fd = safe_open_fd(self.root, logical)
        try:
            self.assertEqual(os.read(fd, 100), b"hello\n")
        finally:
            os.close(fd)
        # ensure_ascii JSON keeps the surrogate representable
        self.assertIn("\\udcff", json.dumps({"p": logical.text}, ensure_ascii=True))

    def test_14_depth_limit_fails_closed(self):
        self.policy.max_depth = 2
        deep = "a/b/c/d"
        with self.assertRaises(ContainmentError):
            LogicalPath.parse(deep, self.policy)


class ExtractorTests(unittest.TestCase):
    def setUp(self):
        self.policy = LimitPolicy()

    def test_15_dockerfile_from_with_stage_and_lineage(self):
        out = []
        extract_dockerfile("# syntax=docker/dockerfile:1.6\nFROM node:22-alpine AS build\n",
                           "Dockerfile", self.policy, out)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0].line, 2)
        self.assertEqual(out[0].normalized_value["tag"], "22-alpine")
        self.assertEqual(out[0].normalized_value["stage"], "build")
        self.assertEqual(out[0].comparable.get("runtime.node.version"), "22")

    def test_16_dockerfile_digest_ref(self):
        self.assertEqual(parse_image_ref("python@sha256:abcdef")["digest"], "sha256:abcdef")
        self.assertEqual(parse_image_ref("ghcr.io:5000/org/img:1.2")["name"], "ghcr.io:5000/org/img")

    def test_17_workflow_image_uses_runs_on_and_env(self):
        out = []
        extract_workflow("""name: ci
jobs:
  test:
    runs-on: ubuntu-latest
    container:
      image: node:20
    env:
      NODE_VERSION: 20
    steps:
      - uses: actions/checkout@v4
""", ".github/workflows/ci.yml", self.policy, out)
        kinds = {e.extractor for e in out}
        self.assertIn("github_actions_container_image", kinds)
        self.assertIn("github_actions_uses", kinds)
        self.assertIn("github_actions_env", kinds)
        image = [e for e in out if e.extractor == "github_actions_container_image"][0]
        self.assertEqual(image.line, 6)
        self.assertEqual(image.comparable.get("runtime.node.version"), "20")

    def test_18_package_json_engines_lineage(self):
        out = []
        text = '{\n  "name": "svc",\n  "engines": {\n    "node": "20"\n  }\n}\n'
        extract_package_json(text, "package.json", self.policy, out)
        self.assertEqual(out[0].line, 4)
        self.assertEqual(out[0].comparable.get("runtime.node.version"), "20")

    def test_19_env_example_keyed_facts(self):
        out = []
        extract_env_example("NODE_VERSION=20\nNODE_ENV=production\n#comment\n",
                            ".env.example", self.policy, out)
        self.assertEqual(len(out), 2)
        self.assertEqual(out[0].comparable.get("runtime.node.version"), "20")
        self.assertIn("configuration.env.default.NODE_VERSION", out[0].comparable)

    def test_20_yaml_anchor_rejected(self):
        with self.assertRaises(ParseError):
            extract_workflow("a: &anchor value\nb: *anchor\n", "ci.yml", self.policy, [])

    def test_21_yaml_tab_indentation_rejected(self):
        with self.assertRaises(ParseError):
            extract_workflow("jobs:\n\ttest: x\n", "ci.yml", self.policy, [])

    def test_22_duplicate_json_keys_rejected(self):
        with self.assertRaises(ParseError):
            load_json_strict('{"a":1,"a":2}', "x.json", self.policy)

    def test_23_nan_and_infinity_rejected(self):
        for text in ('{"a": NaN}', '{"a": Infinity}'):
            with self.assertRaises(ParseError):
                load_json_strict(text, "x.json", self.policy)

    def test_24_bom_rejected(self):
        with self.assertRaises(ParseError):
            load_json_strict("\ufeff{}", "x.json", self.policy)

    def test_25_json_depth_limit(self):
        self.policy.max_json_depth = 2
        with self.assertRaises(ResourceError):
            load_json_strict('{"a":{"b":{"c":1}}}', "x.json", self.policy)

    def test_26_version_major(self):
        self.assertEqual(version_major("22-alpine"), "22")
        self.assertEqual(version_major(">=20.18.0"), "20")
        self.assertIsNone(version_major("latest"))


class ProbeTests(unittest.TestCase):
    def setUp(self):
        self.box = Sandbox()
        self.policy = LimitPolicy()

    def tearDown(self):
        self.box.close()

    def _run(self, probe, files):
        from tacit.artifacts import scan
        from tacit.manifest import validate_manifest
        from tacit.paths import Root

        for name, content in files.items():
            self.box.write(name, content)
        manifest = validate_manifest({
            "schema_version": 1,
            "assumptions": [self.box.assumption([probe])],
        }, self.policy)
        root = Root(str(self.box.root))
        result, store = scan(root, self.policy, manifest.probe_targets())
        return evaluate(manifest.assumptions[0].probes[0], result, store, self.policy)

    def test_27_file_contains_pass_fail_unknown(self):
        p = self.box.probe("p", "file_contains", {"path": "a.txt"}, {"pattern": "hello"})
        self.assertEqual(self._run(p, {"a.txt": "hello world\n"}).result, "PASS")
        self.assertEqual(self._run(p, {"a.txt": "nope\n"}).result, "FAIL")
        self.box.path("a.txt").unlink()
        self.assertEqual(self._run(p, {}).result, "UNKNOWN")

    def test_28_json_path_equals_typed(self):
        p = self.box.probe("p", "json_path_equals",
                           {"path": "x.json", "json_path": "$.enabled"}, {"value": True})
        self.assertEqual(self._run(p, {"x.json": '{"enabled": true}'}).result, "PASS")
        self.assertEqual(self._run(p, {"x.json": '{"enabled": 1}'}).result, "FAIL")

    def test_29_json_path_missing_is_unknown(self):
        p = self.box.probe("p", "json_path_equals",
                           {"path": "x.json", "json_path": "$.missing"}, {"value": 1})
        self.assertEqual(self._run(p, {"x.json": "{}"}).result, "UNKNOWN")

    def test_30_regex_match_and_redos_rejected(self):
        p = self.box.probe("p", "regex_match", {"path": "a.txt"}, {"pattern": "h.llo"})
        self.assertEqual(self._run(p, {"a.txt": "hello\n"}).result, "PASS")
        evil = self.box.probe("p", "regex_match", {"path": "a.txt"}, {"pattern": "(a+)+$"})
        with self.assertRaises(ProbeError):
            self._run(evil, {"a.txt": "aaaa\n"})

    def test_31_version_pin_major_and_version_matches(self):
        p = self.box.probe("p", "version_pin", {"path": ".nvmrc"}, {"major": 20})
        self.assertEqual(self._run(p, {".nvmrc": "20\n"}).result, "PASS")
        self.assertEqual(self._run(p, {".nvmrc": "22\n"}).result, "FAIL")
        p2 = self.box.probe("p", "version_pin", {"path": "v.txt"},
                            {"version_matches": "^22\\.[0-9]+$"})
        self.assertEqual(self._run(p2, {"v.txt": "22.1\n"}).result, "PASS")

    def test_32_image_ref_and_workflow_pin(self):
        p = self.box.probe("p", "image_ref", {"path": "Dockerfile"}, {"name": "node", "tag": "20"})
        self.assertEqual(self._run(p, {"Dockerfile": "FROM node:20 AS build\n"}).result, "PASS")
        self.assertEqual(self._run(p, {"Dockerfile": "FROM node:22-alpine AS build\n"}).result, "FAIL")

    def test_33_env_default(self):
        p = self.box.probe("p", "env_default", {"path": ".env.example"},
                           {"key": "NODE_ENV", "value": "production"})
        self.assertEqual(self._run(p, {".env.example": "NODE_ENV=production\n"}).result, "PASS")

    def test_34_runtime_toolchain(self):
        p = self.box.probe("p", "runtime_toolchain", {"path": ".python-version"},
                           {"major": 3, "minor": 10})
        self.assertEqual(self._run(p, {".python-version": "3.10.12\n"}).result, "PASS")

    def test_35_lockfile_version(self):
        p = self.box.probe("p", "lockfile_version", {"path": "package-lock.json"},
                           {"ecosystem": "npm", "package": "left-pad", "version": "1.3.0"})
        data = {"lockfileVersion": 3, "packages": {"node_modules/left-pad": {"version": "1.3.0"}}}
        self.assertEqual(self._run(p, {"package-lock.json": json.dumps(data)}).result, "PASS")

    def test_36_flag_default(self):
        p = self.box.probe("p", "flag_default", {"path": "config.json"},
                           {"key": "flags.billing", "value": False})
        self.assertEqual(self._run(p, {"config.json": '{"flags":{"billing":false}}'}).result, "PASS")

    def test_37_cross_source_agreement_states(self):
        p = self.box.probe("p", "cross_source_agreement",
                           {"fact": "runtime.node.version"}, {"mode": "exact_major"})
        files = {"Dockerfile": "FROM node:20 AS build\n", ".nvmrc": "20\n"}
        self.assertEqual(self._run(p, files).result, "PASS")
        files["Dockerfile"] = "FROM node:22-alpine AS build\n"
        self.assertEqual(self._run(p, files).result, "FAIL")
        self.box.path("Dockerfile").unlink()
        self.assertEqual(self._run(p, {".nvmrc": "20\n"}).result, "UNKNOWN")

    def test_38_resolve_json_path(self):
        found, value = resolve_json_path({"a": [{"b": 7}]}, "$.a[0].b")
        self.assertTrue(found)
        self.assertEqual(value, 7)

    def test_39_compare_version_unknown_without_token(self):
        self.assertEqual(compare_version("latest", {"major": 20}, self.policy)[0], "UNKNOWN")


class StateAndConflictTests(unittest.TestCase):
    def setUp(self):
        self.box = Sandbox()
        fixture_repo(self.box)
        demo_manifest(self.box)

    def tearDown(self):
        self.box.close()

    def args(self, repo=None, **extra):
        base = ["check", "--repo", str(repo or self.box.root),
                "--assumptions", str(self.box.path("assumptions.json")),
                "--state", str(self.box.path(".tacit/state.json"))]
        for key, value in extra.items():
            if value is True:
                base.append("--" + key.replace("_", "-"))
            else:
                base += ["--" + key.replace("_", "-"), str(value)]
        return base

    def test_40_baseline_is_verified(self):
        code, out, err = self.box.cli(*self.args())
        self.assertEqual(code, 0, err)
        self.assertIn("state          verified", out)
        self.assertTrue(out.rstrip().endswith("exit=0"))

    def test_41_bump_produces_falsification_diff(self):
        self.box.cli(*self.args(apply=True))
        self.box.write("Dockerfile", "# syntax=docker/dockerfile:1.6\nFROM node:22-alpine AS build\n")
        code, out, err = self.box.cli(*self.args())
        self.assertEqual(code, 1, err)
        self.assertIn("FALSIFICATION DIFF", out)
        self.assertIn("previous_state  verified", out)
        self.assertIn("Dockerfile:2 changed from", out)
        self.assertIn("FROM node:22-alpine AS build", out)
        self.assertTrue(out.rstrip().endswith("exit=1"))

    def test_42_conflict_has_five_sources_and_block_policy(self):
        self.box.cli(*self.args(apply=True))
        self.box.write("Dockerfile", "FROM node:22-alpine AS build\n")
        code, out, err = self.box.cli(*self.args(format="json"))
        report = json.loads(out)
        conflicts = [c for c in report["conflicts"] if c["fact"] == "runtime.node.version"]
        self.assertEqual(len(conflicts), 1)
        self.assertEqual(conflicts[0]["policy"], "block")
        self.assertEqual(len(conflicts[0]["sources"]), 5)
        self.assertTrue(all(s["source_path"] and isinstance(s["line"], int) and s["line"] >= 1
                            for s in conflicts[0]["sources"]))

    def test_43_first_run_has_no_previous_state(self):
        code, out, err = self.box.cli(*self.args(format="json"))
        report = json.loads(out)
        self.assertEqual(report["history_events"][0]["previous_state"], None)
        self.assertEqual(report["history_events"][0]["kind"], "first_observation")

    def test_44_state_file_is_private_and_atomic(self):
        self.box.cli(*self.args(apply=True))
        state = self.box.path(".tacit/state.json")
        self.assertTrue(state.exists())
        self.assertEqual(os.stat(state).st_mode & 0o777, 0o600)
        leftovers = list(self.box.path(".tacit").glob(".tacit-tmp-*"))
        self.assertEqual(leftovers, [])

    def test_45_check_is_read_only_by_default(self):
        self.box.cli(*self.args(format="json"))
        self.assertFalse(self.box.path(".tacit/state.json").exists())

    def test_46_corrupt_state_is_exit_3(self):
        self.box.write(".tacit/state.json", "{not json")
        code, out, err = self.box.cli(*self.args())
        self.assertEqual(code, 3)
        self.assertEqual(parse_stderr(err)["category"], "state_corrupt")

    def test_47_tampered_checksum_is_exit_3(self):
        self.box.cli(*self.args(apply=True))
        path = self.box.path(".tacit/state.json")
        envelope = json.loads(path.read_text())
        envelope["payload"]["runs"] = []
        path.write_text(json.dumps(envelope))
        code, out, err = self.box.cli(*self.args())
        self.assertEqual(code, 3)
        self.assertEqual(parse_stderr(err)["category"], "state_corrupt")

    def test_48_resolved_conflict_count(self):
        self.box.cli(*self.args(apply=True))
        self.box.write("Dockerfile", "FROM node:22-alpine AS build\n")
        self.box.cli(*self.args(apply=True))
        self.box.write("Dockerfile", "FROM node:20 AS build\n")
        code, out, err = self.box.cli(*self.args(format="json"))
        report = json.loads(out)
        self.assertEqual(report["summary"]["conflicts_resolved"], 1)
        self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
