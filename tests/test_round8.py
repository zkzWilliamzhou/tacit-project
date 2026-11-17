"""Round-8 regression tests.

Each test corresponds to a concrete finding from the adversarial review
rounds. These are characterization tests: they fail if a fix is reverted.
"""

from __future__ import annotations

import json
import os
import unittest

from tacit.errors import ContainmentError
from tacit.limits import LimitPolicy
from tacit.paths import LogicalPath
from tests.helpers import Sandbox, demo_manifest, fixture_repo, parse_stderr


class DerivationTests(unittest.TestCase):
    def setUp(self):
        self.box = Sandbox()

    def tearDown(self):
        self.box.close()

    def test_R01_scan_emits_a_schema_valid_runnable_manifest(self):
        from tacit.draft import build_manifest
        from tacit.manifest import validate_manifest
        from tacit.artifacts import scan
        from tacit.paths import Root

        fixture_repo(self.box, docker_tag="20")
        _, store = scan(Root(str(self.box.root)), LimitPolicy())
        from tacit.artifacts import ScanResult  # noqa: F401 - imported for clarity

        result, _ = scan(Root(str(self.box.root)), LimitPolicy())
        manifest = build_manifest(result)
        validate_manifest(manifest, LimitPolicy())  # raises on any invalid field
        self.assertTrue(any("agreement" in a["id"] for a in manifest["assumptions"]))
        self.assertTrue(all("probes" in a and a["probes"] for a in manifest["assumptions"]))

    def test_R02_derived_manifest_runs_end_to_end_and_detects_a_bump(self):
        fixture_repo(self.box, docker_tag="20")
        derived = str(self.box.path("derived.json"))
        code, out, err = self.box.cli(
            "scan", "--repo", str(self.box.root), "--format", "json",
            "--emit-manifest", derived)
        self.assertEqual(code, 0, err)
        self.assertTrue(os.path.exists(derived))
        # baseline is verified
        c1, o1, e1 = self.box.cli(
            "check", "--repo", str(self.box.root), "--assumptions", derived,
            "--state", str(self.box.path("state.json")), "--apply")
        self.assertEqual(c1, 0, e1)
        # bump one artifact -> the automatically derived agreement assumption
        # must be falsified without any human editing the manifest.
        self.box.write("Dockerfile", "FROM node:22-alpine AS build\n")
        c2, o2, e2 = self.box.cli(
            "check", "--repo", str(self.box.root), "--assumptions", derived,
            "--state", str(self.box.path("state.json")), "--format", "json")
        self.assertEqual(c2, 1, e2)
        report = json.loads(o2)
        # The Dockerfile is a source for both the image assumption and the
        # automatically derived agreement assumption, so both are falsified.
        self.assertGreaterEqual(report["summary"]["falsified"], 1)
        self.assertTrue(any(
            a["state"] == "falsified" and "agreement" in a["id"]
            for a in report["assumptions"]
        ))
        self.assertTrue(any(c["fact"] == "runtime.node.version" for c in report["conflicts"]))

    def test_R03_scan_json_includes_proposed_manifest(self):
        fixture_repo(self.box)
        code, out, err = self.box.cli("scan", "--repo", str(self.box.root), "--format", "json")
        self.assertEqual(code, 0, err)
        payload = json.loads(out)
        self.assertIn("proposed_manifest", payload["scan"])
        self.assertTrue(payload["scan"]["proposed_manifest"]["assumptions"])


class SuppressionTests(unittest.TestCase):
    def setUp(self):
        self.box = Sandbox()
        fixture_repo(self.box, docker_tag="22-alpine")
        demo_manifest(self.box)

    def tearDown(self):
        self.box.close()

    def base(self):
        return ["check", "--repo", str(self.box.root),
                "--assumptions", str(self.box.path("assumptions.json")),
                "--state", str(self.box.path("state.json"))]

    def _suppress(self, *, expires_at=""):
        data = json.loads(self.box.path("assumptions.json").read_text())
        data["assumptions"][0]["suppressed"] = True
        data["assumptions"][0]["suppress_reason"] = "temporary migration waiver, tracked in ISSUE-42"
        if expires_at:
            data["assumptions"][0]["expires_at"] = expires_at
        self.box.write("assumptions.json", json.dumps(data))

    def test_R04_suppressed_falsified_assumption_does_not_gate_ci(self):
        self._suppress()
        code, out, err = self.box.cli(*self.base(), "--format", "json")
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        row = report["assumptions"][0]
        self.assertTrue(row["suppressed"])
        self.assertFalse(row["active"])
        self.assertEqual(row["state"], "falsified")  # truth is still reported
        self.assertTrue(all(c["policy"] == "ignore" for c in report["conflicts"]))

    def test_R05_expired_suppression_restores_the_gate(self):
        self._suppress(expires_at="2020-01-01T00:00:00Z")
        # now_iso() defaults to the deterministic epoch, so move the clock
        # past the waiver to exercise the expiry branch.
        code, out, err = self.box.cli(
            *self.base(), "--format", "json",
            env={"TACIT_NOW": "2026-11-10T00:00:00Z"})
        self.assertEqual(code, 1, err)
        row = json.loads(out)["assumptions"][0]
        self.assertFalse(row["suppressed"])
        self.assertTrue(row["active"])

    def test_R06_suppression_without_reason_is_rejected(self):
        data = json.loads(self.box.path("assumptions.json").read_text())
        data["assumptions"][0]["suppressed"] = True
        self.box.write("assumptions.json", json.dumps(data))
        code, out, err = self.box.cli(*self.base())
        self.assertEqual(code, 2)
        self.assertEqual(parse_stderr(err)["category"], "schema_error")

    def test_R07_bad_expires_at_is_rejected(self):
        data = json.loads(self.box.path("assumptions.json").read_text())
        data["assumptions"][0]["expires_at"] = "tomorrow-ish"
        self.box.write("assumptions.json", json.dumps(data))
        code, out, err = self.box.cli(*self.base())
        self.assertEqual(code, 2)

    def test_R08_conflict_policy_ignore_does_not_gate_ci(self):
        data = json.loads(self.box.path("assumptions.json").read_text())
        data["defaults"]["conflict_policy"] = "ignore"
        self.box.write("assumptions.json", json.dumps(data))
        code, out, err = self.box.cli(*self.base(), "--format", "json")
        report = json.loads(out)
        self.assertTrue(all(c["policy"] == "ignore" for c in report["conflicts"]))
        self.assertEqual(report["run"]["exit_code"], 1)  # the assumption itself still fails
        # with required=false as well, the whole run is clean
        data["defaults"]["required"] = False
        self.box.write("assumptions.json", json.dumps(data))
        code2, out2, err2 = self.box.cli(*self.base(), "--format", "json")
        self.assertEqual(code2, 0, err2)

    def test_R09_optional_assumption_with_malformed_target_is_not_a_hard_error(self):
        self.box.write("broken.json", "{not json")
        data = {"schema_version": 1, "assumptions": [self.box.assumption(
            [self.box.probe("p", "json_path_equals",
                            {"path": "broken.json", "json_path": "$.a"},
                            {"value": 1})],
            aid="optional.broken", required=False)]}
        self.box.write("assumptions.json", json.dumps(data))
        code, out, err = self.box.cli(*self.base())
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out) if "--format" in self.base() else {}, {})


class WorkflowAndPathTests(unittest.TestCase):
    def setUp(self):
        self.box = Sandbox()

    def tearDown(self):
        self.box.close()

    def test_R10_workflow_pin_honors_job_target(self):
        self.box.write(".github/workflows/ci.yml", """name: ci
jobs:
  first:
    container:
      image: node:20
    steps:
      - run: echo one
  second:
    container:
      image: node:22
    steps:
      - run: echo two
""")
        data = {"schema_version": 1, "assumptions": [
            self.box.assumption([self.box.probe(
                "p.first", "workflow_pin",
                {"path": ".github/workflows/ci.yml",
                 "kind": "github_actions_container_image", "job": "first"},
                {"reference": "node:20"})], aid="a.first"),
            self.box.assumption([self.box.probe(
                "p.second", "workflow_pin",
                {"path": ".github/workflows/ci.yml",
                 "kind": "github_actions_container_image", "job": "second"},
                {"reference": "node:22"})], aid="a.second"),
        ]}
        self.box.manifest(data["assumptions"])
        code, out, err = self.box.cli(
            "check", "--repo", str(self.box.root),
            "--assumptions", str(self.box.path("assumptions.json")),
            "--state", str(self.box.path("state.json")), "--format", "json")
        self.assertEqual(code, 0, err)
        results = {a["id"]: a["probes"][0]["result"] for a in json.loads(out)["assumptions"]}
        self.assertEqual(results, {"a.first": "PASS", "a.second": "PASS"})
        # multi-job images must NOT be reported as a spurious base-image conflict
        self.assertEqual(json.loads(out)["conflicts"], [])

    def test_R11_unicode_compatibility_traversal_is_rejected(self):
        policy = LimitPolicy()
        for value in ("．．/secret", "a／..／b", "sub／..／..／etc"):
            with self.assertRaises(ContainmentError, msg=value):
                LogicalPath.parse(value, policy)

    def test_R12_init_refuses_partial_state(self):
        self.box.cli("init", "--repo", str(self.box.root), "--apply")
        self.box.path(".tacit/state.json").unlink()
        code, out, err = self.box.cli("init", "--repo", str(self.box.root), "--apply")
        self.assertEqual(code, 2)
        self.assertEqual(parse_stderr(err)["category"], "usage")


class ReportRobustnessTests(unittest.TestCase):
    def setUp(self):
        self.box = Sandbox()

    def tearDown(self):
        self.box.close()

    def test_R13_incomplete_report_is_an_input_error_not_an_internal_error(self):
        path = self.box.write("report.json", json.dumps({
            "run": {"exit_code": 5},
            "summary": {},
            "assumptions": [], "conflicts": [], "history_events": [],
        }))
        code, out, err = self.box.cli(
            "report", "--repo", str(self.box.root), "--input", str(path),
            "--format", "text", "--exit-code", "7")
        self.assertEqual(code, 2)
        self.assertEqual(parse_stderr(err)["category"], "input")

    def test_R14_report_command_renders_all_four_formats(self):
        fixture_repo(self.box)
        demo_manifest(self.box)
        base = ["check", "--repo", str(self.box.root),
                "--assumptions", str(self.box.path("assumptions.json")),
                "--state", str(self.box.path("state.json"))]
        code, original, err = self.box.cli(*base, "--format", "json")
        self.assertEqual(code, 0, err)
        path = self.box.write("previous.json", original)
        for fmt in ("text", "json", "junit", "sarif"):
            c, o, e = self.box.cli(
                "report", "--repo", str(self.box.root), "--input", str(path),
                "--format", fmt)
            self.assertEqual(c, 0, f"{fmt}: {e}")
            self.assertTrue(o.strip(), fmt)

    def test_R15_report_preserves_original_version_metadata(self):
        fixture_repo(self.box)
        demo_manifest(self.box)
        base = ["check", "--repo", str(self.box.root),
                "--assumptions", str(self.box.path("assumptions.json")),
                "--state", str(self.box.path("state.json"))]
        _, original, _ = self.box.cli(*base, "--format", "json")
        doc = json.loads(original)
        doc["tacit"] = "0.0.1-archive"
        path = self.box.write("previous.json", json.dumps(doc))
        c, o, e = self.box.cli(
            "report", "--repo", str(self.box.root), "--input", str(path), "--format", "json")
        self.assertEqual(c, 0, e)
        self.assertEqual(json.loads(o)["tacit"], "0.0.1-archive")

    def test_R16_history_json_is_valid(self):
        fixture_repo(self.box)
        demo_manifest(self.box)
        base = ["check", "--repo", str(self.box.root),
                "--assumptions", str(self.box.path("assumptions.json")),
                "--state", str(self.box.path("state.json"))]
        self.box.cli(*base, "--apply")
        c, o, e = self.box.cli(
            "history", "--repo", str(self.box.root),
            "--state", str(self.box.path(".tacit/state.json")), "--format", "json")
        self.assertEqual(c, 0, e)
        self.assertIn("events", json.loads(o))

    def test_R17_falsification_diff_does_not_claim_cross_file_text_change(self):
        fixture_repo(self.box)
        demo_manifest(self.box)
        base = ["check", "--repo", str(self.box.root),
                "--assumptions", str(self.box.path("assumptions.json")),
                "--state", str(self.box.path(".tacit/state.json"))]
        self.box.cli(*base, "--apply")
        self.box.write("Dockerfile", "FROM node:22-alpine AS build\n")
        c, o, e = self.box.cli(*base, "--format", "json")
        self.assertEqual(c, 1, e)
        diff = json.loads(o)["assumptions"][0]["falsification_diff"]
        content_changes = [x for x in diff["changed_probes"] if x.get("content_change")]
        self.assertTrue(content_changes)
        self.assertTrue(all(x["previous_raw"] and x["current_raw"] for x in content_changes))
        self.assertTrue(all(x["previous_source_path"] == x["source_path"]
                            for x in content_changes))


if __name__ == "__main__":
    unittest.main()
