"""Output contracts, CLI ergonomics, determinism, golden transcripts."""

from __future__ import annotations

import json
import os
import unittest
from xml.etree import ElementTree

from tests.helpers import REPO_ROOT, Sandbox, demo_manifest, fixture_repo, parse_stderr


class OutputTests(unittest.TestCase):
    def setUp(self):
        self.box = Sandbox()
        fixture_repo(self.box, docker_tag="22-alpine")
        demo_manifest(self.box)
        self.base = ["check", "--repo", str(self.box.root),
                     "--assumptions", str(self.box.path("assumptions.json")),
                     "--state", str(self.box.path(".tacit/state.json"))]
        # persist a verified baseline first so a diff exists
        self.box.write("Dockerfile", "# syntax=docker/dockerfile:1.6\nFROM node:20 AS build\n")
        self.box.cli(*self.base, "--apply")
        self.box.write("Dockerfile", "# syntax=docker/dockerfile:1.6\nFROM node:22-alpine AS build\n")

    def tearDown(self):
        self.box.close()

    def test_O01_json_report_parses_and_has_sections(self):
        code, out, err = self.box.cli(*self.base, "--format", "json")
        self.assertEqual(code, 1, err)
        report = json.loads(out)
        for key in ("tacit", "schema_version", "run", "summary", "assumptions",
                    "conflicts", "history_events", "limits", "redactions"):
            self.assertIn(key, report)
        self.assertEqual(report["run"]["exit_code"], 1)
        self.assertEqual(report["summary"]["falsified"], 1)

    def test_O02_summary_counts_match_assumption_rows(self):
        code, out, err = self.box.cli(*self.base, "--format", "json")
        report = json.loads(out)
        for state in ("documented", "checked", "verified", "falsified", "unknown"):
            self.assertEqual(report["summary"][state],
                             sum(1 for a in report["assumptions"] if a["state"] == state))

    def test_O03_junit_is_well_formed_with_counts(self):
        code, out, err = self.box.cli(*self.base, "--format", "junit")
        self.assertEqual(code, 1, err)
        root = ElementTree.fromstring(out)
        suite = root.find("testsuite")
        self.assertEqual(suite.get("tests"), "1")
        self.assertEqual(suite.get("failures"), "1")
        self.assertEqual(suite.get("errors"), "0")
        self.assertIsNotNone(suite.find("testcase/failure"))

    def test_O04_sarif_has_required_fields(self):
        code, out, err = self.box.cli(*self.base, "--format", "sarif")
        report = json.loads(out)
        self.assertEqual(report["version"], "2.1.0")
        driver = report["runs"][0]["tool"]["driver"]
        self.assertEqual(driver["name"], "tacit")
        self.assertTrue(driver["rules"])
        self.assertTrue(report["runs"][0]["results"])
        result = report["runs"][0]["results"][0]
        self.assertIn("ruleId", result)
        self.assertIn("message", result)
        self.assertIn("partialFingerprints", result)
        location = result["locations"][0]["physicalLocation"]
        self.assertIn("artifactLocation", location)
        self.assertIn("startLine", location["region"])

    def test_O05_text_report_ends_with_exit_code(self):
        code, out, err = self.box.cli(*self.base)
        self.assertTrue(out.rstrip().endswith("exit=1"))
        self.assertEqual(out.count("exit=1"), 1)

    def test_O06_text_report_keeps_file_line_lineage(self):
        code, out, err = self.box.cli(*self.base)
        self.assertIn("Dockerfile:2", out)
        self.assertIn(".github/workflows/ci.yml:9", out)
        self.assertIn("package.json:1", out)

    def test_O07_report_command_does_not_rerun_probes(self):
        code, original, err = self.box.cli(*self.base, "--format", "json")
        report_path = self.box.write("previous.json", original)
        code2, rendered, err2 = self.box.cli(
            "report", "--repo", str(self.box.root), "--input", str(report_path), "--format", "json")
        self.assertEqual(code2, 1, err2)
        self.assertEqual(json.loads(rendered)["run"]["run_id"],
                         json.loads(original)["run"]["run_id"])

    def test_O08_report_exit_code_override(self):
        code, original, err = self.box.cli(*self.base, "--format", "json")
        path = self.box.write("previous.json", original)
        code2, out, err2 = self.box.cli(
            "report", "--repo", str(self.box.root), "--input", str(path),
            "--format", "text", "--exit-code", "7")
        self.assertEqual(code2, 7)

    def test_O09_all_formats_are_deterministic(self):
        for fmt in ("text", "json", "junit", "sarif"):
            c1, o1, e1 = self.box.cli(*self.base, "--format", fmt)
            c2, o2, e2 = self.box.cli(*self.base, "--format", fmt)
            self.assertEqual((c1, o1, e1), (c2, o2, e2), fmt)

    def test_O10_run_id_changes_when_content_changes(self):
        c1, o1, _ = self.box.cli(*self.base, "--format", "json")
        self.box.write(".nvmrc", "20.18.0\n")
        c2, o2, _ = self.box.cli(*self.base, "--format", "json")
        self.assertNotEqual(json.loads(o1)["run"]["run_id"], json.loads(o2)["run"]["run_id"])

    def test_O11_out_file_matches_stdout_bytes(self):
        c1, o1, _ = self.box.cli(*self.base, "--format", "json")
        out_path = self.box.path("report.json")
        c2, o2, e2 = self.box.cli(*self.base, "--format", "json", "--out", str(out_path))
        self.assertEqual(c1, c2)
        self.assertEqual(o1, out_path.read_text())

    def test_O12_history_shows_persisted_transitions(self):
        self.box.cli(*self.base, "--apply")
        code, out, err = self.box.cli(
            "history", "--repo", str(self.box.root),
            "--state", str(self.box.path(".tacit/state.json")))
        self.assertEqual(code, 0, err)
        self.assertIn("verified -> falsified", out)

    def test_O13_schema_command_prints_versioned_schemas(self):
        for name in ("assumption", "state", "report"):
            code, out, err = self.box.cli("schema", "--name", name)
            self.assertEqual(code, 0, err)
            self.assertIn('"$schema"', out)


class CLITests(unittest.TestCase):
    def setUp(self):
        self.box = Sandbox()

    def tearDown(self):
        self.box.close()

    def test_O14_init_is_read_only_without_apply(self):
        code, out, err = self.box.cli("init", "--repo", str(self.box.root))
        self.assertEqual(code, 0, err)
        self.assertFalse(self.box.path("assumptions.json").exists())
        self.assertFalse(self.box.path(".tacit/state.json").exists())

    def test_O15_init_apply_creates_valid_manifest_and_state(self):
        code, out, err = self.box.cli("init", "--repo", str(self.box.root), "--apply")
        self.assertEqual(code, 0, err)
        self.assertTrue(self.box.path("assumptions.json").exists())
        state = json.loads(self.box.path(".tacit/state.json").read_text())
        self.assertEqual(state["tool"], "tacit")
        code2, _, err2 = self.box.cli(
            "check", "--repo", str(self.box.root),
            "--assumptions", str(self.box.path("assumptions.json")),
            "--state", str(self.box.path(".tacit/state.json")))
        self.assertIn(code2, (0, 1), err2)

    def test_O16_init_force_does_not_bypass_containment(self):
        self.box.cli("init", "--repo", str(self.box.root), "--apply")
        code, out, err = self.box.cli("init", "--repo", str(self.box.root), "--apply", "--force")
        self.assertEqual(code, 0, err)
        # A hostile manifest is still refused by validation.
        self.box.write("assumptions.json", '{"schema_version":1,"assumptions":[],"command":"x"}')
        code2, _, err2 = self.box.cli(
            "check", "--repo", str(self.box.root),
            "--assumptions", str(self.box.path("assumptions.json")),
            "--state", str(self.box.path(".tacit/state.json")))
        self.assertEqual(code2, 2)

    def test_O17_mutually_exclusive_write_flags(self):
        fixture_repo(self.box)
        demo_manifest(self.box)
        code, out, err = self.box.cli(
            "check", "--repo", str(self.box.root),
            "--assumptions", str(self.box.path("assumptions.json")),
            "--apply", "--no-write")
        self.assertEqual(code, 2)

    def test_O18_missing_manifest_is_exit_2(self):
        code, out, err = self.box.cli(
            "check", "--repo", str(self.box.root),
            "--assumptions", str(self.box.path("nope.json")))
        self.assertEqual(code, 2)
        self.assertEqual(parse_stderr(err)["category"], "input")

    def test_O19_invalid_schema_version_is_exit_2(self):
        self.box.write("assumptions.json", '{"schema_version":99,"assumptions":[]}')
        code, out, err = self.box.cli(
            "check", "--repo", str(self.box.root),
            "--assumptions", str(self.box.path("assumptions.json")))
        self.assertEqual(code, 2)
        self.assertEqual(parse_stderr(err)["category"], "schema_error")

    def test_O20_scan_globs_change_files_actually_read(self):
        fixture_repo(self.box)
        c1, o1, e1 = self.box.cli("scan", "--repo", str(self.box.root), "--format", "json")
        c2, o2, e2 = self.box.cli("scan", "--repo", str(self.box.root), "--format", "json",
                                  "--include-glob", "Dockerfile")
        self.assertGreater(json.loads(o1)["scan"]["files_scanned"],
                           json.loads(o2)["scan"]["files_scanned"])
        self.assertEqual(json.loads(o2)["scan"]["files_scanned"], 1)

    def test_O21_scan_emits_evidence_with_real_lineage(self):
        fixture_repo(self.box)
        code, out, err = self.box.cli("scan", "--repo", str(self.box.root), "--format", "json")
        evidence = json.loads(out)["scan"]["evidence"]
        self.assertTrue(evidence)
        self.assertTrue(all(e["line"] >= 1 and e["source_path"] for e in evidence))
        self.assertTrue(any(e["source_path"] == "Dockerfile" and e["line"] == 2 for e in evidence))

    def test_O22_dash_separator_and_dash_leading_filename(self):
        self.box.write("-weird.txt", "hello\n")
        data = {"schema_version": 1, "assumptions": [self.box.assumption([
            self.box.probe("p", "file_contains", {"path": "-weird.txt"}, {"pattern": "hello"})])]}
        self.box.write("assumptions.json", json.dumps(data))
        code, out, err = self.box.cli(
            "check", "--repo", str(self.box.root), "--",
            "--assumptions", str(self.box.path("assumptions.json")),
            "--state", str(self.box.path("state.json")))
        # argparse treats the trailing tokens as positionals after --, so this
        # is a usage error, not an option-injection escape.
        self.assertEqual(code, 2)

    def test_O23_unknown_format_rejected_by_argparse(self):
        code, out, err = self.box.cli("scan", "--repo", str(self.box.root), "--format", "xml")
        self.assertEqual(code, 2)

    def test_O24_version_flag(self):
        code, out, err = self.box.cli("--version")
        self.assertEqual(code, 0)
        self.assertIn("tacit", out)


class GoldenTranscriptTests(unittest.TestCase):
    def test_O25_golden_transcripts_are_byte_identical(self):
        golden = REPO_ROOT / "golden"
        if not (golden / "baseline_check.json").exists():
            self.skipTest("golden set not captured yet")
        box = Sandbox()
        old_now = os.environ.get("TACIT_NOW")
        os.environ["TACIT_NOW"] = "2026-11-10T09:14:02Z"
        try:
            fixture_repo(box, docker_tag="22-alpine")
            demo_manifest(box)
            base = ["check", "--repo", str(box.root),
                    "--assumptions", str(box.path("assumptions.json")),
                    "--state", str(box.path(".tacit/state.json"))]
            box.write("Dockerfile", "# syntax=docker/dockerfile:1.6\nFROM node:20 AS build\n")
            box.cli(*base, "--apply")
            box.write("Dockerfile", "# syntax=docker/dockerfile:1.6\nFROM node:22-alpine AS build\n")
            for fmt, filename in (("text", "baseline_check.txt"), ("json", "baseline_check.json"),
                                  ("junit", "baseline_check.xml"), ("sarif", "baseline_check.sarif")):
                code, out, err = box.cli(*base, "--format", fmt)
                expected = (golden / filename).read_text()
                # repository path is the only environment-dependent field
                normalized = out.replace(str(box.root), "/GOLDEN_REPO")
                self.assertEqual(normalized, expected, filename)
        finally:
            box.close()
            if old_now is None:
                os.environ.pop("TACIT_NOW", None)
            else:
                os.environ["TACIT_NOW"] = old_now


if __name__ == "__main__":
    unittest.main()
