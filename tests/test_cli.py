"""End-to-end tests for the command line interface."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"
ALL_RULE_IDS = [f"API-{index:03d}" for index in range(1, 15)]


def run_cli(*args):
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, "-m", "apiscan", *args],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
    )


class VersionAndHelpTests(unittest.TestCase):
    def test_version_flag(self):
        proc = run_cli("--version")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.strip(), "apiscan 1.0.0")

    def test_no_arguments_is_usage_error(self):
        proc = run_cli()
        self.assertEqual(proc.returncode, 2)
        self.assertIn("usage:", proc.stderr)


class ExampleScanTests(unittest.TestCase):
    def test_good_spec_exits_zero(self):
        proc = run_cli("scan", "examples/good.json")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("scanned 1 file, 0 findings", proc.stdout)
        self.assertIn("No findings.", proc.stdout)

    def test_no_auth_spec_exits_one(self):
        proc = run_cli("scan", "examples/no-auth.json")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("scanned 1 file, 6 findings", proc.stdout)
        self.assertIn("critical 1, high 3, medium 0, low 2", proc.stdout)
        self.assertIn("[CRITICAL] API-001 No authentication scheme defined", proc.stdout)

    def test_query_keys_spec_exits_one(self):
        proc = run_cli("scan", "examples/query-keys.json")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("scanned 1 file, 5 findings", proc.stdout)
        self.assertIn("high 2, medium 2, low 1", proc.stdout)
        self.assertIn("[HIGH] API-004 Credential passed in a query parameter", proc.stdout)

    def test_http_sensitive_spec_exits_one(self):
        proc = run_cli("scan", "examples/http-sensitive.json")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("scanned 1 file, 9 findings", proc.stdout)
        self.assertIn("high 3, medium 4, low 2", proc.stdout)
        self.assertIn("[HIGH] API-007 Plain HTTP server URL", proc.stdout)

    def test_spec_option_works(self):
        proc = run_cli("scan", "--spec", "examples/good.json")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("No findings.", proc.stdout)

    def test_spec_option_before_format(self):
        proc = run_cli("scan", "--spec", "examples/query-keys.json", "--format", "json")
        self.assertEqual(proc.returncode, 1)
        report = json.loads(proc.stdout)
        self.assertEqual(report["summary"]["total"], 5)

    def test_positional_and_spec_option_together_is_error(self):
        proc = run_cli(
            "scan", "examples/good.json", "--spec", "examples/good.json"
        )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("not both", proc.stderr)

    def test_missing_spec_is_usage_error(self):
        proc = run_cli("scan")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("a spec file is required", proc.stderr)


class ThresholdTests(unittest.TestCase):
    def test_query_keys_critical_threshold_passes(self):
        proc = run_cli(
            "scan", "examples/query-keys.json", "--min-severity", "critical"
        )
        self.assertEqual(proc.returncode, 0)
        self.assertIn("5 findings", proc.stdout)

    def test_query_keys_medium_threshold_fails(self):
        proc = run_cli(
            "scan", "examples/query-keys.json", "--min-severity", "medium"
        )
        self.assertEqual(proc.returncode, 1)

    def test_no_auth_critical_threshold_fails(self):
        proc = run_cli(
            "scan", "examples/no-auth.json", "--min-severity", "critical"
        )
        self.assertEqual(proc.returncode, 1)

    def test_no_auth_low_threshold_fails(self):
        proc = run_cli("scan", "examples/no-auth.json", "--min-severity", "low")
        self.assertEqual(proc.returncode, 1)

    def test_medium_only_spec(self):
        doc = {
            "openapi": "3.0.3",
            "info": {"title": "Test", "version": "1.0.0"},
            "security": [{"bearerAuth": []}],
            "components": {
                "securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}}
            },
            "paths": {
                "/admin/users": {
                    "get": {
                        "security": [],
                        "responses": {"200": {"description": "OK"}},
                    }
                }
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "medium.json"
            path.write_text(json.dumps(doc), encoding="utf-8")
            default = run_cli("scan", str(path))
            medium = run_cli("scan", str(path), "--min-severity", "medium")
            low = run_cli("scan", str(path), "--min-severity", "low")
        self.assertEqual(default.returncode, 0)
        self.assertIn("API-006", default.stdout)
        self.assertEqual(medium.returncode, 1)
        self.assertEqual(low.returncode, 1)


class ReportOutputTests(unittest.TestCase):
    def test_json_format_stdout(self):
        proc = run_cli("scan", "examples/http-sensitive.json", "--format", "json")
        self.assertEqual(proc.returncode, 1)
        report = json.loads(proc.stdout)
        self.assertEqual(report["tool"], "apiscan")
        self.assertEqual(report["summary"]["total"], 9)
        self.assertEqual(len(report["findings"]), 9)

    def test_json_format_clean_spec(self):
        proc = run_cli("scan", "examples/good.json", "--format", "json")
        self.assertEqual(proc.returncode, 0)
        report = json.loads(proc.stdout)
        self.assertEqual(
            report["summary"],
            {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0},
        )
        self.assertEqual(report["findings"], [])

    def test_sarif_format_stdout(self):
        proc = run_cli("scan", "examples/no-auth.json", "--format", "sarif")
        self.assertEqual(proc.returncode, 1)
        log = json.loads(proc.stdout)
        self.assertEqual(log["version"], "2.1.0")
        self.assertEqual(len(log["runs"][0]["tool"]["driver"]["rules"]), 14)
        self.assertEqual(len(log["runs"][0]["results"]), 6)

    def test_sarif_to_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "report.sarif"
            proc = run_cli(
                "scan",
                "examples/query-keys.json",
                "--format",
                "sarif",
                "-o",
                str(out),
            )
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(proc.stdout, "")
            log = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(log["version"], "2.1.0")
        self.assertEqual(len(log["runs"][0]["results"]), 5)

    def test_output_to_missing_directory_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "nope" / "report.txt"
            proc = run_cli("scan", "examples/good.json", "-o", str(out))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("cannot write", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_unknown_format_is_usage_error(self):
        proc = run_cli("scan", "examples/good.json", "--format", "xml")
        self.assertEqual(proc.returncode, 2)


class ErrorHandlingTests(unittest.TestCase):
    def test_missing_file_exits_two(self):
        proc = run_cli("scan", "examples/does-not-exist.json")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("apiscan: error:", proc.stderr)
        self.assertIn("cannot read file", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_invalid_json_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            bad.write_text("{ not json", encoding="utf-8")
            proc = run_cli("scan", str(bad))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("invalid JSON", proc.stderr)
        self.assertEqual(proc.stdout, "")

    def test_unsupported_document_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "plain.json"
            path.write_text(json.dumps({"hello": "world"}), encoding="utf-8")
            proc = run_cli("scan", str(path))
        self.assertEqual(proc.returncode, 2)
        self.assertIn("not an OpenAPI or Swagger document", proc.stderr)

    def test_directory_exits_two(self):
        proc = run_cli("scan", "examples")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("cannot read file", proc.stderr)
        self.assertEqual(proc.stdout, "")


class RulesCommandTests(unittest.TestCase):
    def test_rules_command_lists_all_rules(self):
        proc = run_cli("rules")
        self.assertEqual(proc.returncode, 0)
        for rule_id in ALL_RULE_IDS:
            self.assertEqual(proc.stdout.count(rule_id), 1, rule_id)
        self.assertIn("No authentication scheme defined", proc.stdout)
        self.assertIn("Fix:", proc.stdout)

    def test_rules_command_has_one_fix_per_rule(self):
        proc = run_cli("rules")
        self.assertEqual(proc.stdout.count("Fix:"), 14)


if __name__ == "__main__":
    unittest.main()
