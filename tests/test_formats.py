"""Tests for text, JSON and SARIF renderers."""

import json
import unittest

from apiscan import __version__
from apiscan.formats import (
    FORMATS,
    SARIF_LEVELS,
    SARIF_SCHEMA,
    build_report,
    build_sarif,
    format_json,
    format_rules_text,
    format_sarif,
    format_text,
    render,
)
from apiscan.models import ScanResult
from apiscan.rules import RULES
from support import findings_for, openapi, op

PARTIAL = openapi(
    {"/admin/users": {"get": op(security=[])}},
    security=[{"bearerAuth": []}],
    components={"securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}}},
)

MEDIUM_ONLY = openapi(
    {"/admin/users": {"get": op(security=[])}},
    security=[{"bearerAuth": []}],
    components={"securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}}},
)


def result_for(doc, label="test.json"):
    return ScanResult(files_scanned=1, findings=tuple(findings_for(doc, label)))


def empty_result(files=1):
    return ScanResult(files_scanned=files, findings=())


class TextFormatTests(unittest.TestCase):
    def test_header_contains_tool_version_and_counts(self):
        text = format_text(result_for(PARTIAL))
        self.assertIn(f"apiscan {__version__}: scanned 1 file, 1 finding", text)
        self.assertIn("critical 0, high 0, medium 1, low 0", text)

    def test_finding_block_format(self):
        text = format_text(result_for(PARTIAL))
        self.assertIn(
            "[MEDIUM] API-006 Operation explicitly made public - test.json "
            "paths./admin/users.get.security",
            text,
        )

    def test_finding_block_contains_evidence_and_fix(self):
        finding = findings_for(PARTIAL)[0]
        text = format_text(result_for(PARTIAL))
        self.assertIn(f"  {finding.detail}", text)
        self.assertIn("Evidence: method=GET; path=/admin/users; security=[]", text)
        self.assertIn("Fix: Remove the open `security` override", text)

    def test_zero_findings_message(self):
        text = format_text(empty_result(1))
        self.assertIn("scanned 1 file, 0 findings", text)
        self.assertIn("No findings.", text)
        self.assertEqual(text.count("No findings."), 1)

    def test_plural_files(self):
        self.assertIn("scanned 4 files, 0 findings", format_text(empty_result(4)))

    def test_text_ends_with_newline(self):
        self.assertTrue(format_text(result_for(PARTIAL)).endswith("\n"))


class JsonFormatTests(unittest.TestCase):
    def test_report_top_level_keys(self):
        self.assertEqual(
            list(build_report(result_for(PARTIAL)).keys()),
            ["tool", "version", "files_scanned", "summary", "findings"],
        )

    def test_report_metadata(self):
        report = build_report(result_for(PARTIAL))
        self.assertEqual(report["tool"], "apiscan")
        self.assertEqual(report["version"], __version__)
        self.assertEqual(report["files_scanned"], 1)

    def test_summary_counts(self):
        self.assertEqual(
            build_report(result_for(PARTIAL))["summary"],
            {"total": 1, "critical": 0, "high": 0, "medium": 1, "low": 0},
        )

    def test_finding_shape(self):
        finding = build_report(result_for(PARTIAL))["findings"][0]
        self.assertEqual(
            list(finding.keys()),
            [
                "rule_id",
                "severity",
                "file",
                "location",
                "title",
                "detail",
                "remediation",
                "evidence",
            ],
        )
        self.assertEqual(finding["rule_id"], "API-006")
        self.assertEqual(finding["file"], "test.json")
        self.assertEqual(finding["location"], "paths./admin/users.get.security")

    def test_json_round_trip(self):
        text = format_json(result_for(PARTIAL))
        self.assertEqual(json.loads(text), build_report(result_for(PARTIAL)))
        self.assertTrue(text.endswith("\n"))

    def test_zero_findings_report(self):
        report = build_report(empty_result())
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["summary"]["total"], 0)


class SarifFormatTests(unittest.TestCase):
    def test_version_and_schema(self):
        log = build_sarif(result_for(PARTIAL))
        self.assertEqual(log["version"], "2.1.0")
        self.assertEqual(log["$schema"], SARIF_SCHEMA)
        self.assertIn("sarif-2.1.0", log["$schema"])

    def test_driver_metadata(self):
        driver = build_sarif(result_for(PARTIAL))["runs"][0]["tool"]["driver"]
        self.assertEqual(driver["name"], "apiscan")
        self.assertEqual(driver["version"], __version__)
        self.assertIn("github.com/Deelade/apiscan", driver["informationUri"])

    def test_all_catalog_rules_present(self):
        rules = build_sarif(result_for(PARTIAL))["runs"][0]["tool"]["driver"]["rules"]
        self.assertEqual(len(rules), 14)
        self.assertEqual([rule["id"] for rule in rules], [rule.id for rule in RULES])

    def test_rule_metadata_fields(self):
        rules = build_sarif(result_for(PARTIAL))["runs"][0]["tool"]["driver"]["rules"]
        for rule, catalog_rule in zip(rules, RULES):
            self.assertEqual(rule["id"], catalog_rule.id)
            self.assertEqual(rule["name"], catalog_rule.id)
            self.assertEqual(rule["shortDescription"]["text"], catalog_rule.title)
            self.assertEqual(rule["fullDescription"]["text"], catalog_rule.description)
            self.assertIn("Fix:", rule["help"]["text"])
            self.assertIn(
                rule["defaultConfiguration"]["level"], ("error", "warning", "note")
            )
            self.assertEqual(rule["properties"]["severity"], catalog_rule.severity)
            self.assertTrue(rule["properties"]["tags"])

    def test_security_severity_is_numeric(self):
        rules = build_sarif(result_for(PARTIAL))["runs"][0]["tool"]["driver"]["rules"]
        for rule in rules:
            value = float(rule["properties"]["security-severity"])
            self.assertGreater(value, 0.0)
            self.assertLessEqual(value, 10.0)

    def test_results_map_to_rule_indices(self):
        log = build_sarif(result_for(PARTIAL))
        rules = log["runs"][0]["tool"]["driver"]["rules"]
        results = log["runs"][0]["results"]
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["ruleId"], "API-006")
        self.assertEqual(rules[results[0]["ruleIndex"]]["id"], "API-006")

    def test_levels_follow_severity(self):
        log = build_sarif(result_for(PARTIAL))
        self.assertEqual(log["runs"][0]["results"][0]["level"], "warning")
        critical = result_for(
            openapi(
                {"/tasks": {"post": op()}},
                components={"securitySchemes": {"b": {"type": "http", "scheme": "bearer"}}},
            )
        )
        results = build_sarif(critical)["runs"][0]["results"]
        self.assertTrue(all(r["level"] == "error" for r in results if r["ruleId"] == "API-001"))
        low = result_for(
            openapi(
                {"/items": {"get": op()}},
                components={"securitySchemes": {"b": {"type": "http", "scheme": "bearer"}}},
                security=[{"b": []}],
            )
        )
        self.assertEqual(build_sarif(low)["runs"][0]["results"][0]["level"], "note")

    def test_level_mapping_table(self):
        self.assertEqual(
            SARIF_LEVELS,
            {"critical": "error", "high": "error", "medium": "warning", "low": "note"},
        )

    def test_result_message_and_location(self):
        result = build_sarif(result_for(PARTIAL))["runs"][0]["results"][0]
        self.assertTrue(
            result["message"]["text"].startswith("Operation explicitly made public:")
        )
        location = result["locations"][0]["physicalLocation"]
        self.assertEqual(location["artifactLocation"]["uri"], "test.json")
        self.assertEqual(location["region"]["startLine"], 1)

    def test_result_properties(self):
        result = build_sarif(result_for(PARTIAL))["runs"][0]["results"][0]
        self.assertEqual(result["properties"]["severity"], "medium")
        self.assertEqual(
            result["properties"]["location"], "paths./admin/users.get.security"
        )
        self.assertEqual(
            result["properties"]["evidence"],
            {"method": "GET", "path": "/admin/users", "security": []},
        )

    def test_zero_findings_has_empty_results(self):
        log = build_sarif(empty_result())
        self.assertEqual(log["runs"][0]["results"], [])
        self.assertEqual(len(log["runs"][0]["tool"]["driver"]["rules"]), 14)

    def test_format_sarif_is_valid_json(self):
        self.assertEqual(
            json.loads(format_sarif(result_for(PARTIAL))), build_sarif(result_for(PARTIAL))
        )


class RenderDispatchTests(unittest.TestCase):
    def test_formats_tuple(self):
        self.assertEqual(FORMATS, ("text", "json", "sarif"))

    def test_render_each_format(self):
        result = result_for(PARTIAL)
        self.assertEqual(render(result, "text"), format_text(result))
        self.assertEqual(render(result, "json"), format_json(result))
        self.assertEqual(render(result, "sarif"), format_sarif(result))

    def test_render_unknown_format_raises(self):
        with self.assertRaises(ValueError):
            render(result_for(PARTIAL), "xml")


class RulesTextTests(unittest.TestCase):
    def test_lists_every_rule_with_severity_and_fix(self):
        text = format_rules_text()
        self.assertEqual(text.count("Fix:"), len(RULES))
        for rule in RULES:
            self.assertIn(f"{rule.id}  {rule.severity}", text)
            self.assertIn(rule.title, text)

    def test_rules_text_ends_with_newline(self):
        self.assertTrue(format_rules_text().endswith("\n"))


if __name__ == "__main__":
    unittest.main()
