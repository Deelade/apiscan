"""Tests for authentication, authorization and scheme rules."""

import unittest

from apiscan.models import SEVERITY_RANK
from support import bearer_schemes, findings_for, ids, only, op, openapi, swagger

def protected_openapi(paths, **extra):
    doc = openapi(
        paths,
        security=[{"bearerAuth": []}],
        components={"securitySchemes": bearer_schemes()},
    )
    doc.update(extra)
    return doc


class AuthSchemeRuleTests(unittest.TestCase):
    def test_api001_fires_without_components(self):
        findings = only(findings_for(openapi({"/users": {"get": op()}})), "API-001")
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.severity, "critical")
        self.assertEqual(finding.location, "components.securitySchemes")
        self.assertEqual(finding.file, "test.json")
        self.assertEqual(finding.evidence["security_schemes"], 0)
        self.assertEqual(finding.evidence["spec_version"], "3.0.3")
        self.assertEqual(finding.evidence["dialect"], "openapi3")
        self.assertIn("no authentication scheme", finding.detail)

    def test_api001_fires_with_empty_schemes(self):
        doc = openapi({}, components={"securitySchemes": {}})
        self.assertEqual(len(only(findings_for(doc), "API-001")), 1)

    def test_api001_uses_swagger_definitions_location(self):
        doc = swagger({}, securityDefinitions={})
        findings = only(findings_for(doc), "API-001")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].location, "securityDefinitions")
        self.assertEqual(findings[0].evidence["dialect"], "swagger2")

    def test_api001_absent_when_scheme_is_defined(self):
        doc = openapi({}, components={"securitySchemes": bearer_schemes()})
        self.assertEqual(only(findings_for(doc), "API-001"), [])

    def test_api001_absent_for_swagger_definitions(self):
        doc = swagger({}, securityDefinitions={"apiKey": {"type": "apiKey", "in": "header", "name": "X-Key"}})
        self.assertEqual(only(findings_for(doc), "API-001"), [])


class GlobalSecurityRuleTests(unittest.TestCase):
    def test_api002_fires_when_security_missing(self):
        doc = openapi({}, components={"securitySchemes": bearer_schemes()})
        findings = only(findings_for(doc), "API-002")
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.severity, "high")
        self.assertEqual(finding.location, "security")
        self.assertFalse(finding.evidence["present"])
        self.assertIsNone(finding.evidence["global_security"])
        self.assertIn("Global `security` is missing", finding.detail)

    def test_api002_fires_when_security_empty_array(self):
        doc = openapi({}, components={"securitySchemes": bearer_schemes()}, security=[])
        findings = only(findings_for(doc), "API-002")
        self.assertEqual(len(findings), 1)
        self.assertTrue(findings[0].evidence["present"])
        self.assertIn("empty array", findings[0].detail)

    def test_api002_fires_when_security_has_empty_requirement(self):
        doc = openapi({}, components={"securitySchemes": bearer_schemes()}, security=[{}])
        findings = only(findings_for(doc), "API-002")
        self.assertEqual(len(findings), 1)
        self.assertIn("empty requirement", findings[0].detail)
        self.assertEqual(findings[0].evidence["global_security"], [{}])

    def test_api002_fires_when_mixed_with_empty_requirement(self):
        doc = openapi(
            {},
            components={"securitySchemes": bearer_schemes()},
            security=[{"bearerAuth": []}, {}],
        )
        self.assertEqual(len(only(findings_for(doc), "API-002")), 1)

    def test_api002_absent_when_protected(self):
        doc = protected_openapi({})
        self.assertEqual(only(findings_for(doc), "API-002"), [])

    def test_api002_absent_with_oauth2_requirement(self):
        doc = openapi({}, security=[{"oauth2": ["read"]}])
        self.assertEqual(only(findings_for(doc), "API-002"), [])


class UnauthenticatedWriteRuleTests(unittest.TestCase):
    def test_api003_fires_for_post_inheriting_open_default(self):
        doc = openapi({"/tasks": {"post": op()}})
        findings = only(findings_for(doc), "API-003")
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.severity, "high")
        self.assertEqual(finding.location, "paths./tasks.post")
        self.assertEqual(finding.evidence["method"], "POST")
        self.assertEqual(finding.evidence["path"], "/tasks")
        self.assertTrue(finding.evidence["inherited"])
        self.assertIsNone(finding.evidence["security"])
        self.assertIn("inherits the open default security", finding.detail)

    def test_api003_fires_for_all_write_methods(self):
        doc = openapi(
            {
                "/items": {
                    "post": op(),
                    "put": op(),
                    "patch": op(),
                    "delete": op(),
                }
            }
        )
        findings = only(findings_for(doc), "API-003")
        self.assertEqual(len(findings), 4)
        self.assertEqual(
            sorted(f.evidence["method"] for f in findings),
            ["DELETE", "PATCH", "POST", "PUT"],
        )

    def test_api003_absent_for_read_methods(self):
        doc = openapi({"/items": {"get": op(), "head": op(), "options": op()}})
        self.assertEqual(only(findings_for(doc), "API-003"), [])

    def test_api003_fires_when_operation_sets_empty_security(self):
        doc = protected_openapi({"/items": {"post": op(security=[])}})
        findings = only(findings_for(doc), "API-003")
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.location, "paths./items.post.security")
        self.assertFalse(finding.evidence["inherited"])
        self.assertEqual(finding.evidence["security"], [])
        self.assertIn("sets an open `security` requirement", finding.detail)

    def test_api003_fires_when_operation_sets_empty_requirement(self):
        doc = protected_openapi({"/items": {"delete": op(security=[{}])}})
        self.assertEqual(len(only(findings_for(doc), "API-003")), 1)

    def test_api003_absent_when_operation_requires_auth(self):
        doc = protected_openapi(
            {"/items": {"post": op(security=[{"bearerAuth": []}])}}
        )
        self.assertEqual(only(findings_for(doc), "API-003"), [])

    def test_api003_fires_for_swagger_write(self):
        doc = swagger({"/orders": {"post": op()}})
        findings = only(findings_for(doc), "API-003")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].location, "paths./orders.post")

    def test_api003_absent_with_bearer_default(self):
        doc = protected_openapi({"/items": {"post": op()}})
        self.assertEqual(only(findings_for(doc), "API-003"), [])


class QueryCredentialSchemeRuleTests(unittest.TestCase):
    def test_api004_fires_for_openapi_query_scheme(self):
        doc = openapi(
            {},
            components={
                "securitySchemes": {
                    "apiKeyQuery": {"type": "apiKey", "in": "query", "name": "api_key"}
                }
            },
        )
        findings = only(findings_for(doc), "API-004")
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.severity, "high")
        self.assertEqual(finding.location, "components.securitySchemes.apiKeyQuery.in")
        self.assertEqual(finding.evidence["scheme"], "apiKeyQuery")
        self.assertEqual(finding.evidence["in"], "query")
        self.assertEqual(finding.evidence["type"], "apiKey")
        self.assertIn("apiKeyQuery", finding.detail)

    def test_api004_fires_for_swagger_query_scheme(self):
        doc = swagger(
            {},
            securityDefinitions={
                "q": {"type": "apiKey", "in": "query", "name": "api_key"}
            },
        )
        findings = only(findings_for(doc), "API-004")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].location, "securityDefinitions.q.in")

    def test_api004_absent_for_header_scheme(self):
        doc = openapi(
            {},
            components={
                "securitySchemes": {
                    "apiKeyHeader": {"type": "apiKey", "in": "header", "name": "X-API-Key"}
                }
            },
        )
        self.assertEqual(only(findings_for(doc), "API-004"), [])

    def test_api004_absent_for_cookie_scheme(self):
        doc = openapi(
            {},
            components={
                "securitySchemes": {
                    "cookieAuth": {"type": "apiKey", "in": "cookie", "name": "session"}
                }
            },
        )
        self.assertEqual(only(findings_for(doc), "API-004"), [])

    def test_api004_absent_for_bearer_scheme(self):
        doc = openapi({}, components={"securitySchemes": bearer_schemes()})
        self.assertEqual(only(findings_for(doc), "API-004"), [])

    def test_api004_reports_each_query_scheme(self):
        doc = openapi(
            {},
            components={
                "securitySchemes": {
                    "a": {"type": "apiKey", "in": "query", "name": "a"},
                    "b": {"type": "apiKey", "in": "query", "name": "b"},
                }
            },
        )
        findings = only(findings_for(doc), "API-004")
        self.assertEqual(
            sorted(f.evidence["scheme"] for f in findings), ["a", "b"]
        )


class ExplicitPublicOperationRuleTests(unittest.TestCase):
    def test_api006_fires_for_get_with_empty_security(self):
        doc = protected_openapi({"/admin/users": {"get": op(security=[])}})
        findings = only(findings_for(doc), "API-006")
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.severity, "medium")
        self.assertEqual(finding.location, "paths./admin/users.get.security")
        self.assertEqual(finding.evidence["method"], "GET")
        self.assertEqual(finding.evidence["path"], "/admin/users")
        self.assertEqual(finding.evidence["security"], [])
        self.assertIn("open `security` override", finding.remediation)

    def test_api006_fires_for_empty_requirement_object(self):
        doc = protected_openapi({"/admin/users": {"get": op(security=[{}])}})
        self.assertEqual(len(only(findings_for(doc), "API-006")), 1)

    def test_api006_absent_for_public_path(self):
        doc = protected_openapi(
            {"/public/items": {"get": op(security=[])}, "/health": {"get": op(security=[])}}
        )
        self.assertEqual(only(findings_for(doc), "API-006"), [])

    def test_api006_absent_when_global_security_open(self):
        doc = openapi(
            {"/admin/users": {"get": op(security=[])}},
            components={"securitySchemes": bearer_schemes()},
        )
        self.assertEqual(only(findings_for(doc), "API-006"), [])

    def test_api006_absent_when_global_security_has_empty_requirement(self):
        doc = openapi(
            {"/admin/users": {"get": op(security=[])}},
            components={"securitySchemes": bearer_schemes()},
            security=[{}],
        )
        self.assertEqual(only(findings_for(doc), "API-006"), [])

    def test_api006_absent_for_write_methods(self):
        doc = protected_openapi({"/admin/users": {"post": op(security=[])}})
        self.assertEqual(only(findings_for(doc), "API-006"), [])
        self.assertEqual(len(only(findings_for(doc), "API-003")), 1)

    def test_api006_absent_when_operation_is_protected(self):
        doc = protected_openapi(
            {"/admin/users": {"get": op(security=[{"bearerAuth": []}])}}
        )
        self.assertEqual(only(findings_for(doc), "API-006"), [])

    def test_api006_absent_when_operation_inherits_security(self):
        doc = protected_openapi({"/admin/users": {"get": op()}})
        self.assertEqual(only(findings_for(doc), "API-006"), [])

    def test_api006_absent_for_login_path(self):
        doc = protected_openapi({"/v1/users/login": {"get": op(security=[])}})
        self.assertEqual(only(findings_for(doc), "API-006"), [])


class BasicAuthRuleTests(unittest.TestCase):
    def test_api014_fires_for_openapi_http_basic(self):
        doc = openapi(
            {},
            components={
                "securitySchemes": {
                    "basicAuth": {"type": "http", "scheme": "basic"}
                }
            },
        )
        findings = only(findings_for(doc), "API-014")
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.severity, "medium")
        self.assertEqual(finding.location, "components.securitySchemes.basicAuth")
        self.assertEqual(finding.evidence["scheme"], "basicAuth")
        self.assertEqual(finding.evidence["type"], "http")

    def test_api014_fires_for_swagger_basic(self):
        doc = swagger({}, securityDefinitions={"basicAuth": {"type": "basic"}})
        findings = only(findings_for(doc), "API-014")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].location, "securityDefinitions.basicAuth")

    def test_api014_absent_for_bearer(self):
        doc = openapi({}, components={"securitySchemes": bearer_schemes()})
        self.assertEqual(only(findings_for(doc), "API-014"), [])

    def test_api014_absent_for_oauth2(self):
        doc = openapi(
            {},
            components={
                "securitySchemes": {
                    "oauth": {"type": "oauth2", "flows": {}}
                }
            },
        )
        self.assertEqual(only(findings_for(doc), "API-014"), [])

    def test_api014_absent_for_api_key(self):
        doc = openapi(
            {},
            components={
                "securitySchemes": {
                    "key": {"type": "apiKey", "in": "header", "name": "X-Key"}
                }
            },
        )
        self.assertEqual(only(findings_for(doc), "API-014"), [])

    def test_api014_case_insensitive_scheme_name(self):
        doc = openapi(
            {},
            components={
                "securitySchemes": {"b": {"type": "HTTP", "scheme": "Basic"}}
            },
        )
        self.assertEqual(len(only(findings_for(doc), "API-014")), 1)


class FindingSortingTests(unittest.TestCase):
    def test_findings_sorted_by_severity_rank(self):
        doc = openapi({"/tasks": {"post": op()}})
        findings = findings_for(doc)
        ranks = [SEVERITY_RANK[f.severity] for f in findings]
        self.assertEqual(ranks, sorted(ranks, reverse=True))

    def test_findings_sorted_by_location_within_severity(self):
        doc = openapi(
            {
                "/b": {"post": op()},
                "/a": {"post": op()},
            }
        )
        locations = [f.location for f in only(findings_for(doc), "API-003")]
        self.assertEqual(locations, ["paths./a.post", "paths./b.post"])

    def test_every_finding_carries_required_fields(self):
        doc = openapi({"/tasks": {"post": op()}})
        for finding in findings_for(doc):
            with self.subTest(rule=finding.rule_id):
                self.assertEqual(finding.file, "test.json")
                self.assertTrue(finding.location)
                self.assertTrue(finding.title)
                self.assertTrue(finding.detail)
                self.assertTrue(finding.remediation)
                self.assertIsInstance(finding.evidence, dict)
                self.assertIn(finding.rule_id, ids([finding]))


if __name__ == "__main__":
    unittest.main()
