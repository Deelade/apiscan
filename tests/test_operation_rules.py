"""Tests for parameter, transport, response and path rules."""

import unittest

from support import bearer_schemes, findings_for, only, op, openapi, swagger

def protected_openapi(paths, **extra):
    doc = openapi(
        paths,
        security=[{"bearerAuth": []}],
        components={"securitySchemes": bearer_schemes()},
    )
    doc.update(extra)
    return doc


def responses(*codes):
    return {code: {"description": "OK"} for code in codes}


class SensitiveQueryParameterRuleTests(unittest.TestCase):
    def test_api005_fires_for_sensitive_operation_query_param(self):
        doc = openapi(
            {
                "/orders": {
                    "get": op(
                        parameters=[
                            {"name": "access_token", "in": "query", "schema": {"type": "string"}}
                        ]
                    )
                }
            }
        )
        findings = only(findings_for(doc), "API-005")
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.severity, "high")
        self.assertEqual(finding.location, "paths./orders.get.parameters[0]")
        self.assertEqual(finding.evidence["method"], "GET")
        self.assertEqual(finding.evidence["path"], "/orders")
        self.assertEqual(finding.evidence["parameter"], "access_token")
        self.assertEqual(finding.evidence["in"], "query")

    def test_api005_fires_for_password_hyphenated(self):
        doc = openapi(
            {
                "/login": {
                    "post": op(
                        parameters=[
                            {"name": "user-password", "in": "query", "schema": {"type": "string"}}
                        ]
                    )
                }
            }
        )
        self.assertEqual(len(only(findings_for(doc), "API-005")), 1)

    def test_api005_fires_for_ssn_on_any_method(self):
        doc = openapi(
            {
                "/profiles": {
                    "patch": op(
                        parameters=[
                            {"name": "ssn", "in": "query", "schema": {"type": "string"}}
                        ]
                    )
                }
            }
        )
        finding = only(findings_for(doc), "API-005")[0]
        self.assertEqual(finding.evidence["method"], "PATCH")

    def test_api005_absent_for_header_and_path_params(self):
        doc = openapi(
            {
                "/users/{id}": {
                    "get": op(
                        parameters=[
                            {"name": "password", "in": "header", "schema": {"type": "string"}},
                            {"name": "token", "in": "path", "required": True, "schema": {"type": "string"}},
                        ]
                    )
                }
            }
        )
        self.assertEqual(only(findings_for(doc), "API-005"), [])

    def test_api005_absent_for_ordinary_query_param(self):
        doc = openapi(
            {
                "/users": {
                    "get": op(
                        parameters=[
                            {"name": "limit", "in": "query", "schema": {"type": "integer"}}
                        ]
                    )
                }
            }
        )
        self.assertEqual(only(findings_for(doc), "API-005"), [])

    def test_api005_ignores_token_count(self):
        doc = openapi(
            {
                "/usage": {
                    "get": op(
                        parameters=[
                            {"name": "token_count", "in": "query", "schema": {"type": "integer"}}
                        ]
                    )
                }
            }
        )
        self.assertEqual(only(findings_for(doc), "API-005"), [])

    def test_api005_resolves_parameter_ref_and_reports_component_location(self):
        doc = openapi(
            {
                "/orders": {
                    "get": op(parameters=[{"$ref": "#/components/parameters/AccessToken"}])
                }
            },
            components={
                "securitySchemes": bearer_schemes(),
                "parameters": {
                    "AccessToken": {
                        "name": "access_token",
                        "in": "query",
                        "schema": {"type": "string"},
                    }
                },
            },
        )
        findings = only(findings_for(doc), "API-005")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].location, "components.parameters.AccessToken")

    def test_api005_shared_ref_is_reported_once(self):
        doc = openapi(
            {
                "/a": {"get": op(parameters=[{"$ref": "#/components/parameters/Token"}])},
                "/b": {"post": op(parameters=[{"$ref": "#/components/parameters/Token"}])},
            },
            components={
                "parameters": {
                    "Token": {"name": "api_key", "in": "query", "schema": {"type": "string"}}
                }
            },
        )
        findings = only(findings_for(doc), "API-005")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].location, "components.parameters.Token")

    def test_api005_path_level_parameter(self):
        doc = protected_openapi(
            {
                "/items": {
                    "parameters": [
                        {"name": "api_key", "in": "query", "schema": {"type": "string"}}
                    ],
                    "get": op(),
                    "post": op(),
                }
            }
        )
        findings = only(findings_for(doc), "API-005")
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.location, "paths./items.parameters[0]")
        self.assertIsNone(finding.evidence["method"])
        self.assertIn("shared by every operation", finding.detail)

    def test_api005_path_level_ref_reported_once(self):
        doc = protected_openapi(
            {
                "/a": {
                    "parameters": [{"$ref": "#/components/parameters/Secret"}],
                    "get": op(),
                },
                "/b": {
                    "parameters": [{"$ref": "#/components/parameters/Secret"}],
                    "get": op(),
                },
            }
        )
        doc["components"]["parameters"] = {
            "Secret": {"name": "secret", "in": "query", "schema": {"type": "string"}}
        }
        findings = only(findings_for(doc), "API-005")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].location, "components.parameters.Secret")

    def test_api005_external_parameter_ref_is_skipped(self):
        doc = openapi(
            {
                "/orders": {
                    "get": op(parameters=[{"$ref": "common.json#/parameters/Token"}])
                }
            }
        )
        self.assertEqual(only(findings_for(doc), "API-005"), [])


class ServerTransportRuleTests(unittest.TestCase):
    def test_api007_fires_for_http_server(self):
        doc = openapi({}, servers=[{"url": "http://api.example.com/v1"}])
        findings = only(findings_for(doc), "API-007")
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.severity, "high")
        self.assertEqual(finding.location, "servers[0].url")
        self.assertEqual(finding.evidence["url"], "http://api.example.com/v1")
        self.assertEqual(finding.evidence["index"], 0)

    def test_api007_absent_for_https_server(self):
        doc = openapi({}, servers=[{"url": "https://api.example.com/v1"}])
        self.assertEqual(only(findings_for(doc), "API-007"), [])

    def test_api007_absent_for_relative_server(self):
        doc = openapi({}, servers=[{"url": "/v1"}])
        self.assertEqual(only(findings_for(doc), "API-007"), [])

    def test_api007_handles_multiple_servers(self):
        doc = openapi(
            {},
            servers=[
                {"url": "https://a.example.com"},
                {"url": "HTTP://b.example.com"},
                {"url": "https://c.example.com"},
            ],
        )
        findings = only(findings_for(doc), "API-007")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].location, "servers[1].url")
        self.assertEqual(findings[0].evidence["index"], 1)

    def test_api007_swagger_http_scheme(self):
        doc = swagger({}, schemes=["https", "http"])
        findings = only(findings_for(doc), "API-007")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].location, "schemes[1]")
        self.assertEqual(findings[0].evidence["scheme"], "http")
        self.assertIn("Swagger 2", findings[0].detail)

    def test_api007_absent_for_swagger_https(self):
        doc = swagger({}, schemes=["https"])
        self.assertEqual(only(findings_for(doc), "API-007"), [])

    def test_api007_absent_when_no_servers_or_schemes(self):
        self.assertEqual(only(findings_for(openapi({})), "API-007"), [])
        self.assertEqual(only(findings_for(swagger({})), "API-007"), [])


class AuthErrorResponseRuleTests(unittest.TestCase):
    def test_api008_fires_for_protected_operation_without_auth_responses(self):
        doc = protected_openapi({"/me": {"get": op(responses=responses("200", "404"))}})
        findings = only(findings_for(doc), "API-008")
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.severity, "low")
        self.assertEqual(finding.location, "paths./me.get.responses")
        self.assertEqual(finding.evidence["responses"], ["200", "404"])
        self.assertEqual(finding.evidence["method"], "GET")

    def test_api008_absent_with_401(self):
        doc = protected_openapi({"/me": {"get": op(responses=responses("200", "401"))}})
        self.assertEqual(only(findings_for(doc), "API-008"), [])

    def test_api008_absent_with_403_only(self):
        doc = protected_openapi({"/me": {"get": op(responses=responses("200", "403"))}})
        self.assertEqual(only(findings_for(doc), "API-008"), [])

    def test_api008_absent_for_public_operation(self):
        doc = protected_openapi(
            {"/me": {"get": op(security=[], responses=responses("200"))}}
        )
        self.assertEqual(only(findings_for(doc), "API-008"), [])

    def test_api008_fires_for_operation_with_own_security(self):
        doc = openapi(
            {
                "/me": {
                    "get": op(
                        security=[{"bearerAuth": []}], responses=responses("200")
                    )
                }
            },
            components={"securitySchemes": bearer_schemes()},
        )
        self.assertEqual(len(only(findings_for(doc), "API-008")), 1)

    def test_api008_fires_for_swagger_protected_operation(self):
        doc = swagger(
            {"/me": {"get": op(responses=responses("200"))}},
            securityDefinitions={"key": {"type": "apiKey", "in": "header", "name": "X-Key"}},
            security=[{"key": []}],
        )
        self.assertEqual(len(only(findings_for(doc), "API-008")), 1)


class RateLimitResponseRuleTests(unittest.TestCase):
    def test_api009_fires_for_post_without_429(self):
        doc = protected_openapi({"/orders": {"post": op(responses=responses("201", "401"))}})
        findings = only(findings_for(doc), "API-009")
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.severity, "low")
        self.assertEqual(finding.location, "paths./orders.post.responses")
        self.assertEqual(finding.evidence["method"], "POST")

    def test_api009_absent_when_429_present(self):
        doc = protected_openapi(
            {"/orders": {"post": op(responses=responses("201", "401", "429"))}}
        )
        self.assertEqual(only(findings_for(doc), "API-009"), [])

    def test_api009_absent_for_get(self):
        doc = protected_openapi({"/orders": {"get": op(responses=responses("200", "401"))}})
        self.assertEqual(only(findings_for(doc), "API-009"), [])

    def test_api009_fires_for_all_write_methods(self):
        doc = protected_openapi(
            {
                "/orders": {
                    "post": op(responses=responses("201", "401")),
                    "put": op(responses=responses("200", "401")),
                    "patch": op(responses=responses("200", "401")),
                    "delete": op(responses=responses("204", "401")),
                }
            }
        )
        findings = only(findings_for(doc), "API-009")
        self.assertEqual(len(findings), 4)
        self.assertEqual(
            sorted(f.evidence["method"] for f in findings),
            ["DELETE", "PATCH", "POST", "PUT"],
        )

    def test_api009_fires_for_swagger_post(self):
        doc = swagger({"/orders": {"post": op(responses=responses("201"))}})
        self.assertEqual(len(only(findings_for(doc), "API-009")), 1)


class WildcardPathRuleTests(unittest.TestCase):
    def test_api011_fires_for_path_parameter(self):
        doc = openapi({"/files/{path}": {"get": op()}})
        findings = only(findings_for(doc), "API-011")
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.severity, "medium")
        self.assertEqual(finding.location, "paths./files/{path}")
        self.assertEqual(finding.evidence["path"], "/files/{path}")
        self.assertEqual(finding.evidence["parameters"], ["path"])
        self.assertIn("catch-all parameter", finding.detail)

    def test_api011_fires_for_proxy_plus(self):
        doc = openapi({"/api/{proxy+}": {"get": op()}})
        finding = only(findings_for(doc), "API-011")[0]
        self.assertEqual(finding.evidence["parameters"], ["proxy+"])

    def test_api011_fires_for_star_suffix(self):
        doc = openapi({"/static/{any*}": {"get": op()}})
        finding = only(findings_for(doc), "API-011")[0]
        self.assertEqual(finding.evidence["parameters"], ["any*"])

    def test_api011_absent_for_normal_parameters(self):
        doc = openapi(
            {
                "/users/{id}": {"get": op()},
                "/users/{userId}/posts/{postId}": {"get": op()},
            }
        )
        self.assertEqual(only(findings_for(doc), "API-011"), [])

    def test_api011_reported_once_per_path_with_multiple_methods(self):
        doc = openapi({"/files/{path}": {"get": op(), "post": op()}})
        self.assertEqual(len(only(findings_for(doc), "API-011")), 1)

    def test_api011_lists_all_wildcard_segments(self):
        doc = openapi({"/a/{rest}/b/{all}": {"get": op()}})
        finding = only(findings_for(doc), "API-011")[0]
        self.assertEqual(finding.evidence["parameters"], ["rest", "all"])
        self.assertIn("{rest}", finding.detail)
        self.assertIn("{all}", finding.detail)


if __name__ == "__main__":
    unittest.main()
