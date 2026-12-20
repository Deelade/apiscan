"""Tests for the rule catalog and matching helpers."""

import unittest

from apiscan.models import SEVERITIES, SEVERITY_RANK
from apiscan.rules import (
    PUBLIC_PATH_HINTS,
    RULES,
    RULES_BY_ID,
    SENSITIVE_NAMES,
    WRITE_METHODS,
    allows_anonymous,
    is_public_path,
    is_sensitive_name,
    normalize_name,
    protects_operations,
    wildcard_parameters,
)


class RuleCatalogTests(unittest.TestCase):
    def test_catalog_size(self):
        self.assertEqual(len(RULES), 14)

    def test_ids_are_unique_and_ordered(self):
        ids = [rule.id for rule in RULES]
        self.assertEqual(ids, [f"API-{index:03d}" for index in range(1, 15)])
        self.assertEqual(len(set(ids)), len(ids))

    def test_rules_by_id_matches_catalog(self):
        self.assertEqual(set(RULES_BY_ID), {rule.id for rule in RULES})
        for rule in RULES:
            self.assertIs(RULES_BY_ID[rule.id], rule)

    def test_every_rule_has_complete_metadata(self):
        for rule in RULES:
            with self.subTest(rule=rule.id):
                self.assertTrue(rule.title)
                self.assertIn(rule.severity, SEVERITIES)
                self.assertGreaterEqual(len(rule.description), 40)
                self.assertTrue(rule.remediation)
                self.assertIsInstance(rule.tags, tuple)
                self.assertTrue(rule.tags)
                self.assertIn("security", rule.tags)

    def test_titles_are_unique(self):
        titles = [rule.title for rule in RULES]
        self.assertEqual(len(set(titles)), len(titles))

    def test_security_severity_is_numeric_and_in_range(self):
        for rule in RULES:
            with self.subTest(rule=rule.id):
                value = float(rule.security_severity)
                self.assertGreater(value, 0.0)
                self.assertLessEqual(value, 10.0)
                self.assertEqual(
                    value,
                    round(value, 1),
                    "security_severity should have one decimal place",
                )

    def test_critical_rules_have_highest_scores(self):
        for rule in RULES:
            if rule.severity == "critical":
                self.assertGreaterEqual(float(rule.security_severity), 9.0)
            if rule.severity == "low":
                self.assertLess(float(rule.security_severity), 4.0)

    def test_severity_rank_order(self):
        self.assertGreater(SEVERITY_RANK["critical"], SEVERITY_RANK["high"])
        self.assertGreater(SEVERITY_RANK["high"], SEVERITY_RANK["medium"])
        self.assertGreater(SEVERITY_RANK["medium"], SEVERITY_RANK["low"])

    def test_expected_rules_are_present(self):
        ids = set(RULES_BY_ID)
        for rule_id in (
            "API-001",
            "API-002",
            "API-003",
            "API-004",
            "API-005",
            "API-006",
            "API-007",
            "API-008",
            "API-009",
            "API-010",
            "API-011",
            "API-012",
            "API-013",
            "API-014",
        ):
            self.assertIn(rule_id, ids)

    def test_key_rule_severities(self):
        expected = {
            "API-001": "critical",
            "API-002": "high",
            "API-003": "high",
            "API-004": "high",
            "API-005": "high",
            "API-006": "medium",
            "API-007": "high",
            "API-008": "low",
            "API-009": "low",
            "API-010": "medium",
            "API-011": "medium",
            "API-012": "low",
            "API-013": "medium",
            "API-014": "medium",
        }
        self.assertEqual(
            {rule.id: rule.severity for rule in RULES}, expected
        )

    def test_write_methods(self):
        self.assertEqual(WRITE_METHODS, ("post", "put", "patch", "delete"))


class AllowsAnonymousTests(unittest.TestCase):
    def test_none(self):
        self.assertTrue(allows_anonymous(None))

    def test_empty_list(self):
        self.assertTrue(allows_anonymous([]))

    def test_empty_requirement_object(self):
        self.assertTrue(allows_anonymous([{}]))

    def test_empty_object_next_to_real_requirement(self):
        self.assertTrue(allows_anonymous([{"bearerAuth": []}, {}]))

    def test_single_requirement(self):
        self.assertFalse(allows_anonymous([{"bearerAuth": []}]))

    def test_multiple_requirements(self):
        self.assertFalse(
            allows_anonymous([{"bearerAuth": []}, {"apiKey": []}])
        )

    def test_non_list_is_treated_as_open(self):
        self.assertTrue(allows_anonymous({"bearerAuth": []}))
        self.assertTrue(allows_anonymous("bearerAuth"))

    def test_non_object_entry_is_treated_as_open(self):
        self.assertTrue(allows_anonymous(["bearerAuth"]))

    def test_protects_operations_is_inverse(self):
        self.assertTrue(protects_operations([{"oauth2": ["read"]}]))
        self.assertFalse(protects_operations([]))
        self.assertFalse(protects_operations(None))
        self.assertFalse(protects_operations([{}]))


class PublicPathTests(unittest.TestCase):
    def test_public_paths(self):
        for path in (
            "/public/health",
            "/health",
            "/healthz",
            "/ready",
            "/live",
            "/ping",
            "/v1/status",
            "/v1/users/login",
            "/auth/signin",
            "/users/register",
            "/docs",
            "/swagger",
            "/metrics",
            "/favicon.ico",
        ):
            with self.subTest(path=path):
                self.assertTrue(is_public_path(path))

    def test_non_public_paths(self):
        for path in (
            "/",
            "/users",
            "/v1/orders/{id}",
            "/deliveries",
            "/admin/users",
            "/v1/tokens",
            "/user/login-history",
            "/healthcare/patients",
            "/profile",
        ):
            with self.subTest(path=path):
                self.assertFalse(is_public_path(path))

    def test_case_insensitive(self):
        self.assertTrue(is_public_path("/PUBLIC/info"))
        self.assertTrue(is_public_path("/Health"))

    def test_path_parameter_is_ignored(self):
        self.assertFalse(is_public_path("/items/{public}"))

    def test_hints_do_not_include_broad_words(self):
        self.assertNotIn("users", PUBLIC_PATH_HINTS)
        self.assertNotIn("login-history", PUBLIC_PATH_HINTS)


class SensitiveNameTests(unittest.TestCase):
    def test_normalize_name(self):
        self.assertEqual(normalize_name(" X-API-Key "), "x_api_key")
        self.assertEqual(normalize_name("Password"), "password")

    def test_sensitive_names(self):
        for name in (
            "password",
            "Password",
            "passwd",
            "pwd",
            "passphrase",
            "secret",
            "client_secret",
            "client-secret",
            "api_secret",
            "token",
            "access_token",
            "refresh-token",
            "id_token",
            "auth_token",
            "api_key",
            "api-key",
            "APIKEY",
            "X-API-Key",
            "authorization",
            "ssn",
            "social_security_number",
            "credit_card",
            "credit_card_number",
            "card_number",
            "cvv",
            "cvc",
            "pin",
            "private_key",
            "user_password",
            "db_passwd",
            "oauth_token",
            "webhook_secret",
            "user-ssn",
            "billing_credit_card",
            "shipping_card_number",
            "card_cvv",
            "user_pin",
            "ssh_private_key",
            "tenant_api_key",
        ):
            with self.subTest(name=name):
                self.assertTrue(is_sensitive_name(name))

    def test_non_sensitive_names(self):
        for name in (
            "id",
            "title",
            "body",
            "limit",
            "offset",
            "status",
            "email",
            "name",
            "created_at",
            "updated_at",
            "token_count",
            "secret_santa",
            "monkey",
            "spinner",
            "hairpin",
            "page",
            "sort",
            "filter",
        ):
            with self.subTest(name=name):
                self.assertFalse(is_sensitive_name(name))

    def test_names_set_is_lowercase_with_underscores(self):
        for name in SENSITIVE_NAMES:
            self.assertEqual(name, name.lower())
            self.assertNotIn("-", name)


class WildcardPathTests(unittest.TestCase):
    def test_wildcard_names(self):
        self.assertEqual(wildcard_parameters("/files/{path}"), ["path"])
        self.assertEqual(wildcard_parameters("/api/{proxy+}"), ["proxy+"])
        self.assertEqual(wildcard_parameters("/x/{any*}"), ["any*"])
        self.assertEqual(wildcard_parameters("/a/{wildcard}/{id}"), ["wildcard"])
        self.assertEqual(wildcard_parameters("/{catchall}"), ["catchall"])
        self.assertEqual(wildcard_parameters("/a/{rest}/b/{all}"), ["rest", "all"])

    def test_case_insensitive_name(self):
        self.assertEqual(wildcard_parameters("/files/{Path}"), ["Path"])

    def test_normal_path_parameters(self):
        self.assertEqual(wildcard_parameters("/users/{id}"), [])
        self.assertEqual(wildcard_parameters("/users/{userId}/posts/{postId}"), [])
        self.assertEqual(wildcard_parameters("/users"), [])
        self.assertEqual(wildcard_parameters("/{id}/items"), [])

    def test_plus_suffix_is_wildcard_even_with_normal_name(self):
        self.assertEqual(wildcard_parameters("/files/{name+}"), ["name+"])
        self.assertEqual(wildcard_parameters("/files/{name*}"), ["name*"])


if __name__ == "__main__":
    unittest.main()
