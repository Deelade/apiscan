"""Tests for schema-walking rules: request bodies and responses."""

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


def json_body(schema, ref=None):
    body = {"required": True, "content": {"application/json": {"schema": schema}}}
    if ref is not None:
        return {"$ref": ref}
    return body


def json_response(schema):
    return {"description": "OK", "content": {"application/json": {"schema": schema}}}


class RequestBodyExtraPropertiesRuleTests(unittest.TestCase):
    def test_api010_fires_for_inline_request_body(self):
        doc = protected_openapi(
            {
                "/items": {
                    "post": op(
                        requestBody=json_body(
                            {"type": "object", "additionalProperties": True}
                        ),
                        responses={"201": {"description": "Created"}, "401": {"description": "No"}, "429": {"description": "Slow"}},
                    )
                }
            }
        )
        findings = only(findings_for(doc), "API-010")
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.severity, "medium")
        self.assertEqual(
            finding.location,
            "paths./items.post.requestBody.content.application/json.schema.additionalProperties",
        )
        self.assertEqual(finding.evidence["method"], "POST")
        self.assertEqual(finding.evidence["path"], "/items")

    def test_api010_fires_for_nested_property(self):
        doc = protected_openapi(
            {
                "/items": {
                    "post": op(
                        requestBody=json_body(
                            {
                                "type": "object",
                                "properties": {
                                    "meta": {"type": "object", "additionalProperties": True}
                                },
                            }
                        )
                    )
                }
            }
        )
        finding = only(findings_for(doc), "API-010")[0]
        self.assertTrue(
            finding.location.endswith("schema.properties.meta.additionalProperties")
        )

    def test_api010_fires_for_array_items(self):
        doc = protected_openapi(
            {
                "/items": {
                    "post": op(
                        requestBody=json_body(
                            {
                                "type": "array",
                                "items": {"type": "object", "additionalProperties": True},
                            }
                        )
                    )
                }
            }
        )
        finding = only(findings_for(doc), "API-010")[0]
        self.assertTrue(finding.location.endswith("schema.items.additionalProperties"))

    def test_api010_fires_for_combinators(self):
        doc = protected_openapi(
            {
                "/items": {
                    "post": op(
                        requestBody=json_body(
                            {
                                "allOf": [
                                    {"type": "object"},
                                    {"type": "object", "additionalProperties": True},
                                ]
                            }
                        )
                    )
                }
            }
        )
        finding = only(findings_for(doc), "API-010")[0]
        self.assertTrue(finding.location.endswith("schema.allOf[1].additionalProperties"))

    def test_api010_fires_for_pattern_properties(self):
        doc = protected_openapi(
            {
                "/items": {
                    "post": op(
                        requestBody=json_body(
                            {
                                "type": "object",
                                "patternProperties": {
                                    "^x-": {"type": "object", "additionalProperties": True}
                                },
                            }
                        )
                    )
                }
            }
        )
        finding = only(findings_for(doc), "API-010")[0]
        self.assertTrue(
            finding.location.endswith("patternProperties.^x-.additionalProperties")
        )

    def test_api010_resolves_schema_ref(self):
        doc = protected_openapi(
            {"/items": {"post": op(requestBody=json_body({"$ref": "#/components/schemas/ItemInput"}))}}
        )
        doc["components"]["schemas"] = {
            "ItemInput": {"type": "object", "additionalProperties": True}
        }
        findings = only(findings_for(doc), "API-010")
        self.assertEqual(len(findings), 1)
        self.assertEqual(
            findings[0].location, "components.schemas.ItemInput.additionalProperties"
        )

    def test_api010_resolves_nested_schema_ref(self):
        doc = protected_openapi(
            {"/items": {"post": op(requestBody=json_body({"$ref": "#/components/schemas/ItemInput"}))}}
        )
        doc["components"]["schemas"] = {
            "ItemInput": {
                "type": "object",
                "properties": {"meta": {"$ref": "#/components/schemas/Meta"}},
            },
            "Meta": {"type": "object", "additionalProperties": True},
        }
        finding = only(findings_for(doc), "API-010")[0]
        self.assertEqual(finding.location, "components.schemas.Meta.additionalProperties")

    def test_api010_resolves_request_body_ref(self):
        doc = protected_openapi(
            {"/items": {"post": op(requestBody={"$ref": "#/components/requestBodies/ItemBody"})}}
        )
        doc["components"]["requestBodies"] = {
            "ItemBody": json_body({"type": "object", "additionalProperties": True})
        }
        finding = only(findings_for(doc), "API-010")[0]
        self.assertEqual(
            finding.location,
            "components.requestBodies.ItemBody.content.application/json.schema.additionalProperties",
        )

    def test_api010_shared_component_reported_once(self):
        doc = protected_openapi(
            {
                "/a": {"post": op(requestBody=json_body({"$ref": "#/components/schemas/Free"}))},
                "/b": {"post": op(requestBody=json_body({"$ref": "#/components/schemas/Free"}))},
            }
        )
        doc["components"]["schemas"] = {
            "Free": {"type": "object", "additionalProperties": True}
        }
        self.assertEqual(len(only(findings_for(doc), "API-010")), 1)

    def test_api010_absent_when_false(self):
        doc = protected_openapi(
            {"/items": {"post": op(requestBody=json_body({"type": "object", "additionalProperties": False}))}}
        )
        self.assertEqual(only(findings_for(doc), "API-010"), [])

    def test_api010_absent_when_not_set(self):
        doc = protected_openapi(
            {"/items": {"post": op(requestBody=json_body({"type": "object", "properties": {"a": {"type": "string"}}}))}}
        )
        self.assertEqual(only(findings_for(doc), "API-010"), [])

    def test_api010_absent_for_schema_valued_additional_properties(self):
        doc = protected_openapi(
            {"/items": {"post": op(requestBody=json_body({"type": "object", "additionalProperties": {"type": "string"}}))}}
        )
        self.assertEqual(only(findings_for(doc), "API-010"), [])

    def test_api010_walks_into_schema_valued_additional_properties(self):
        doc = protected_openapi(
            {"/items": {"post": op(requestBody=json_body({"type": "object", "additionalProperties": {"type": "object", "additionalProperties": True}}))}}
        )
        finding = only(findings_for(doc), "API-010")[0]
        self.assertTrue(finding.location.endswith("schema.additionalProperties.additionalProperties"))

    def test_api010_ignores_response_schemas(self):
        doc = protected_openapi(
            {
                "/items": {
                    "get": op(
                        responses={
                            "200": json_response({"type": "object", "additionalProperties": True}),
                            "401": {"description": "No"},
                        }
                    )
                }
            }
        )
        self.assertEqual(only(findings_for(doc), "API-010"), [])

    def test_api010_handles_cyclic_schema(self):
        doc = protected_openapi(
            {"/nodes": {"post": op(requestBody=json_body({"$ref": "#/components/schemas/Node"}))}}
        )
        doc["components"]["schemas"] = {
            "Node": {
                "type": "object",
                "additionalProperties": True,
                "properties": {"child": {"$ref": "#/components/schemas/Node"}},
            }
        }
        findings = only(findings_for(doc), "API-010")
        self.assertEqual(len(findings), 1)
        self.assertEqual(
            findings[0].location, "components.schemas.Node.additionalProperties"
        )

    def test_api010_swagger_body_parameter_inline(self):
        doc = swagger(
            {
                "/orders": {
                    "post": op(
                        parameters=[
                            {
                                "name": "body",
                                "in": "body",
                                "schema": {"type": "object", "additionalProperties": True},
                            }
                        ]
                    )
                }
            }
        )
        finding = only(findings_for(doc), "API-010")[0]
        self.assertEqual(
            finding.location,
            "paths./orders.post.parameters[0].schema.additionalProperties",
        )

    def test_api010_swagger_body_parameter_ref(self):
        doc = swagger(
            {"/orders": {"post": op(parameters=[{"$ref": "#/parameters/OrderBody"}])}},
            parameters={
                "OrderBody": {
                    "name": "body",
                    "in": "body",
                    "schema": {"$ref": "#/definitions/OrderInput"},
                }
            },
            definitions={
                "OrderInput": {"type": "object", "additionalProperties": True}
            },
        )
        finding = only(findings_for(doc), "API-010")[0]
        self.assertEqual(finding.location, "definitions.OrderInput.additionalProperties")

    def test_api010_ignores_non_body_parameters(self):
        doc = swagger(
            {
                "/orders": {
                    "get": op(
                        parameters=[
                            {
                                "name": "q",
                                "in": "query",
                                "type": "object",
                                "schema": {"type": "object", "additionalProperties": True},
                            }
                        ]
                    )
                }
            }
        )
        self.assertEqual(only(findings_for(doc), "API-010"), [])

    def test_api010_ignores_operation_without_request_body(self):
        doc = protected_openapi({"/items": {"post": op()}})
        self.assertEqual(only(findings_for(doc), "API-010"), [])


class DefaultResponseSchemaRuleTests(unittest.TestCase):
    def test_api012_fires_for_default_without_schema(self):
        doc = protected_openapi(
            {
                "/items": {
                    "get": op(
                        responses={
                            "200": {"description": "OK"},
                            "401": {"description": "No"},
                            "default": {"description": "Error"},
                        }
                    )
                }
            }
        )
        findings = only(findings_for(doc), "API-012")
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.severity, "low")
        self.assertEqual(finding.location, "paths./items.get.responses.default")
        self.assertEqual(finding.evidence["method"], "GET")
        self.assertEqual(finding.evidence["response"], "default")

    def test_api012_absent_when_default_has_schema(self):
        doc = protected_openapi(
            {
                "/items": {
                    "get": op(
                        responses={
                            "200": {"description": "OK"},
                            "401": {"description": "No"},
                            "default": json_response({"type": "object"}),
                        }
                    )
                }
            }
        )
        self.assertEqual(only(findings_for(doc), "API-012"), [])

    def test_api012_fires_when_default_content_has_no_schema(self):
        doc = protected_openapi(
            {
                "/items": {
                    "get": op(
                        responses={
                            "200": {"description": "OK"},
                            "401": {"description": "No"},
                            "default": {"description": "Error", "content": {"application/json": {}}},
                        }
                    )
                }
            }
        )
        self.assertEqual(len(only(findings_for(doc), "API-012")), 1)
        self.assertEqual(
            only(findings_for(doc), "API-012")[0].location,
            "paths./items.get.responses.default",
        )

    def test_api012_absent_without_default(self):
        doc = protected_openapi({"/items": {"get": op(responses={"200": {"description": "OK"}, "401": {"description": "No"}})}})
        self.assertEqual(only(findings_for(doc), "API-012"), [])

    def test_api012_resolves_response_ref_and_dedupes(self):
        doc = protected_openapi(
            {
                "/a": {"get": op(responses={"200": {"description": "OK"}, "401": {"description": "No"}, "default": {"$ref": "#/components/responses/Error"}})},
                "/b": {"get": op(responses={"200": {"description": "OK"}, "401": {"description": "No"}, "default": {"$ref": "#/components/responses/Error"}})},
            }
        )
        doc["components"]["responses"] = {"Error": {"description": "Unexpected error"}}
        findings = only(findings_for(doc), "API-012")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].location, "components.responses.Error")

    def test_api012_ref_with_schema_is_clean(self):
        doc = protected_openapi(
            {"/a": {"get": op(responses={"200": {"description": "OK"}, "401": {"description": "No"}, "default": {"$ref": "#/components/responses/Error"}})}}
        )
        doc["components"]["responses"] = {
            "Error": json_response({"type": "object"})
        }
        self.assertEqual(only(findings_for(doc), "API-012"), [])

    def test_api012_swagger_default_without_schema(self):
        doc = swagger({"/items": {"get": op(responses={"200": {"description": "OK"}, "default": {"description": "Error"}})}})
        findings = only(findings_for(doc), "API-012")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].location, "paths./items.get.responses.default")

    def test_api012_swagger_default_with_schema(self):
        doc = swagger({"/items": {"get": op(responses={"200": {"description": "OK"}, "default": {"description": "Error", "schema": {"type": "object"}}})}})
        self.assertEqual(only(findings_for(doc), "API-012"), [])


class SensitiveResponseFieldRuleTests(unittest.TestCase):
    def test_api013_fires_for_sensitive_property(self):
        doc = protected_openapi(
            {
                "/users": {
                    "get": op(
                        responses={
                            "200": json_response({"$ref": "#/components/schemas/User"}),
                            "401": {"description": "No"},
                        }
                    )
                }
            }
        )
        doc["components"]["schemas"] = {
            "User": {
                "type": "object",
                "properties": {
                    "id": {"type": "string"},
                    "password": {"type": "string"},
                },
            }
        }
        findings = only(findings_for(doc), "API-013")
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding.severity, "medium")
        self.assertEqual(
            finding.location, "components.schemas.User.properties.password"
        )
        self.assertEqual(finding.evidence["field"], "password")
        self.assertEqual(finding.evidence["status"], "200")
        self.assertIn("writeOnly", finding.detail)

    def test_api013_absent_when_write_only(self):
        doc = protected_openapi(
            {"/users": {"get": op(responses={"200": json_response({"$ref": "#/components/schemas/User"}), "401": {"description": "No"}})}} 
        )
        doc["components"]["schemas"] = {
            "User": {
                "type": "object",
                "properties": {
                    "password": {"type": "string", "writeOnly": True},
                },
            }
        }
        self.assertEqual(only(findings_for(doc), "API-013"), [])

    def test_api013_resolves_property_ref_for_write_only(self):
        doc = protected_openapi(
            {"/users": {"get": op(responses={"200": json_response({"$ref": "#/components/schemas/User"}), "401": {"description": "No"}})}} 
        )
        doc["components"]["schemas"] = {
            "User": {
                "type": "object",
                "properties": {"secret": {"$ref": "#/components/schemas/Secret"}},
            },
            "Secret": {"type": "string", "writeOnly": True},
        }
        self.assertEqual(only(findings_for(doc), "API-013"), [])

    def test_api013_fires_for_hyphenated_and_suffixed_names(self):
        doc = protected_openapi(
            {"/users": {"get": op(responses={"200": json_response({"$ref": "#/components/schemas/User"}), "401": {"description": "No"}})}} 
        )
        doc["components"]["schemas"] = {
            "User": {
                "type": "object",
                "properties": {
                    "user-password": {"type": "string"},
                    "access_token": {"type": "string"},
                    "tenant_api_key": {"type": "string"},
                    "token_count": {"type": "integer"},
                },
            }
        }
        findings = only(findings_for(doc), "API-013")
        self.assertEqual(
            sorted(f.evidence["field"] for f in findings),
            ["access_token", "tenant_api_key", "user-password"],
        )

    def test_api013_inline_response_schema_location(self):
        doc = protected_openapi(
            {
                "/users": {
                    "get": op(
                        responses={
                            "200": json_response(
                                {
                                    "type": "object",
                                    "properties": {"password": {"type": "string"}},
                                }
                            ),
                            "401": {"description": "No"},
                        }
                    )
                }
            }
        )
        finding = only(findings_for(doc), "API-013")[0]
        self.assertEqual(
            finding.location,
            "paths./users.get.responses.200.content.application/json.schema.properties.password",
        )

    def test_api013_nested_property(self):
        doc = protected_openapi(
            {"/users": {"get": op(responses={"200": json_response({"$ref": "#/components/schemas/User"}), "401": {"description": "No"}})}} 
        )
        doc["components"]["schemas"] = {
            "User": {
                "type": "object",
                "properties": {
                    "address": {
                        "type": "object",
                        "properties": {"ssn": {"type": "string"}},
                    }
                },
            }
        }
        finding = only(findings_for(doc), "API-013")[0]
        self.assertEqual(
            finding.location,
            "components.schemas.User.properties.address.properties.ssn",
        )

    def test_api013_array_items(self):
        doc = protected_openapi(
            {"/users": {"get": op(responses={"200": json_response({"$ref": "#/components/schemas/UserList"}), "401": {"description": "No"}})}} 
        )
        doc["components"]["schemas"] = {
            "UserList": {
                "type": "array",
                "items": {"$ref": "#/components/schemas/User"},
            },
            "User": {
                "type": "object",
                "properties": {"secret": {"type": "string"}},
            },
        }
        finding = only(findings_for(doc), "API-013")[0]
        self.assertEqual(finding.location, "components.schemas.User.properties.secret")

    def test_api013_combinators(self):
        doc = protected_openapi(
            {
                "/users": {
                    "get": op(
                        responses={
                            "200": json_response(
                                {
                                    "allOf": [
                                        {
                                            "type": "object",
                                            "properties": {"cvv": {"type": "string"}},
                                        }
                                    ]
                                }
                            ),
                            "401": {"description": "No"},
                        }
                    )
                }
            }
        )
        finding = only(findings_for(doc), "API-013")[0]
        self.assertTrue(finding.location.endswith("allOf[0].properties.cvv"))

    def test_api013_ignores_error_responses(self):
        doc = protected_openapi(
            {
                "/users": {
                    "get": op(
                        responses={
                            "200": json_response({"type": "object", "properties": {"id": {"type": "string"}}}),
                            "401": {"description": "No"},
                            "400": json_response({"type": "object", "properties": {"password": {"type": "string"}}}),
                        }
                    )
                }
            }
        )
        self.assertEqual(only(findings_for(doc), "API-013"), [])

    def test_api013_checks_default_response_schema(self):
        doc = protected_openapi(
            {
                "/users": {
                    "get": op(
                        responses={
                            "200": json_response({"type": "object", "properties": {"id": {"type": "string"}}}),
                            "401": {"description": "No"},
                            "default": json_response({"type": "object", "properties": {"password": {"type": "string"}}}),
                        }
                    )
                }
            }
        )
        findings = only(findings_for(doc), "API-013")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].evidence["status"], "default")

    def test_api013_shared_component_reported_once(self):
        doc = protected_openapi(
            {
                "/a": {"get": op(responses={"200": json_response({"$ref": "#/components/schemas/User"}), "401": {"description": "No"}})},
                "/b": {"get": op(responses={"200": json_response({"$ref": "#/components/schemas/User"}), "401": {"description": "No"}})},
            }
        )
        doc["components"]["schemas"] = {
            "User": {"type": "object", "properties": {"password": {"type": "string"}}}
        }
        self.assertEqual(len(only(findings_for(doc), "API-013")), 1)

    def test_api013_handles_cyclic_schema(self):
        doc = protected_openapi(
            {"/nodes": {"get": op(responses={"200": json_response({"$ref": "#/components/schemas/Node"}), "401": {"description": "No"}})}} 
        )
        doc["components"]["schemas"] = {
            "Node": {
                "type": "object",
                "properties": {
                    "password": {"type": "string"},
                    "child": {"$ref": "#/components/schemas/Node"},
                },
            }
        }
        findings = only(findings_for(doc), "API-013")
        self.assertEqual(len(findings), 1)
        self.assertEqual(finding_location(findings[0]), "components.schemas.Node.properties.password")

    def test_api013_swagger_response_schema(self):
        doc = swagger(
            {"/users": {"get": op(responses={"200": {"description": "OK", "schema": {"$ref": "#/definitions/User"}}, "401": {"description": "No"}})}}
        )
        doc["definitions"] = {
            "User": {"type": "object", "properties": {"password": {"type": "string"}}}
        }
        finding = only(findings_for(doc), "API-013")[0]
        self.assertEqual(finding.location, "definitions.User.properties.password")

    def test_api013_response_2xx_wildcard_is_checked(self):
        doc = protected_openapi(
            {"/users": {"get": op(responses={"2XX": json_response({"$ref": "#/components/schemas/User"}), "401": {"description": "No"}})}} 
        )
        doc["components"]["schemas"] = {
            "User": {"type": "object", "properties": {"password": {"type": "string"}}}
        }
        findings = only(findings_for(doc), "API-013")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].evidence["status"], "2XX")


def finding_location(finding):
    return finding.location


if __name__ == "__main__":
    unittest.main()
