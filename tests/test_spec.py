"""Tests for spec validation, file loading and reference resolution."""

import json
import tempfile
import unittest
from pathlib import Path

from apiscan.models import ApiSpecError
from apiscan.spec import (
    follow_ref,
    iter_operations,
    load_spec_file,
    parse_spec,
)
from support import openapi, op, swagger


class VersionDetectionTests(unittest.TestCase):
    def test_openapi_3_0_dialect(self):
        spec = parse_spec(openapi({}))
        self.assertEqual(spec.dialect, "openapi3")
        self.assertEqual(spec.version, "3.0.3")
        self.assertEqual(spec.label, "spec")

    def test_openapi_3_1_dialect(self):
        spec = parse_spec({"openapi": "3.1.0", "paths": {}}, "api.json")
        self.assertEqual(spec.dialect, "openapi3")
        self.assertEqual(spec.version, "3.1.0")
        self.assertEqual(spec.label, "api.json")

    def test_swagger_2_dialect(self):
        spec = parse_spec(swagger({}))
        self.assertEqual(spec.dialect, "swagger2")
        self.assertEqual(spec.version, "2.0")

    def test_openapi_2_is_rejected(self):
        with self.assertRaises(ApiSpecError) as ctx:
            parse_spec({"openapi": "2.0", "paths": {}})
        self.assertIn("unsupported OpenAPI version '2.0'", str(ctx.exception))

    def test_swagger_3_is_rejected(self):
        with self.assertRaises(ApiSpecError) as ctx:
            parse_spec({"swagger": "3.0", "paths": {}})
        self.assertIn("unsupported Swagger version '3.0'", str(ctx.exception))

    def test_document_without_version_is_rejected(self):
        with self.assertRaises(ApiSpecError) as ctx:
            parse_spec({"paths": {}})
        self.assertIn("not an OpenAPI or Swagger document", str(ctx.exception))

    def test_non_object_document_is_rejected(self):
        with self.assertRaises(ApiSpecError) as ctx:
            parse_spec([], "list.json")
        self.assertIn("list.json: spec document must be a JSON object", str(ctx.exception))

    def test_openapi_version_must_be_string(self):
        with self.assertRaises(ApiSpecError) as ctx:
            parse_spec({"openapi": 3.0, "paths": {}})
        self.assertIn("'openapi' must be a version string", str(ctx.exception))


class StructureValidationTests(unittest.TestCase):
    def assert_error(self, doc, fragment, label="spec"):
        with self.assertRaises(ApiSpecError) as ctx:
            parse_spec(doc, label)
        self.assertIn(fragment, str(ctx.exception))

    def test_info_must_be_object(self):
        self.assert_error(openapi({}, info="nope"), "'info' must be a JSON object")

    def test_paths_missing(self):
        doc = {"openapi": "3.0.3"}
        self.assert_error(doc, "missing required field 'paths'")

    def test_paths_must_be_object(self):
        doc = {"openapi": "3.0.3", "paths": []}
        self.assert_error(doc, "'paths' must be a JSON object")

    def test_path_item_must_be_object(self):
        doc = openapi({"/users": []})
        self.assert_error(doc, "path '/users' must be a JSON object")

    def test_operation_must_be_object(self):
        doc = openapi({"/users": {"get": "nope"}})
        self.assert_error(doc, "GET /users: operation must be a JSON object")

    def test_responses_required(self):
        doc = openapi({"/users": {"get": {}}})
        self.assert_error(doc, "GET /users: missing required field 'responses'")

    def test_responses_must_be_object(self):
        doc = openapi({"/users": {"get": {"responses": []}}})
        self.assert_error(doc, "GET /users: 'responses' must be a JSON object")

    def test_response_entry_must_be_object(self):
        doc = openapi({"/users": {"get": {"responses": {"200": "ok"}}}})
        self.assert_error(doc, "GET /users: response '200' must be a JSON object")

    def test_security_must_be_array(self):
        doc = openapi({}, security={"bearerAuth": []})
        self.assert_error(doc, "root: 'security' must be an array")

    def test_security_entries_must_be_objects(self):
        doc = openapi({" /x": {}}, security=["bearerAuth"])
        self.assert_error(doc, "root: 'security' entries must be JSON objects")

    def test_operation_security_must_be_array(self):
        doc = openapi({"/users": {"post": op(security="nope")}})
        self.assert_error(doc, "POST /users: 'security' must be an array")

    def test_parameters_must_be_array(self):
        doc = openapi({"/users": {"get": op(parameters={})}})
        self.assert_error(doc, "GET /users: 'parameters' must be an array")

    def test_parameter_entries_must_be_objects(self):
        doc = openapi({"/users": {"get": op(parameters=["limit"])}})
        self.assert_error(doc, "GET /users: 'parameters' entries must be JSON objects")

    def test_path_level_parameters_validated(self):
        doc = openapi({"/users": {"parameters": "x", "get": op()}})
        self.assert_error(doc, "path '/users': 'parameters' must be an array")

    def test_request_body_must_be_object(self):
        doc = openapi({"/users": {"post": op(requestBody=[])}})
        self.assert_error(doc, "POST /users: 'requestBody' must be a JSON object")

    def test_components_must_be_object(self):
        doc = openapi({}, components=[])
        self.assert_error(doc, "'components' must be a JSON object")

    def test_security_schemes_must_be_object(self):
        doc = openapi({}, components={"securitySchemes": []})
        self.assert_error(doc, "'components.securitySchemes' must be a JSON object")

    def test_servers_must_be_array(self):
        doc = openapi({}, servers={"url": "https://x.test"})
        self.assert_error(doc, "'servers' must be an array")

    def test_server_entry_must_be_object(self):
        doc = openapi({}, servers=["https://x.test"])
        self.assert_error(doc, "servers[0] must be a JSON object")

    def test_swagger_security_definitions_must_be_object(self):
        doc = swagger({}, securityDefinitions=[])
        self.assert_error(doc, "'securityDefinitions' must be a JSON object")

    def test_swagger_schemes_must_be_array(self):
        doc = swagger({}, schemes="https")
        self.assert_error(doc, "'schemes' must be an array")

    def test_swagger_scheme_entry_must_be_string(self):
        doc = swagger({}, schemes=[443])
        self.assert_error(doc, "schemes[0] must be a string")

    def test_null_info_and_components_are_allowed(self):
        spec = parse_spec(openapi({}, info=None, components=None))
        self.assertEqual(spec.dialect, "openapi3")

    def test_path_item_extra_keys_are_ignored(self):
        doc = openapi(
            {
                "/users": {
                    "summary": "Users",
                    "x-internal": True,
                    "parameters": [],
                    "get": op(),
                }
            }
        )
        self.assertEqual(len(parse_spec(doc).data["paths"]["/users"]), 4)

    def test_error_includes_label(self):
        self.assert_error({"paths": {}}, "api.yaml: not an OpenAPI", label="api.yaml")


class FileLoadingTests(unittest.TestCase):
    def test_load_valid_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "good.json"
            path.write_text(json.dumps(openapi({})), encoding="utf-8")
            spec = load_spec_file(path)
        self.assertEqual(spec.dialect, "openapi3")
        self.assertTrue(spec.label.endswith("good.json"))

    def test_load_file_with_custom_label(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "good.json"
            path.write_text(json.dumps(openapi({})), encoding="utf-8")
            spec = load_spec_file(path, "custom.json")
        self.assertEqual(spec.label, "custom.json")

    def test_missing_file(self):
        with self.assertRaises(ApiSpecError) as ctx:
            load_spec_file("/tmp/apiscan-does-not-exist-12345.json")
        self.assertIn("cannot read file", str(ctx.exception))

    def test_directory_is_an_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ApiSpecError) as ctx:
                load_spec_file(tmp)
        self.assertIn("cannot read file", str(ctx.exception))

    def test_invalid_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.json"
            path.write_text("{ not json", encoding="utf-8")
            with self.assertRaises(ApiSpecError) as ctx:
                load_spec_file(path)
        self.assertIn("invalid JSON", str(ctx.exception))

    def test_invalid_utf8(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bin.json"
            path.write_bytes(b"\xff\xfe{}")
            with self.assertRaises(ApiSpecError) as ctx:
                load_spec_file(path)
        self.assertIn("not valid UTF-8", str(ctx.exception))


class RefResolutionTests(unittest.TestCase):
    def setUp(self):
        self.spec = parse_spec(
            openapi(
                {},
                components={
                    "schemas": {
                        "User": {"type": "object"},
                        "Alias": {"$ref": "#/components/schemas/User"},
                        "Chain": {"$ref": "#/components/schemas/Alias"},
                        "a/b": {"type": "string"},
                        "a~b": {"type": "integer"},
                        "My Schema": {"type": "boolean"},
                    }
                },
                definitions={
                    "Item": {"type": "object"},
                    "list": [{"type": "string"}, {"type": "number"}],
                },
            )
        )

    def test_plain_node_is_returned_unchanged(self):
        node = {"type": "string"}
        resolved = follow_ref(self.spec, node, "some.location")
        self.assertIs(resolved.node, node)
        self.assertEqual(resolved.location, "some.location")

    def test_component_ref(self):
        resolved = follow_ref(
            self.spec, {"$ref": "#/components/schemas/User"}, "usage"
        )
        self.assertEqual(resolved.node, {"type": "object"})
        self.assertEqual(resolved.location, "components.schemas.User")

    def test_chained_refs_resolve_to_final_target(self):
        resolved = follow_ref(
            self.spec, {"$ref": "#/components/schemas/Chain"}, "usage"
        )
        self.assertEqual(resolved.node, {"type": "object"})
        self.assertEqual(resolved.location, "components.schemas.User")

    def test_definitions_ref(self):
        resolved = follow_ref(
            self.spec, {"$ref": "#/definitions/Item"}, "usage"
        )
        self.assertEqual(resolved.location, "definitions.Item")

    def test_array_index_pointer(self):
        resolved = follow_ref(
            self.spec, {"$ref": "#/definitions/list/1"}, "usage"
        )
        self.assertEqual(resolved.node, {"type": "number"})
        self.assertEqual(resolved.location, "definitions.list.1")

    def test_escaped_slash_in_pointer(self):
        resolved = follow_ref(
            self.spec, {"$ref": "#/components/schemas/a~1b"}, "usage"
        )
        self.assertEqual(resolved.node, {"type": "string"})

    def test_escaped_tilde_in_pointer(self):
        resolved = follow_ref(
            self.spec, {"$ref": "#/components/schemas/a~0b"}, "usage"
        )
        self.assertEqual(resolved.node, {"type": "integer"})

    def test_percent_encoded_pointer(self):
        resolved = follow_ref(
            self.spec, {"$ref": "#/components/schemas/My%20Schema"}, "usage"
        )
        self.assertEqual(resolved.node, {"type": "boolean"})

    def test_root_pointer(self):
        resolved = follow_ref(self.spec, {"$ref": "#"}, "usage")
        self.assertIs(resolved.node, self.spec.data)
        self.assertEqual(resolved.location, "")

    def test_external_ref_is_left_untouched(self):
        node = {"$ref": "other.json#/components/schemas/User"}
        resolved = follow_ref(self.spec, node, "usage")
        self.assertIs(resolved.node, node)
        self.assertEqual(resolved.location, "usage")

    def test_unresolved_ref_raises(self):
        with self.assertRaises(ApiSpecError) as ctx:
            follow_ref(
                self.spec, {"$ref": "#/components/schemas/Missing"}, "usage"
            )
        self.assertIn("unresolved $ref '#/components/schemas/Missing'", str(ctx.exception))

    def test_unresolved_list_index_raises(self):
        with self.assertRaises(ApiSpecError) as ctx:
            follow_ref(self.spec, {"$ref": "#/definitions/list/9"}, "usage")
        self.assertIn("unresolved $ref", str(ctx.exception))

    def test_non_numeric_list_index_raises(self):
        with self.assertRaises(ApiSpecError) as ctx:
            follow_ref(self.spec, {"$ref": "#/definitions/list/first"}, "usage")
        self.assertIn("unresolved $ref", str(ctx.exception))

    def test_pointer_through_scalar_raises(self):
        with self.assertRaises(ApiSpecError) as ctx:
            follow_ref(
                self.spec,
                {"$ref": "#/components/schemas/User/type/extra"},
                "usage",
            )
        self.assertIn("unresolved $ref", str(ctx.exception))

    def test_circular_chain_raises(self):
        spec = parse_spec(
            openapi(
                {},
                components={
                    "schemas": {
                        "A": {"$ref": "#/components/schemas/B"},
                        "B": {"$ref": "#/components/schemas/A"},
                    }
                },
            )
        )
        with self.assertRaises(ApiSpecError) as ctx:
            follow_ref(spec, {"$ref": "#/components/schemas/A"}, "usage")
        self.assertIn("circular $ref chain", str(ctx.exception))

    def test_self_referencing_property_is_fine(self):
        spec = parse_spec(
            openapi(
                {},
                components={
                    "schemas": {
                        "Node": {
                            "type": "object",
                            "properties": {
                                "child": {"$ref": "#/components/schemas/Node"}
                            },
                        }
                    }
                },
            )
        )
        resolved = follow_ref(spec, {"$ref": "#/components/schemas/Node"}, "usage")
        self.assertEqual(resolved.location, "components.schemas.Node")

    def test_non_string_ref_is_not_followed(self):
        node = {"$ref": 42}
        resolved = follow_ref(self.spec, node, "usage")
        self.assertIs(resolved.node, node)


class OperationIterationTests(unittest.TestCase):
    def test_yields_all_methods_in_order(self):
        doc = openapi(
            {
                "/a": {
                    "get": op(),
                    "post": op(),
                    "parameters": [],
                    "summary": "ignored",
                },
                "/b": {"delete": op()},
            }
        )
        ops = list(iter_operations(parse_spec(doc)))
        self.assertEqual(
            [(o.method, o.path) for o in ops],
            [("get", "/a"), ("post", "/a"), ("delete", "/b")],
        )

    def test_operation_location(self):
        doc = openapi({"/users/{id}": {"get": op()}})
        op_obj = next(iter_operations(parse_spec(doc)))
        self.assertEqual(op_obj.location, "paths./users/{id}.get")
        self.assertEqual(op_obj.path_item["get"], op_obj.node)

    def test_no_paths_yields_nothing(self):
        self.assertEqual(list(iter_operations(parse_spec(openapi({})))), [])


if __name__ == "__main__":
    unittest.main()
