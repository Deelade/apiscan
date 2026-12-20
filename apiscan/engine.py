"""Spec scanning: evaluate every rule against a parsed spec."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

from .models import Finding, SEVERITY_RANK, ScanResult
from .rules import (
    RULES_BY_ID,
    WRITE_METHODS,
    allows_anonymous,
    is_public_path,
    is_sensitive_name,
    protects_operations,
    wildcard_parameters,
)
from .spec import (
    Operation,
    Spec,
    follow_ref,
    iter_operations,
    load_spec_file,
)


@dataclass
class _Context:
    spec: Spec
    file: str
    base: str
    schemes: dict[str, Any]
    global_security: Any
    global_present: bool
    is_swagger2: bool


def _finding(
    rule_id: str,
    file: str,
    location: str,
    detail: str,
    evidence: dict[str, Any],
) -> Finding:
    rule = RULES_BY_ID[rule_id]
    return Finding(
        rule_id=rule.id,
        severity=rule.severity,
        file=file,
        location=location,
        title=rule.title,
        detail=detail,
        remediation=rule.remediation,
        evidence=evidence,
    )


def _build_context(spec: Spec) -> _Context:
    data = spec.data
    is_swagger2 = spec.dialect == "swagger2"
    if is_swagger2:
        base = "securityDefinitions"
        raw_schemes = data.get("securityDefinitions")
    else:
        base = "components.securitySchemes"
        components = data.get("components")
        raw_schemes = (
            components.get("securitySchemes")
            if isinstance(components, dict)
            else None
        )
    schemes = raw_schemes if isinstance(raw_schemes, dict) else {}
    return _Context(
        spec=spec,
        file=spec.label,
        base=base,
        schemes=schemes,
        global_security=data.get("security"),
        global_present="security" in data,
        is_swagger2=is_swagger2,
    )


def evaluate_spec(spec: Spec) -> list[Finding]:
    """Run every rule against a parsed spec and return sorted findings."""
    ctx = _build_context(spec)
    findings: list[Finding] = []
    findings.extend(_check_auth_schemes(ctx))
    findings.extend(_check_global_security(ctx))
    findings.extend(_check_server_transport(ctx))
    seen: set[tuple[str, str]] = set()
    for path, item in (spec.data.get("paths") or {}).items():
        if isinstance(item, dict):
            findings.extend(_check_path_item(ctx, path, item, seen))
    for op in iter_operations(spec):
        findings.extend(_check_operation(ctx, op, seen))
    findings.sort(
        key=lambda f: (-SEVERITY_RANK[f.severity], f.file, f.location, f.rule_id)
    )
    return findings


def _check_auth_schemes(ctx: _Context) -> list[Finding]:
    findings: list[Finding] = []
    if not ctx.schemes:
        findings.append(
            _finding(
                "API-001",
                ctx.file,
                ctx.base,
                f"The spec declares no authentication scheme; `{ctx.base}` is "
                "missing or empty.",
                {
                    "spec_version": ctx.spec.version,
                    "dialect": ctx.spec.dialect,
                    "security_schemes": 0,
                },
            )
        )
    for name in sorted(ctx.schemes):
        resolved = follow_ref(ctx.spec, ctx.schemes[name], f"{ctx.base}.{name}")
        scheme = resolved.node
        if not isinstance(scheme, dict):
            continue
        if scheme.get("in") == "query":
            findings.append(
                _finding(
                    "API-004",
                    ctx.file,
                    f"{resolved.location}.in",
                    f"Security scheme `{name}` passes credentials in a query "
                    "parameter, where they leak into URLs, logs, proxies and "
                    "browser history.",
                    {
                        "scheme": name,
                        "in": "query",
                        "type": scheme.get("type", "unknown"),
                    },
                )
            )
        scheme_type = str(scheme.get("type", "")).lower()
        is_basic = scheme_type == "basic" or (
            scheme_type == "http"
            and str(scheme.get("scheme", "")).lower() == "basic"
        )
        if is_basic:
            findings.append(
                _finding(
                    "API-014",
                    ctx.file,
                    resolved.location,
                    f"Security scheme `{name}` uses HTTP Basic authentication; "
                    "credentials are reusable and not protected by a second factor.",
                    {"scheme": name, "type": scheme.get("type", "unknown")},
                )
            )
    return findings


def _check_global_security(ctx: _Context) -> list[Finding]:
    if not allows_anonymous(ctx.global_security):
        return []
    if ctx.global_present and isinstance(ctx.global_security, list) and ctx.global_security:
        detail = (
            "Global `security` contains an empty requirement (`{}`), so anonymous "
            "access is allowed unless an operation sets its own security."
        )
    elif ctx.global_present and isinstance(ctx.global_security, list):
        detail = (
            "Global `security` is an empty array, so every operation is public "
            "unless it sets its own security."
        )
    else:
        detail = (
            "Global `security` is missing, so every operation is public unless it "
            "sets its own security."
        )
    return [
        _finding(
            "API-002",
            ctx.file,
            "security",
            detail,
            {"global_security": ctx.global_security, "present": ctx.global_present},
        )
    ]


def _check_server_transport(ctx: _Context) -> list[Finding]:
    findings: list[Finding] = []
    data = ctx.spec.data
    if ctx.is_swagger2:
        schemes = data.get("schemes")
        if isinstance(schemes, list):
            for index, scheme in enumerate(schemes):
                if isinstance(scheme, str) and scheme.lower() == "http":
                    findings.append(
                        _finding(
                            "API-007",
                            ctx.file,
                            f"schemes[{index}]",
                            "Swagger 2 `schemes` lists `http`, so tokens and data "
                            "can travel unencrypted.",
                            {"scheme": "http", "index": index},
                        )
                    )
    else:
        servers = data.get("servers")
        if isinstance(servers, list):
            for index, server in enumerate(servers):
                if not isinstance(server, dict):
                    continue
                url = server.get("url")
                if isinstance(url, str) and url.strip().lower().startswith("http://"):
                    findings.append(
                        _finding(
                            "API-007",
                            ctx.file,
                            f"servers[{index}].url",
                            f"Server URL `{url}` uses plain HTTP, so tokens and data "
                            "can travel unencrypted.",
                            {"url": url, "index": index},
                        )
                    )
    return findings


def _check_path_item(
    ctx: _Context, path: str, item: dict[str, Any], seen: set[tuple[str, str]]
) -> list[Finding]:
    findings: list[Finding] = []
    matches = wildcard_parameters(path)
    if matches:
        names = ", ".join("{" + name + "}" for name in matches)
        findings.append(
            _finding(
                "API-011",
                ctx.file,
                f"paths.{path}",
                f"Path `{path}` uses a catch-all parameter ({names}); wildcard "
                "routes widen the attack surface and can hide authorization gaps.",
                {"path": path, "parameters": matches},
            )
        )
    params = item.get("parameters")
    if isinstance(params, list):
        for index, raw in enumerate(params):
            usage_location = f"paths.{path}.parameters[{index}]"
            resolved = follow_ref(ctx.spec, raw, usage_location)
            node = resolved.node
            if isinstance(node, dict) and node.get("in") == "query":
                name = node.get("name")
                if isinstance(name, str) and is_sensitive_name(name):
                    key = ("API-005", resolved.location)
                    if key in seen:
                        continue
                    seen.add(key)
                    findings.append(
                        _finding(
                            "API-005",
                            ctx.file,
                            resolved.location,
                            f"Path `{path}` declares sensitive query parameter "
                            f"`{name}`, shared by every operation on the path.",
                            {
                                "path": path,
                                "method": None,
                                "parameter": name,
                                "in": "query",
                            },
                        )
                    )
    return findings
def _check_operation(
    ctx: _Context, op: Operation, seen: set[tuple[str, str]]
) -> list[Finding]:
    findings: list[Finding] = []
    method_label = op.method.upper()
    inherited = "security" not in op.node
    effective = ctx.global_security if inherited else op.node.get("security")
    open_to_anonymous = allows_anonymous(effective)
    responses = op.node.get("responses") or {}
    response_keys = [str(key) for key in responses]
    response_set = set(response_keys)

    if op.method in WRITE_METHODS and open_to_anonymous:
        if inherited:
            location = op.location
            detail = (
                f"`{method_label} {op.path}` allows anonymous access: it inherits "
                "the open default security."
            )
            security_evidence = None
        else:
            location = f"{op.location}.security"
            detail = (
                f"`{method_label} {op.path}` allows anonymous access: it sets an "
                "open `security` requirement."
            )
            security_evidence = op.node.get("security")
        findings.append(
            _finding(
                "API-003",
                ctx.file,
                location,
                detail,
                {
                    "method": method_label,
                    "path": op.path,
                    "inherited": inherited,
                    "security": security_evidence,
                },
            )
        )

    if (
        not inherited
        and op.method not in WRITE_METHODS
        and open_to_anonymous
        and protects_operations(ctx.global_security)
        and not is_public_path(op.path)
    ):
        findings.append(
            _finding(
                "API-006",
                ctx.file,
                f"{op.location}.security",
                f"`{method_label} {op.path}` sets an open `security` requirement "
                "and is public although global security protects other operations.",
                {
                    "method": method_label,
                    "path": op.path,
                    "security": op.node.get("security"),
                },
            )
        )

    params = op.node.get("parameters")
    if isinstance(params, list):
        for index, raw in enumerate(params):
            resolved = follow_ref(
                ctx.spec, raw, f"{op.location}.parameters[{index}]"
            )
            node = resolved.node
            if isinstance(node, dict) and node.get("in") == "query":
                name = node.get("name")
                if isinstance(name, str) and is_sensitive_name(name):
                    key = ("API-005", resolved.location)
                    if key in seen:
                        continue
                    seen.add(key)
                    findings.append(
                        _finding(
                            "API-005",
                            ctx.file,
                            resolved.location,
                            f"`{method_label} {op.path}` takes sensitive value "
                            f"`{name}` in a query parameter.",
                            {
                                "method": method_label,
                                "path": op.path,
                                "parameter": name,
                                "in": "query",
                            },
                        )
                    )

    if (
        protects_operations(effective)
        and "401" not in response_set
        and "403" not in response_set
    ):
        findings.append(
            _finding(
                "API-008",
                ctx.file,
                f"{op.location}.responses",
                f"`{method_label} {op.path}` requires authentication but declares "
                "neither a 401 nor a 403 response.",
                {
                    "method": method_label,
                    "path": op.path,
                    "responses": sorted(response_keys),
                },
            )
        )

    if op.method in WRITE_METHODS and "429" not in response_set:
        findings.append(
            _finding(
                "API-009",
                ctx.file,
                f"{op.location}.responses",
                f"`{method_label} {op.path}` changes state but declares no 429 "
                "(rate limited) response.",
                {
                    "method": method_label,
                    "path": op.path,
                    "responses": sorted(response_keys),
                },
            )
        )

    if "default" in responses:
        resolved = follow_ref(
            ctx.spec, responses["default"], f"{op.location}.responses.default"
        )
        if not _response_has_schema(ctx, resolved.node):
            key = ("API-012", resolved.location)
            if key not in seen:
                seen.add(key)
                findings.append(
                    _finding(
                        "API-012",
                        ctx.file,
                        resolved.location,
                        f"The default response of `{method_label} {op.path}` declares "
                        "no schema, so error payloads are undocumented.",
                        {
                            "method": method_label,
                            "path": op.path,
                            "response": "default",
                        },
                    )
                )

    findings.extend(_check_request_bodies(ctx, op, seen))
    findings.extend(_check_response_fields(ctx, op, seen))
    return findings


def _response_has_schema(ctx: _Context, response: Any) -> bool:
    if not isinstance(response, dict):
        return False
    if ctx.is_swagger2:
        return bool(response.get("schema"))
    content = response.get("content")
    if not isinstance(content, dict):
        return False
    for media in content.values():
        if isinstance(media, dict) and media.get("schema"):
            return True
    return False


def _response_schemas(
    ctx: _Context, response: dict[str, Any], location: str
) -> list[tuple[Any, str]]:
    schemas: list[tuple[Any, str]] = []
    if ctx.is_swagger2:
        schema = response.get("schema")
        if isinstance(schema, dict):
            schemas.append((schema, f"{location}.schema"))
        return schemas
    content = response.get("content")
    if isinstance(content, dict):
        for media_type, media in content.items():
            if isinstance(media, dict) and isinstance(media.get("schema"), dict):
                schemas.append(
                    (media["schema"], f"{location}.content.{media_type}.schema")
                )
    return schemas


def _is_success_code(code: str) -> bool:
    upper = code.upper()
    if len(upper) != 3 or upper[0] != "2":
        return False
    return upper[1:].isdigit() or upper[1:] == "XX"


def _find_additional_properties(
    spec: Spec, schema_root: Any, root_location: str
) -> list[str]:
    found: list[str] = []
    visited: set[str] = set()

    def walk(node: Any, location: str) -> None:
        resolved = follow_ref(spec, node, location)
        schema, loc = resolved.node, resolved.location
        if not isinstance(schema, dict) or loc in visited:
            return
        visited.add(loc)
        if schema.get("additionalProperties") is True:
            found.append(f"{loc}.additionalProperties")
        properties = schema.get("properties")
        if isinstance(properties, dict):
            for name, child in properties.items():
                walk(child, f"{loc}.properties.{name}")
        patterns = schema.get("patternProperties")
        if isinstance(patterns, dict):
            for name, child in patterns.items():
                walk(child, f"{loc}.patternProperties.{name}")
        items = schema.get("items")
        if isinstance(items, dict):
            walk(items, f"{loc}.items")
        elif isinstance(items, list):
            for index, child in enumerate(items):
                walk(child, f"{loc}.items[{index}]")
        for key in ("allOf", "anyOf", "oneOf"):
            variants = schema.get(key)
            if isinstance(variants, list):
                for index, child in enumerate(variants):
                    walk(child, f"{loc}.{key}[{index}]")
        extra = schema.get("additionalProperties")
        if isinstance(extra, dict):
            walk(extra, f"{loc}.additionalProperties")

    walk(schema_root, root_location)
    return found


def _iter_properties(
    spec: Spec, schema_root: Any, root_location: str, visited: set[str]
) -> Iterator[tuple[str, dict[str, Any], str]]:
    resolved = follow_ref(spec, schema_root, root_location)
    schema, location = resolved.node, resolved.location
    if not isinstance(schema, dict) or location in visited:
        return
    visited.add(location)
    properties = schema.get("properties")
    if isinstance(properties, dict):
        for name, prop in properties.items():
            prop_location = f"{location}.properties.{name}"
            prop_resolved = follow_ref(spec, prop, prop_location)
            if isinstance(prop_resolved.node, dict):
                yield name, prop_resolved.node, prop_location
            yield from _iter_properties(spec, prop, prop_location, visited)
    items = schema.get("items")
    if isinstance(items, dict):
        yield from _iter_properties(spec, items, f"{location}.items", visited)
    elif isinstance(items, list):
        for index, child in enumerate(items):
            yield from _iter_properties(
                spec, child, f"{location}.items[{index}]", visited
            )
    for key in ("allOf", "anyOf", "oneOf"):
        variants = schema.get(key)
        if isinstance(variants, list):
            for index, child in enumerate(variants):
                yield from _iter_properties(
                    spec, child, f"{location}.{key}[{index}]", visited
                )
    extra = schema.get("additionalProperties")
    if isinstance(extra, dict):
        yield from _iter_properties(
            spec, extra, f"{location}.additionalProperties", visited
        )


def _check_request_bodies(
    ctx: _Context, op: Operation, seen: set[tuple[str, str]]
) -> list[Finding]:
    findings: list[Finding] = []
    method_label = op.method.upper()
    roots: list[tuple[Any, str]] = []
    if ctx.is_swagger2:
        params = op.node.get("parameters")
        if isinstance(params, list):
            for index, raw in enumerate(params):
                resolved = follow_ref(
                    ctx.spec, raw, f"{op.location}.parameters[{index}]"
                )
                node = resolved.node
                if (
                    isinstance(node, dict)
                    and node.get("in") == "body"
                    and isinstance(node.get("schema"), dict)
                ):
                    roots.append((node["schema"], f"{resolved.location}.schema"))
    else:
        raw_body = op.node.get("requestBody")
        if isinstance(raw_body, dict):
            resolved = follow_ref(ctx.spec, raw_body, f"{op.location}.requestBody")
            body = resolved.node
            if isinstance(body, dict):
                content = body.get("content")
                if isinstance(content, dict):
                    for media_type, media in content.items():
                        if isinstance(media, dict) and isinstance(
                            media.get("schema"), dict
                        ):
                            roots.append(
                                (
                                    media["schema"],
                                    f"{resolved.location}.content."
                                    f"{media_type}.schema",
                                )
                            )
    for schema, location in roots:
        for found in _find_additional_properties(ctx.spec, schema, location):
            key = ("API-010", found)
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                _finding(
                    "API-010",
                    ctx.file,
                    found,
                    "Request body schema sets `additionalProperties: true`, so "
                    "clients can send arbitrary extra fields.",
                    {"method": method_label, "path": op.path},
                )
            )
    return findings


def _check_response_fields(
    ctx: _Context, op: Operation, seen: set[tuple[str, str]]
) -> list[Finding]:
    findings: list[Finding] = []
    method_label = op.method.upper()
    responses = op.node.get("responses") or {}
    for code, raw in responses.items():
        code_str = str(code)
        if code_str != "default" and not _is_success_code(code_str):
            continue
        resolved = follow_ref(
            ctx.spec, raw, f"{op.location}.responses.{code_str}"
        )
        response = resolved.node
        if not isinstance(response, dict):
            continue
        for schema, location in _response_schemas(
            ctx, response, resolved.location
        ):
            visited: set[str] = set()
            for name, prop_node, prop_location in _iter_properties(
                ctx.spec, schema, location, visited
            ):
                if not is_sensitive_name(name):
                    continue
                if isinstance(prop_node, dict) and prop_node.get("writeOnly") is True:
                    continue
                key = ("API-013", prop_location)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    _finding(
                        "API-013",
                        ctx.file,
                        prop_location,
                        f"Response schema exposes sensitive field `{name}` without "
                        "`writeOnly: true`.",
                        {
                            "field": name,
                            "method": method_label,
                            "path": op.path,
                            "status": code_str,
                        },
                    )
                )
    return findings


def scan_spec(spec: Spec) -> ScanResult:
    """Scan one parsed spec."""
    return ScanResult(files_scanned=1, findings=tuple(evaluate_spec(spec)))


def scan_path(path: str | Path) -> ScanResult:
    """Load one JSON spec file and scan it."""
    return scan_spec(load_spec_file(path))
