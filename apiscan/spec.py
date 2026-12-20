"""Spec loading, validation and local reference resolution."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import unquote

from .models import ApiSpecError
from .rules import HTTP_METHODS


@dataclass(frozen=True)
class Spec:
    """A validated OpenAPI 3.x or Swagger 2.0 document."""

    label: str
    data: dict[str, Any]
    dialect: str  # "openapi3" or "swagger2"
    version: str


@dataclass(frozen=True)
class Resolved:
    """A node plus the JSON path where it lives after following ``$ref``."""

    node: Any
    location: str


@dataclass(frozen=True)
class Operation:
    """One HTTP operation under ``paths``."""

    method: str
    path: str
    node: dict[str, Any]
    path_item: dict[str, Any]

    @property
    def location(self) -> str:
        return f"paths.{self.path}.{self.method}"


def _validate_security(value: Any, where: str) -> None:
    if value is None:
        return
    if not isinstance(value, list):
        raise ApiSpecError(
            f"{where}: 'security' must be an array of requirement objects"
        )
    for entry in value:
        if not isinstance(entry, dict):
            raise ApiSpecError(f"{where}: 'security' entries must be JSON objects")


def _validate_parameters(value: Any, where: str) -> None:
    if value is None:
        return
    if not isinstance(value, list):
        raise ApiSpecError(f"{where}: 'parameters' must be an array")
    for entry in value:
        if not isinstance(entry, dict):
            raise ApiSpecError(f"{where}: 'parameters' entries must be JSON objects")


def parse_spec(data: Any, label: str = "spec") -> Spec:
    """Validate the document shape and detect OpenAPI 3.x or Swagger 2.0."""
    if not isinstance(data, dict):
        raise ApiSpecError(f"{label}: spec document must be a JSON object")

    if "openapi" in data:
        raw_version = data["openapi"]
        if not isinstance(raw_version, str):
            raise ApiSpecError(f"{label}: 'openapi' must be a version string")
        if not raw_version.startswith("3."):
            raise ApiSpecError(
                f"{label}: unsupported OpenAPI version '{raw_version}' "
                "(supported: OpenAPI 3.x and Swagger 2.0)"
            )
        dialect, version = "openapi3", raw_version
    elif "swagger" in data:
        raw_version = data["swagger"]
        if raw_version != "2.0":
            raise ApiSpecError(
                f"{label}: unsupported Swagger version '{raw_version}' "
                "(supported: OpenAPI 3.x and Swagger 2.0)"
            )
        dialect, version = "swagger2", "2.0"
    else:
        raise ApiSpecError(
            f"{label}: not an OpenAPI or Swagger document "
            "(missing 'openapi' or 'swagger' field)"
        )

    info = data.get("info")
    if info is not None and not isinstance(info, dict):
        raise ApiSpecError(f"{label}: 'info' must be a JSON object")

    _validate_security(data.get("security"), f"{label}: root")

    if dialect == "openapi3":
        components = data.get("components")
        if components is not None and not isinstance(components, dict):
            raise ApiSpecError(f"{label}: 'components' must be a JSON object")
        if isinstance(components, dict):
            schemes = components.get("securitySchemes")
            if schemes is not None and not isinstance(schemes, dict):
                raise ApiSpecError(
                    f"{label}: 'components.securitySchemes' must be a JSON object"
                )
        servers = data.get("servers")
        if servers is not None:
            if not isinstance(servers, list):
                raise ApiSpecError(f"{label}: 'servers' must be an array")
            for index, server in enumerate(servers):
                if not isinstance(server, dict):
                    raise ApiSpecError(
                        f"{label}: servers[{index}] must be a JSON object"
                    )
    else:
        definitions = data.get("securityDefinitions")
        if definitions is not None and not isinstance(definitions, dict):
            raise ApiSpecError(
                f"{label}: 'securityDefinitions' must be a JSON object"
            )
        schemes = data.get("schemes")
        if schemes is not None:
            if not isinstance(schemes, list):
                raise ApiSpecError(f"{label}: 'schemes' must be an array")
            for index, scheme in enumerate(schemes):
                if not isinstance(scheme, str):
                    raise ApiSpecError(f"{label}: schemes[{index}] must be a string")

    paths = data.get("paths")
    if paths is None:
        raise ApiSpecError(f"{label}: missing required field 'paths'")
    if not isinstance(paths, dict):
        raise ApiSpecError(f"{label}: 'paths' must be a JSON object")
    for path, item in paths.items():
        if not isinstance(item, dict):
            raise ApiSpecError(f"{label}: path '{path}' must be a JSON object")
        _validate_parameters(item.get("parameters"), f"{label}: path '{path}'")
        for method in HTTP_METHODS:
            if method not in item:
                continue
            operation = item[method]
            where = f"{method.upper()} {path}"
            if not isinstance(operation, dict):
                raise ApiSpecError(
                    f"{label}: {where}: operation must be a JSON object"
                )
            _validate_security(operation.get("security"), f"{label}: {where}")
            _validate_parameters(operation.get("parameters"), f"{label}: {where}")
            raw_body = operation.get("requestBody")
            if raw_body is not None and not isinstance(raw_body, dict):
                raise ApiSpecError(
                    f"{label}: {where}: 'requestBody' must be a JSON object"
                )
            responses = operation.get("responses")
            if responses is None:
                raise ApiSpecError(
                    f"{label}: {where}: missing required field 'responses'"
                )
            if not isinstance(responses, dict):
                raise ApiSpecError(
                    f"{label}: {where}: 'responses' must be a JSON object"
                )
            for code, response in responses.items():
                if not isinstance(response, dict):
                    raise ApiSpecError(
                        f"{label}: {where}: response '{code}' must be a JSON object"
                    )

    return Spec(label=label, data=data, dialect=dialect, version=version)


def _lookup_pointer(data: Any, ref: str, label: str) -> Resolved:
    pointer = ref[1:]
    if pointer == "":
        return Resolved(data, "")
    if not pointer.startswith("/"):
        raise ApiSpecError(f"{label}: unsupported $ref '{ref}'")
    current: Any = data
    tokens: list[str] = []
    for raw_token in pointer[1:].split("/"):
        token = unquote(raw_token).replace("~1", "/").replace("~0", "~")
        if isinstance(current, dict):
            if token not in current:
                raise ApiSpecError(f"{label}: unresolved $ref '{ref}'")
            current = current[token]
        elif isinstance(current, list):
            try:
                index = int(token)
            except ValueError:
                raise ApiSpecError(f"{label}: unresolved $ref '{ref}'") from None
            if index < 0 or index >= len(current):
                raise ApiSpecError(f"{label}: unresolved $ref '{ref}'")
            current = current[index]
        else:
            raise ApiSpecError(f"{label}: unresolved $ref '{ref}'")
        tokens.append(token)
    return Resolved(current, ".".join(tokens))


def follow_ref(spec: Spec, node: Any, location: str) -> Resolved:
    """Follow a chain of local ``$ref`` pointers.

    External references (anything that does not start with ``#``) are left
    untouched. Unresolved or circular local pointers raise ApiSpecError.
    """
    seen: set[str] = set()
    current = node
    current_location = location
    while isinstance(current, dict) and isinstance(current.get("$ref"), str):
        ref = current["$ref"]
        if not ref.startswith("#"):
            break
        if ref in seen:
            raise ApiSpecError(f"{spec.label}: circular $ref chain at '{ref}'")
        seen.add(ref)
        resolved = _lookup_pointer(spec.data, ref, spec.label)
        current, current_location = resolved.node, resolved.location
    return Resolved(current, current_location)


def load_spec_file(path: str | Path, label: str | None = None) -> Spec:
    """Read, decode, parse and validate one JSON spec file."""
    path = Path(path)
    label = label or path.as_posix()
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise ApiSpecError(f"{label}: file is not valid UTF-8 text") from exc
    except OSError as exc:
        raise ApiSpecError(
            f"{label}: cannot read file: {exc.strerror or exc}"
        ) from exc
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ApiSpecError(
            f"{label}: invalid JSON: {exc.msg} "
            f"(line {exc.lineno}, column {exc.colno})"
        ) from exc
    return parse_spec(data, label)


def iter_operations(spec: Spec) -> Iterator[Operation]:
    """Yield every operation under ``paths`` in document order."""
    paths = spec.data.get("paths") or {}
    for path, item in paths.items():
        if not isinstance(item, dict):
            continue
        for method in HTTP_METHODS:
            node = item.get(method)
            if isinstance(node, dict):
                yield Operation(method=method, path=path, node=node, path_item=item)
