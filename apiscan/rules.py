"""Detection rules and matching helpers for apiscan."""

from __future__ import annotations

from .models import Rule

HTTP_METHODS: tuple[str, ...] = (
    "get",
    "put",
    "post",
    "delete",
    "options",
    "head",
    "patch",
    "trace",
)
WRITE_METHODS: tuple[str, ...] = ("post", "put", "patch", "delete")

PUBLIC_PATH_HINTS: frozenset[str] = frozenset(
    {
        "public",
        "health",
        "healthz",
        "healthcheck",
        "ready",
        "readiness",
        "live",
        "liveness",
        "ping",
        "status",
        "version",
        "login",
        "signin",
        "sign-in",
        "signup",
        "sign-up",
        "register",
        "docs",
        "swagger",
        "openapi",
        "metrics",
        "favicon",
        "favicon.ico",
    }
)

SENSITIVE_NAMES: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "passphrase",
        "secret",
        "client_secret",
        "api_secret",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "auth_token",
        "api_key",
        "apikey",
        "x_api_key",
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
    }
)

SENSITIVE_SUFFIXES: tuple[str, ...] = (
    "password",
    "passwd",
    "passphrase",
    "secret",
    "token",
    "api_key",
    "apikey",
    "ssn",
    "credit_card",
    "card_number",
    "cvv",
    "private_key",
    "pin",
)

WILDCARD_PATH_NAMES: frozenset[str] = frozenset(
    {
        "path",
        "wildcard",
        "any",
        "proxy",
        "catchall",
        "all",
        "rest",
        "splat",
        "everything",
    }
)

RULES: tuple[Rule, ...] = (
    Rule(
        id="API-001",
        title="No authentication scheme defined",
        severity="critical",
        description=(
            "The document declares no security schemes (`components.securitySchemes` "
            "in OpenAPI 3 or `securityDefinitions` in Swagger 2), so callers have no "
            "documented way to authenticate."
        ),
        remediation=(
            "Declare at least one security scheme (for example OAuth 2.0, bearer HTTP "
            "authentication or an API key in a header) and reference it from `security`."
        ),
        security_severity="9.1",
        tags=("security", "api", "authentication"),
    ),
    Rule(
        id="API-002",
        title="Global security is missing or open",
        severity="high",
        description=(
            "The root `security` requirement is missing, empty, or contains an empty "
            "requirement object `{}`. Every operation is public unless it sets its own "
            "`security`."
        ),
        remediation=(
            'Add a root `security` requirement that names a declared scheme (for '
            'example `[{"bearerAuth": []}]`) and mark deliberate public operations '
            "with `security: []`."
        ),
        security_severity="8.2",
        tags=("security", "api", "authentication"),
    ),
    Rule(
        id="API-003",
        title="Unauthenticated mutating operation",
        severity="high",
        description=(
            "A POST, PUT, PATCH or DELETE operation has no effective security "
            "requirement, so anonymous callers can change state."
        ),
        remediation=(
            "Require an authentication scheme on the operation (directly or through "
            "root `security`), or document why the endpoint must stay public."
        ),
        security_severity="8.0",
        tags=("security", "api", "authorization"),
    ),
    Rule(
        id="API-004",
        title="Credential passed in a query parameter",
        severity="high",
        description=(
            "A security scheme passes credentials in a query parameter (`in: query`). "
            "Query strings leak into URLs, access logs, proxies and browser history."
        ),
        remediation=(
            "Move the credential to a header (for example `Authorization` or "
            "`X-API-Key`) or use OAuth 2.0 bearer tokens."
        ),
        security_severity="7.8",
        tags=("security", "api", "credentials"),
    ),
    Rule(
        id="API-005",
        title="Sensitive value in a query parameter",
        severity="high",
        description=(
            "A query parameter name matches a sensitive pattern (password, secret, "
            "token, SSN, credit card and similar), so the value leaks into URLs and logs."
        ),
        remediation=(
            "Move the value into a request body or a header, and never put secrets, "
            "passwords or personal data in the URL."
        ),
        security_severity="7.6",
        tags=("security", "api", "privacy"),
    ),
    Rule(
        id="API-006",
        title="Operation explicitly made public",
        severity="medium",
        description=(
            "A non-mutating operation sets an open `security` requirement (`[]` or "
            "`[{}]`) on a path that is not a known public endpoint, while root security "
            "protects other operations."
        ),
        remediation=(
            "Remove the open `security` override, or move the endpoint under a clearly "
            "public path if anonymous access is intended."
        ),
        security_severity="6.0",
        tags=("security", "api", "authorization"),
    ),
    Rule(
        id="API-007",
        title="Plain HTTP server URL",
        severity="high",
        description=(
            "A server URL (OpenAPI 3 `servers`) or scheme (Swagger 2 `schemes`) uses "
            "plain HTTP, so tokens and data can travel unencrypted."
        ),
        remediation=(
            "Serve the API over HTTPS only and remove `http` from the server URLs or "
            "`schemes`."
        ),
        security_severity="7.5",
        tags=("security", "api", "transport"),
    ),
    Rule(
        id="API-008",
        title="Protected operation lacks 401/403 responses",
        severity="low",
        description=(
            "An operation that requires authentication documents neither a 401 nor a "
            "403 response, so clients cannot see how authorization failures are reported."
        ),
        remediation=(
            "Document a 401 response for missing credentials and a 403 response for "
            "insufficient permissions."
        ),
        security_severity="3.0",
        tags=("security", "api", "contract"),
    ),
    Rule(
        id="API-009",
        title="Write operation lacks 429 response",
        severity="low",
        description=(
            "A POST, PUT, PATCH or DELETE operation documents no 429 (Too Many Requests) "
            "response, so rate limiting is not part of the contract."
        ),
        remediation=(
            "Add a 429 response with a `Retry-After` header to write operations that "
            "are rate limited."
        ),
        security_severity="2.5",
        tags=("security", "api", "availability"),
    ),
    Rule(
        id="API-010",
        title="Request body allows extra properties",
        severity="medium",
        description=(
            "A request body schema sets `additionalProperties: true`, so clients can "
            "send arbitrary fields that may bypass validation or logging controls."
        ),
        remediation=(
            "Set `additionalProperties: false` or list the accepted properties, then "
            "reject unknown fields at the edge."
        ),
        security_severity="5.5",
        tags=("security", "api", "input-validation"),
    ),
    Rule(
        id="API-011",
        title="Wildcard path parameter",
        severity="medium",
        description=(
            "A path template uses a catch-all parameter such as `{path}`, `{proxy+}` or "
            "`{any*}`. Wildcard routes widen the attack surface and can hide "
            "authorization gaps."
        ),
        remediation=(
            "Use a concrete resource segment or a typed identifier parameter, and "
            "validate the value before routing."
        ),
        security_severity="5.0",
        tags=("security", "api", "routing"),
    ),
    Rule(
        id="API-012",
        title="Default response without schema",
        severity="low",
        description=(
            "An operation declares a `default` response but no schema for it, so error "
            "payloads are undocumented and clients cannot validate them."
        ),
        remediation=(
            "Attach a schema to the `default` response content, or remove the response "
            "if no default applies."
        ),
        security_severity="2.0",
        tags=("security", "api", "contract"),
    ),
    Rule(
        id="API-013",
        title="Sensitive field exposed in response schema",
        severity="medium",
        description=(
            "A response schema contains a field with a sensitive name (password, "
            "secret, token, SSN, credit card and similar) that is not marked "
            "`writeOnly: true`."
        ),
        remediation=(
            "Remove the field from response schemas, or mark it `writeOnly: true` so it "
            "is never serialized to clients."
        ),
        security_severity="6.5",
        tags=("security", "api", "data-exposure"),
    ),
    Rule(
        id="API-014",
        title="HTTP Basic authentication scheme",
        severity="medium",
        description=(
            "A security scheme uses HTTP Basic authentication. Basic credentials are "
            "reusable, sent on every request and not protected by a second factor."
        ),
        remediation=(
            "Replace Basic authentication with OAuth 2.0, bearer tokens or an API key "
            "in a header, and require HTTPS."
        ),
        security_severity="5.3",
        tags=("security", "api", "authentication"),
    ),
)

RULES_BY_ID: dict[str, Rule] = {rule.id: rule for rule in RULES}


def allows_anonymous(security: object) -> bool:
    """True when a security requirement value lets anonymous callers in.

    A missing value, an empty array, or an array that contains an empty
    requirement object all allow anonymous access.
    """
    if not isinstance(security, list) or not security:
        return True
    for requirement in security:
        if not isinstance(requirement, dict) or not requirement:
            return True
    return False


def protects_operations(security: object) -> bool:
    """True when a security requirement value needs at least one scheme."""
    return not allows_anonymous(security)


def is_public_path(path: str) -> bool:
    """True when a path segment matches a known public endpoint name."""
    for segment in path.split("/"):
        if not segment or (segment.startswith("{") and segment.endswith("}")):
            continue
        if segment.lower() in PUBLIC_PATH_HINTS:
            return True
    return False


def normalize_name(name: str) -> str:
    """Lowercase a field name and fold dashes to underscores."""
    return name.strip().lower().replace("-", "_")


def is_sensitive_name(name: str) -> bool:
    """True when a parameter or property name looks like a secret or PII value."""
    normalized = normalize_name(name)
    if normalized in SENSITIVE_NAMES:
        return True
    return any(normalized.endswith("_" + suffix) for suffix in SENSITIVE_SUFFIXES)


def wildcard_parameters(path: str) -> list[str]:
    """Return catch-all path parameter names such as ``path`` or ``proxy+``."""
    matched: list[str] = []
    for segment in path.split("/"):
        if not (segment.startswith("{") and segment.endswith("}")):
            continue
        inner = segment[1:-1].strip()
        bare = inner.rstrip("+*")
        if inner.endswith(("+", "*")) or bare.lower() in WILDCARD_PATH_NAMES:
            matched.append(inner)
    return matched
