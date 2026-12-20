# apiscan

[![CI](https://github.com/Deelade/apiscan/actions/workflows/ci.yml/badge.svg)](https://github.com/Deelade/apiscan/actions/workflows/ci.yml)

Security auditor for OpenAPI 3.x and Swagger 2.0 specification JSON files. apiscan reads an API spec, flags authentication, transport, input and data-exposure weaknesses with 14 rules mapped to stable IDs and severities, and reports them as text, JSON or SARIF 2.1.0 for code scanning. Written in Python 3.10+ with zero external dependencies.

## Why

API specs are the contract that gateways, SDK generators and reviewers trust. When a spec forgets authentication, passes keys in query strings, serves plain HTTP or exposes a password field in a response schema, every client built from that spec inherits the flaw. apiscan is a fast, offline check you can run in a terminal or a CI job before a spec is published.

## How it works

1. **Load and validate** one JSON spec file, detect OpenAPI 3.x or Swagger 2.0, and check the document shape (paths, operations, responses, security arrays, parameters).
2. **Resolve** local `$ref` pointers (`#/components/...`, `#/definitions/...`, escaped `~0`/`~1` tokens, list indexes) with loop protection. External references are left untouched.
3. **Evaluate** every rule: security schemes and requirements, server transport, query parameters, path templates, request body schemas (recursively through properties, items, combinators and referenced schemas) and 2xx/default response schemas.
4. **Report** findings sorted by severity (critical, high, medium, low), then file, location and rule ID.

## Requirements

Python 3.10 or newer. No third-party packages.

## Usage

Run from the repository root:

```
python -m apiscan scan SPEC.json [--format text|json|sarif] [--min-severity critical|high|medium|low] [-o FILE]
python -m apiscan scan --spec SPEC.json [--format text|json|sarif] [--min-severity ...] [-o FILE]
python -m apiscan rules
python -m apiscan --version
```

`SPEC.json` must be a JSON file. YAML specs are not parsed; convert them to JSON first (for example with `python -c "import json,sys,yaml; json.dump(yaml.safe_load(open(sys.argv[1])), open(sys.argv[2], 'w'))" spec.yaml spec.json` with PyYAML installed). Give the file either as the positional argument or with `--spec`, not both.

### Example: a spec with no authentication

```
$ python -m apiscan scan examples/no-auth.json
apiscan 1.0.0: scanned 1 file, 6 findings (critical 1, high 3, medium 0, low 2)

[CRITICAL] API-001 No authentication scheme defined - examples/no-auth.json components.securitySchemes
  The spec declares no authentication scheme; `components.securitySchemes` is missing or empty.
  Evidence: spec_version=3.1.0; dialect=openapi3; security_schemes=0
  Fix: Declare at least one security scheme (for example OAuth 2.0, bearer HTTP authentication or an API key in a header) and reference it from `security`.

[HIGH] API-003 Unauthenticated mutating operation - examples/no-auth.json paths./tasks.post
  `POST /tasks` allows anonymous access: it inherits the open default security.
  Evidence: method=POST; path=/tasks; inherited=true; security=null
  Fix: Require an authentication scheme on the operation (directly or through root `security`), or document why the endpoint must stay public.

[HIGH] API-003 Unauthenticated mutating operation - examples/no-auth.json paths./tasks/{id}.delete
  `DELETE /tasks/{id}` allows anonymous access: it inherits the open default security.
  Evidence: method=DELETE; path=/tasks/{id}; inherited=true; security=null
  Fix: Require an authentication scheme on the operation (directly or through root `security`), or document why the endpoint must stay public.

[HIGH] API-002 Global security is missing or open - examples/no-auth.json security
  Global `security` is missing, so every operation is public unless it sets its own security.
  Evidence: global_security=null; present=false
  Fix: Add a root `security` requirement that names a declared scheme (for example `[{"bearerAuth": []}]`) and mark deliberate public operations with `security: []`.

[LOW] API-009 Write operation lacks 429 response - examples/no-auth.json paths./tasks.post.responses
  `POST /tasks` changes state but declares no 429 (rate limited) response.
  Evidence: method=POST; path=/tasks; responses=["201", "400"]
  Fix: Add a 429 response with a `Retry-After` header to write operations that are rate limited.

[LOW] API-009 Write operation lacks 429 response - examples/no-auth.json paths./tasks/{id}.delete.responses
  `DELETE /tasks/{id}` changes state but declares no 429 (rate limited) response.
  Evidence: method=DELETE; path=/tasks/{id}; responses=["204"]
  Fix: Add a 429 response with a `Retry-After` header to write operations that are rate limited.
```

That run exits with code `1` because findings at or above the default `--min-severity high` threshold exist.

### Example: a Swagger 2.0 spec with query API keys

```
$ python -m apiscan scan examples/query-keys.json
apiscan 1.0.0: scanned 1 file, 5 findings (critical 0, high 2, medium 2, low 1)

[HIGH] API-005 Sensitive value in a query parameter - examples/query-keys.json paths./orders.get.parameters[0]
  `GET /orders` takes sensitive value `access_token` in a query parameter.
  Evidence: method=GET; path=/orders; parameter=access_token; in=query
  Fix: Move the value into a request body or a header, and never put secrets, passwords or personal data in the URL.

[HIGH] API-004 Credential passed in a query parameter - examples/query-keys.json securityDefinitions.apiKeyQuery.in
  Security scheme `apiKeyQuery` passes credentials in a query parameter, where they leak into URLs, logs, proxies and browser history.
  Evidence: scheme=apiKeyQuery; in=query; type=apiKey
  Fix: Move the credential to a header (for example `Authorization` or `X-API-Key`) or use OAuth 2.0 bearer tokens.

[MEDIUM] API-010 Request body allows extra properties - examples/query-keys.json definitions.OrderInput.additionalProperties
  Request body schema sets `additionalProperties: true`, so clients can send arbitrary extra fields.
  Evidence: method=POST; path=/orders
  Fix: Set `additionalProperties: false` or list the accepted properties, then reject unknown fields at the edge.

[MEDIUM] API-014 HTTP Basic authentication scheme - examples/query-keys.json securityDefinitions.basicAuth
  Security scheme `basicAuth` uses HTTP Basic authentication; credentials are reusable and not protected by a second factor.
  Evidence: scheme=basicAuth; type=basic
  Fix: Replace Basic authentication with OAuth 2.0, bearer tokens or an API key in a header, and require HTTPS.

[LOW] API-012 Default response without schema - examples/query-keys.json paths./orders.post.responses.default
  The default response of `POST /orders` declares no schema, so error payloads are undocumented.
  Evidence: method=POST; path=/orders; response=default
  Fix: Attach a schema to the `default` response content, or remove the response if no default applies.
```

### Bundled examples

| File | What it contains | Findings |
| --- | --- | --- |
| `examples/good.json` | OpenAPI 3.0.3 Notes API with bearer auth, HTTPS, schema-typed bodies and documented errors | 0 |
| `examples/no-auth.json` | OpenAPI 3.1.0 Task API with no security schemes and no root `security` | 6 (1 critical, 3 high, 2 low) |
| `examples/query-keys.json` | Swagger 2.0 Orders API with a query API key, basic auth, `additionalProperties: true` and a schema-less default response | 5 (2 high, 2 medium, 1 low) |
| `examples/http-sensitive.json` | OpenAPI 3.0.3 Profile API with an `http://` server, an `ssn` query parameter, a public admin GET, a public PUT, a wildcard path and an exposed `password` field | 9 (3 high, 4 medium, 2 low) |

The clean spec exits with code `0`:

```
$ python -m apiscan scan examples/good.json --format text
apiscan 1.0.0: scanned 1 file, 0 findings (critical 0, high 0, medium 0, low 0)

No findings.
```

### Other formats

```
$ python -m apiscan scan examples/good.json --format json
{
  "tool": "apiscan",
  "version": "1.0.0",
  "files_scanned": 1,
  "summary": {
    "total": 0,
    "critical": 0,
    "high": 0,
    "medium": 0,
    "low": 0
  },
  "findings": []
}
```

With `--spec` and a failing spec, the same JSON shape reports the totals (`python -m apiscan scan --spec examples/no-auth.json --format json` gives a summary of `total 6, critical 1, high 3, medium 0, low 2` and first finding `API-001` at `components.securitySchemes`).

`--format sarif` emits a SARIF 2.1.0 log with rule metadata (title, description, help text, `security-severity`, tags and default level) and one result per finding. For `examples/query-keys.json` it contains 14 rules and 5 results. Use `-o report.sarif` to write to a file instead of stdout.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Scan completed, no finding at or above `--min-severity` (default `high`) |
| `1` | Scan completed and at least one finding is at or above `--min-severity` |
| `2` | Usage, I/O or spec error (missing file, invalid JSON, unsupported version, malformed document, bad flags) |

## Rules

| ID | Severity | Detects |
| --- | --- | --- |
| API-001 | critical | No security scheme declared (`components.securitySchemes` or `securityDefinitions` missing or empty) |
| API-002 | high | Root `security` missing, empty, or containing an empty requirement `{}` |
| API-003 | high | POST, PUT, PATCH or DELETE operation with no effective security requirement |
| API-004 | high | Security scheme passes credentials in a query parameter (`in: query`) |
| API-005 | high | Query parameter with a sensitive name (password, secret, token, SSN, credit card and similar) |
| API-006 | medium | Non-mutating operation sets `security: []` or `[{}]` on a non-public path while root security protects other operations |
| API-007 | high | OpenAPI 3 `servers[].url` or Swagger 2 `schemes` uses plain `http` |
| API-008 | low | Protected operation documents neither a 401 nor a 403 response |
| API-009 | low | POST, PUT, PATCH or DELETE operation documents no 429 response |
| API-010 | medium | Request body schema sets `additionalProperties: true` (inline, nested, composed or referenced schemas) |
| API-011 | medium | Path template uses a catch-all parameter such as `{path}`, `{proxy+}` or `{any*}` |
| API-012 | low | `default` response declares no schema |
| API-013 | medium | 2xx or default response schema contains a sensitive field not marked `writeOnly: true` |
| API-014 | medium | Security scheme uses HTTP Basic authentication |

Every finding carries the rule ID, severity, file, location (a JSON path such as `paths./orders.post.responses.default` or `components.schemas.User.properties.password`), plain detail, evidence and a concrete fix. Findings on shared referenced components are reported once.

Path names in `PUBLIC_PATH_HINTS` (`public`, `health`, `healthz`, `ready`, `live`, `ping`, `status`, `login`, `signin`, `signup`, `register`, `docs`, `swagger`, `openapi`, `metrics`, `favicon` and related names, matched as complete path segments) are treated as deliberate public endpoints for API-006.

## Project layout

```
apiscan/
  __init__.py    version
  __main__.py    python -m apiscan entry point
  models.py      Rule, Finding, ScanResult, ApiSpecError
  rules.py       rule catalog, path and name matching helpers
  spec.py        JSON loading, validation, local $ref resolution, operation iteration
  engine.py      rule evaluation and schema walking
  formats.py     text, JSON and SARIF 2.1.0 renderers
  cli.py         argparse CLI and exit codes
tests/           unittest suite (267 tests)
examples/        four sample specs
```

## Tests

```
python -m unittest discover -s tests -v
```

The suite has 267 tests and covers version detection and validation errors, file loading, `$ref` resolution (chains, escaping, list indexes, circular pointers, external refs), path/name matching helpers, every rule with positive and negative cases, referenced and cyclic schemas, all three output formats, SARIF rule metadata and result mapping, and CLI flags, exit codes and thresholds. CI runs the same tests and demo commands on Python 3.10, 3.11 and 3.12.

## Limitations

- Static heuristics on the spec document only. It does not send requests, exercise endpoints or inspect server code.
- JSON specs only; YAML is not parsed.
- Local `$ref` pointers only. External `$ref` documents are left untouched and ignored by schema rules; path item `$ref` objects are not resolved.
- The rule set is a curated list, not a full OpenAPI validator. OAuth scope details, cookie settings and response header semantics are not audited.
- Server transport checks cover root `servers` (OpenAPI 3) and root `schemes` (Swagger 2), not path-level or operation-level `servers`.
- Request body checks cover `properties`, `patternProperties`, `items`, `allOf`, `anyOf`, `oneOf` and `additionalProperties`; `not`, `if`/`then`/`else` and remote schemas are not walked.
- Sensitive-name detection is a curated list plus suffix matching (`password`, `secret`, `token`, `api_key`, `ssn`, `credit_card`, `card_number`, `cvv`, `private_key`, `pin`). It can miss unusual field names and may flag some names you consider harmless.
- Response schema checks inspect 2xx and `default` responses only; 4xx and 5xx schemas are skipped.

## License

MIT. See [LICENSE](LICENSE).
