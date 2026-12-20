"""Shared helpers for the apiscan test suite."""

from apiscan.engine import evaluate_spec
from apiscan.spec import parse_spec


def openapi(paths, **extra):
    """Build a minimal OpenAPI 3.0.3 document."""
    doc = {
        "openapi": "3.0.3",
        "info": {"title": "Test API", "version": "1.0.0"},
        "paths": paths,
    }
    doc.update(extra)
    return doc


def swagger(paths, **extra):
    """Build a minimal Swagger 2.0 document."""
    doc = {
        "swagger": "2.0",
        "info": {"title": "Test API", "version": "1.0.0"},
        "paths": paths,
    }
    doc.update(extra)
    return doc


def op(responses=None, **extra):
    """Build an operation object with a default 200 response."""
    doc = {
        "responses": responses
        if responses is not None
        else {"200": {"description": "OK"}}
    }
    doc.update(extra)
    return doc


def findings_for(doc, label="test.json"):
    """Parse and evaluate a document, returning findings in sorted order."""
    return evaluate_spec(parse_spec(doc, label))


def ids(findings):
    """Return the rule IDs of findings in order."""
    return [finding.rule_id for finding in findings]


def only(findings, rule_id):
    """Return only the findings for one rule ID."""
    return [finding for finding in findings if finding.rule_id == rule_id]


def bearer_schemes():
    """Return a reusable OpenAPI 3 bearer security scheme mapping."""
    return {
        "bearerAuth": {
            "type": "http",
            "scheme": "bearer",
            "bearerFormat": "JWT",
        }
    }
