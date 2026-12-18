"""Tests for the finding-name humanizer (presentation only — no vuln catalog)."""
from __future__ import annotations

from capis.state.naming import humanize_label, slugify


def test_acronyms_and_phrase_cleanup():
    assert humanize_label("cors-x-header-not-present") == "CORS X Header Missing"
    assert humanize_label("http_fingerprint") == "HTTP Fingerprint"
    assert humanize_label("tls-version") == "TLS Version"
    assert humanize_label("smb-os-discovery") == "SMB OS Discovery"


def test_tool_prefix_is_dropped():
    assert humanize_label("nuclei_swagger-api") == "Swagger API"
    assert humanize_label("nikto_item") == "Item"


def test_mixed_case_tokens():
    assert humanize_label("sqli") == "SQLi"
    assert humanize_label("graphql-introspection") == "GraphQL Introspection"


def test_empty_is_safe():
    assert humanize_label("") == "Finding"
    assert humanize_label(None) == "Finding"


def test_slugify():
    assert slugify("Public Swagger API") == "public-swagger-api"
    assert slugify("") == "finding"
    assert len(slugify("x" * 100)) <= 28
