"""Tests for the tool-artifact schema.

Domain inputs (artifact dicts / YAML). The schema is engagement-independent — it describes
the toolkit, not a customer — so there is no scenario fixture here; validation is asserted
against the fact-kind vocabulary and the two backend shapes.
"""
from __future__ import annotations

import pytest
from pydantic import ValidationError

from capis.tools.artifact import (
    ToolDefinition, SubprocessBackend, McpBackend,
)

_SUBPROCESS_YAML = """
tool_id: tcp_scan
risk_class: recon
produces: ["host", "service"]
backend:
  kind: subprocess
  binary: nmap
  argv_template: ["-sT", "-p", "{ports}", "{target}"]
  arguments:
    target: {type: target, required: true}
    ports: {type: port_spec, default: "1-1000"}
"""

_MCP_ARTIFACT = {
    "tool_id": "burp.active_scan",
    "risk_class": "exploit",
    "requires": ["service"],
    "produces": ["finding"],
    "backend": {
        "kind": "mcp", "server": "burp", "tool": "active_scan",
        "arguments": {"url": {"type": "string_safe", "required": True}},
        "arg_map": {"url": "url"},
    },
}


def test_subprocess_artifact_loads_from_yaml():
    defn = ToolDefinition.from_yaml(_SUBPROCESS_YAML)
    assert defn.tool_id == "tcp_scan"
    assert isinstance(defn.backend, SubprocessBackend)
    assert defn.backend.binary == "nmap"


def test_mcp_artifact_validates_and_discriminates_backend():
    defn = ToolDefinition.model_validate(_MCP_ARTIFACT)
    assert isinstance(defn.backend, McpBackend)       # discriminated on kind
    assert defn.backend.server == "burp" and defn.backend.tool == "active_scan"


def test_leveled_fact_kind_is_accepted():
    defn = ToolDefinition.model_validate({**_MCP_ARTIFACT, "produces": ["access:admin"]})
    assert defn.produces == ["access:admin"]


def test_unknown_fact_kind_is_rejected():
    with pytest.raises(ValidationError):
        ToolDefinition.model_validate({**_MCP_ARTIFACT, "requires": ["widget"]})


def test_undeclared_argv_placeholder_is_rejected():
    with pytest.raises(ValidationError):
        SubprocessBackend(binary="nmap", argv_template=["{missing}"], arguments={})


def test_unknown_arg_type_is_rejected():
    bad = {**_MCP_ARTIFACT,
           "backend": {**_MCP_ARTIFACT["backend"],
                       "arguments": {"url": {"type": "weird"}}, "arg_map": {}}}
    with pytest.raises(ValidationError):
        ToolDefinition.model_validate(bad)


def test_mcp_arg_map_must_reference_a_declared_argument():
    with pytest.raises(ValidationError):
        McpBackend(server="burp", tool="x", arguments={}, arg_map={"url": "url"})


def test_extra_fields_are_forbidden():
    with pytest.raises(ValidationError):
        ToolDefinition.model_validate({**_MCP_ARTIFACT, "unexpected": "field"})


def test_from_yaml_rejects_non_mapping():
    with pytest.raises(ValueError):
        ToolDefinition.from_yaml("- a\n- b\n")


def test_definitions_are_frozen():
    defn = ToolDefinition.model_validate(_MCP_ARTIFACT)
    with pytest.raises(ValidationError):
        defn.risk_class = "recon"       # frozen: immutable after load
