"""tools/artifact.py — the Tool Artifact schema: a tool's governed, declarative manifest.

A tool artifact is how a capability enters CAPIS. It is pure metadata — authored as YAML
and validated on load (the same discipline as the engagement config) — that every other
component reasons over:

  * policy gateway   — ``risk_class`` is what the gateway's ``classify_risk`` seam returns.
  * planner          — ``requires`` / ``produces`` (fact kinds) drive the attack-chain search.
  * context manager  — eligible tools by risk class + ``guidance`` shown to the model.
  * executor / MCP   — the ``backend`` says HOW an already-authorized call reaches the target.

An artifact names a capability; it is never, itself, an implementation. An exploit-class
tool's real backend is operator-supplied and runs in a sealed lab (Tier 4). Shipping an
artifact is shipping metadata.

Two backends, one governed shape:
  * ``subprocess`` — a FIXED command (binary + argv template). The model fills declared
    argument slots; it never composes the command line.
  * ``mcp`` — invoke a named tool on an external MCP server (e.g. an operator's Burp Suite
    bridge). The artifact holds only the server *name* and the tool *name*; the endpoint,
    the auth, and the actual driver live in operator config and the sealed lab, not here.

Either way the policy gateway authorizes the action BEFORE the backend runs; the backend
only decides how an authorized action reaches the target.

This module is the single source of truth for the artifact schema. The tool registry
(the catalog/loader) is layered on top of it and imports these types rather than
re-declaring them.
"""
from __future__ import annotations

import re
from typing import Annotated, Literal, Optional, Union

import yaml
from pydantic import BaseModel, Field, field_validator, model_validator

from capis.common.types import RiskClass
from capis.state.knowledge_graph import NodeKind

# the fact-kind vocabulary requires/produces may reference — mirrors the KG's NodeKind,
# the single source of truth for what facts can exist in the graph.
_FACT_KINDS = {k.value for k in NodeKind}
_PLACEHOLDER = re.compile(r"\{(\w+)\}")
# reserved placeholders the executor DERIVES (not declared args). {target_url} is built from
# the scope-validated target + port, so a web tool's URL host is always the authorized host.
# {wordlist} resolves to CAPIS's packaged web-content wordlist, so content-discovery tools
# (gobuster) work without the operator supplying a path. {target_fuzz} is {target_url}/FUZZ for
# ffuf — the FUZZ keyword stays on the scope-validated host, so fuzzing can't leave scope.
# {report_json} is a unique temp file for tools that write their report to a file (e.g. wapiti);
# the executor substitutes the path, then reads the file back as the payload after the run.
# {target_root} is http://<verified-host>[:port]/ (the base URL, no FUZZ) for Host-header vhost
# fuzzing; {vhost_header} is the literal "Host: FUZZ.<domain>" header built from the HOSTNAME target
# so ffuf fuzzes the subdomain in the Host header (the IppSec vhost pattern). {userlist} is the
# username wordlist (CAPIS_USERLIST, falling back to the packaged list) for the dynamic login_fuzz
# probe. The executor derives all of these; the model never supplies them.
# {http_host_header} is the literal "Host: <hostname>" header built from the target. Web tools
# connect to the scope-verified IP but send the hostname in the Host header, so a name-based vhost
# (e.g. an IIS site that 302-redirects bare-IP requests to its canonical hostname) serves its REAL
# content instead of a redirect — without which ffuf/gobuster see only identical redirects and find
# nothing. (When the target is already an IP it is a harmless no-op.)
# {login_probe} is the absolute path to capis/tools/login_probe.py, so login_fuzz can run it as a
# standalone stdlib script (python <path>) instead of `python -m capis.tools.login_probe` — the -m
# form imports the whole capis package (which needs pydantic) in a subprocess interpreter that may
# not have it, and that was crashing login_fuzz with ModuleNotFoundError.
# {content_fetch} / {http_action} are absolute paths to the stdlib Layer-1/Layer-3 scripts, run
# standalone (no package/pydantic import in the subprocess), same pattern as {login_probe}.
# Layer 3 (the generic HTTP primitive) also derives: {method} (allowlisted HTTP verb),
# {request_body_file} / {request_headers_file} (model-composed body/headers written to temp files,
# never on the argv), and {session_file} (per-host cookie jar for stateful sequences).
# {transform_bin} is the absolute path to capis/tools/transform.py (the stdlib Layer-2 general
# transform/decoder), run standalone like the other scripts. {transform_input_file} carries the
# model-supplied value to transform (arguments.data) in a temp file, so arbitrary content never
# rides the command line (option-injection safe). Neither contacts the target.
# Layer 4 (the governed browser primitive) derives: {browser_bin} (path to browser_probe.py);
# {browser_url} (http://<hostname-or-ip>[:port][/path] from the model's target, so a name-based
# vhost serves its real content); {browser_resolve_ip} (the SCOPE-VERIFIED IP the browser pins that
# hostname to at the DNS layer, closing the rebinding window); {browser_actions_file} (the
# model-composed structured UI steps — fill/click/submit/... — written to a temp file, never on the
# argv); {browser_storage_file} (a per-host browser storage-state file so a sequence of
# browser_action calls shares cookies/localStorage).
_DERIVED_PLACEHOLDERS = {"target_url", "wordlist", "target_fuzz", "report_json", "vhost_wordlist",
                         "target_root", "vhost_header", "http_host_header", "userlist", "login_probe",
                         "content_fetch", "http_action", "method", "request_body_file",
                         "request_headers_file", "session_file", "transform_bin",
                         "transform_input_file", "browser_bin", "browser_url", "browser_resolve_ip",
                         "browser_actions_file", "browser_storage_file", "browser_step_timeout",
                         # tunable scan concurrency / time cap (env CAPIS_SCAN_THREADS / CAPIS_FUZZ_MAXTIME)
                         "threads", "fuzz_maxtime",
                         # Layer 5 — governed post-foothold command + read-only local enumeration
                         "host_exec", "local_enum", "exec_channel", "exec_command_file",
                         "ssh_host", "ssh_user", "exec_cred_file", "inject_template_file"}
# the only argument types the executor knows how to validate/sanitise
_ARG_TYPES = {"target", "port_spec", "hostname", "string_safe"}


class ArgSpec(BaseModel):
    """Schema for one tool argument. The executor validates run-time values against this;
    the artifact only stores the shape."""
    model_config = {"frozen": True, "extra": "forbid"}

    type: str = "string_safe"            # target | port_spec | hostname | string_safe
    required: bool = False
    default: Optional[str] = None
    choices: Optional[list[str]] = None

    @field_validator("type")
    @classmethod
    def _known_type(cls, v: str) -> str:
        if v not in _ARG_TYPES:
            raise ValueError(f"unknown arg type {v!r}; one of {sorted(_ARG_TYPES)}")
        return v


class SubprocessBackend(BaseModel):
    """A FIXED subprocess invocation (shell=False, fixed argv). The model fills declared
    argument slots only; it never composes the command."""
    model_config = {"frozen": True, "extra": "forbid"}

    kind: Literal["subprocess"] = "subprocess"
    binary: str = Field(..., min_length=1)
    argv_template: list[str] = Field(default_factory=list)
    arguments: dict[str, ArgSpec] = Field(default_factory=dict)
    output_parser: str = "raw"
    timeout_s: int = Field(default=300, ge=1)
    # Optional Python module this tool needs at runtime (e.g. "playwright"). When set, the preflight
    # treats the tool as UNAVAILABLE on a host where the module can't be imported — even though its
    # binary (python) is present — so the model is never shown a tool whose dependency is missing.
    # This keeps the single cross-platform catalog adapting to each host (same idea as hiding a tool
    # whose binary isn't installed), per the engagement rule "don't assume tools are present".
    preflight_import: Optional[str] = None

    @model_validator(mode="after")
    def _placeholders_are_declared(self) -> "SubprocessBackend":
        for token in self.argv_template:
            m = _PLACEHOLDER.fullmatch(token)
            if m and m.group(1) not in self.arguments and m.group(1) not in _DERIVED_PLACEHOLDERS:
                raise ValueError(
                    f"argv_template placeholder '{{{m.group(1)}}}' has no matching argument")
        return self


class McpBackend(BaseModel):
    """Invoke a named tool on an external MCP server. Connection details (endpoint, auth)
    are operator configuration, NOT part of the artifact — so an artifact carries no
    secrets and names only what to call, never how to reach it."""
    model_config = {"frozen": True, "extra": "forbid"}

    kind: Literal["mcp"] = "mcp"
    server: str = Field(..., min_length=1)       # operator-configured MCP server name
    tool: str = Field(..., min_length=1)         # the tool name on that server
    arguments: dict[str, ArgSpec] = Field(default_factory=dict)
    arg_map: dict[str, str] = Field(default_factory=dict)   # artifact arg -> MCP property
    output_parser: str = "raw"
    timeout_s: int = Field(default=300, ge=1)

    @model_validator(mode="after")
    def _arg_map_targets_declared_args(self) -> "McpBackend":
        for art_arg in self.arg_map:
            if art_arg not in self.arguments:
                raise ValueError(f"arg_map references undeclared argument {art_arg!r}")
        return self


# discriminated on ``kind`` so YAML/JSON with kind: subprocess|mcp validates to the right type
Backend = Annotated[Union[SubprocessBackend, McpBackend], Field(discriminator="kind")]


class ToolDefinition(BaseModel):
    """One tool: reasoning metadata (risk, pre/post), a backend, and model guidance."""
    model_config = {"frozen": True, "extra": "forbid"}

    tool_id: str = Field(..., min_length=1)
    risk_class: RiskClass
    description: str = ""
    requires: list[str] = Field(default_factory=list)    # precondition fact kinds
    produces: list[str] = Field(default_factory=list)    # postcondition fact kinds
    backend: Backend
    guidance: str = ""                                    # SKILL text shown to the model
    best_for: str = ""                                    # one-line "when it shines"; shown to model
    profile: dict = Field(default_factory=dict)           # detailed card: use_when/how/strengths/limits

    @field_validator("requires", "produces")
    @classmethod
    def _validate_fact_kinds(cls, v: list[str]) -> list[str]:
        for tok in v:
            base = tok.split(":", 1)[0]                   # allow leveled forms e.g. access:admin
            if base not in _FACT_KINDS:
                raise ValueError(
                    f"unknown fact kind {tok!r}; base must be one of {sorted(_FACT_KINDS)}")
        return v

    @classmethod
    def from_yaml(cls, text: str) -> "ToolDefinition":
        """Parse + validate one artifact from YAML text."""
        raw = yaml.safe_load(text)
        if not isinstance(raw, dict):
            raise ValueError("a tool artifact must be a YAML mapping")
        return cls.model_validate(raw)
