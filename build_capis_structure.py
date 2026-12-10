#!/usr/bin/env python3
"""
build_capis_structure.py — creates the full CAPIS project skeleton.

Run once:  python3 build_capis_structure.py
Creates the `capis/` project with every component as a self-documenting placeholder,
grouped by the subsystems from the v1 architecture. Already-built components are marked
DONE; the rest are TODO stubs you fill in as you build. Safe to re-run: it never
overwrites a file that already has real content (only creates missing ones).
"""
from pathlib import Path

ROOT = Path("capis")

# Each module: path -> (docstring, status, reads/writes note)
# status: DONE | TODO ; tier from the build checklist.
MODULES = {
    # ---- engagement management ----
    "capis/engagement/config.py": (
        "Operator-supplied authorization for one engagement: allowlist, risk policy, "
        "budgets. Source of truth; validated on load; immutable at runtime.",
        "DONE", "Read by: scope enforcer, policy gateway, orchestrator."),
    "capis/engagement/orchestrator.py": (
        "Engagement controller / orchestrator. The deterministic CONTROL LOOP: starts a "
        "cycle, reads progress + coverage, decides continue-or-stop, enforces budgets, "
        "triggers the report on termination.",
        "TODO (Tier 1)", "Reads: config budgets, KG progress, coverage status. Drives: context manager. Triggers: reporting."),
    "capis/engagement/kill_switch.py": (
        "Kill switch / circuit breaker. Halts in-flight execution immediately and signals "
        "the orchestrator to wrap up (which still produces a report).",
        "TODO (Tier 1)", "Signals: executor (halt now), orchestrator (stop + wrap up)."),

    # ---- reasoning layer ----
    "capis/reasoning/context_manager.py": (
        "Context manager. Assembles what the model sees each turn: relevant KG slice, "
        "retrieved reference material, eligible tools + validated opportunities + coverage "
        "gaps; summarizes and fits the token budget.",
        "TODO (Tier 1, upgrade)", "Reads: KG, reference store, opportunity queue, coverage. Feeds: hosted model."),
    "capis/reasoning/hosted_model.py": (
        "Hosted model integration. Wraps Claude / OpenAI API as a decider: takes assembled "
        "context, returns a proposed action (intent JSON). The model only proposes.",
        "TODO (Tier 1)", "Reads: context. Emits: proposed action to the policy gateway."),
    "capis/reasoning/reference_store.py": (
        "Reference store (RAG). MITRE ATT&CK, tool docs, past-engagement notes the model "
        "can retrieve. Grounds reasoning; the substitute for fine-tuning.",
        "TODO (Tier 3)", "Read by: context manager."),

    # ---- control plane (deterministic guards) ----
    "capis/control/gateway.py": (
        "Policy gateway. The checkpoint every proposed action passes: allowlist check, "
        "risk-class check, and (for exploit-class) human approval. The model never reaches "
        "a tool without passing here.",
        "TODO (Tier 1, CRITICAL)", "Reads: config (allowlist/risk policy), scope enforcer. Writes: audit log. Routes: MCP server."),
    "capis/control/scope.py": (
        "Scope enforcer. The in-bounds check the gateway calls: is this target within the "
        "engagement scope? Owns the explicit, logged hostname->IP resolution step.",
        "TODO (Tier 1, adapt)", "Reads: config allowlist. Called by: policy gateway."),
    "capis/control/credential_vault.py": (
        "Credential vault. Holds secrets; releases them only for already-approved calls, so "
        "the model never sees raw credentials.",
        "TODO (Tier 2)", "Read by: policy gateway (for approved exploit calls)."),
    "capis/control/audit_log.py": (
        "Audit log. Records every decision AND every result for later review and reporting.",
        "TODO (Tier 1, adapt)", "Written by: policy gateway (decisions), executor (results). Read by: reporting engine."),

    # ---- tool execution (MCP) ----
    "capis/tools/mcp_server.py": (
        "MCP server(s): recon + exploit, split by risk class. Advertises tools from the "
        "registry. The gateway's checks run as the first step of every tool handler so "
        "co-location can't bypass them.",
        "TODO (Tier 0, adapt)", "Holds: tool registry. Governed by: policy gateway. Calls: executor."),
    "capis/tools/registry.py": (
        "Tool registry. Loads tool definitions (manifest + schema + guidance + pre/post) "
        "from tools/manifests/. Adding a tool = adding a folder.",
        "TODO (Tier 0, adapt)", "Read by: MCP server, planner (capabilities), context manager."),
    "capis/tools/executor.py": (
        "Scope-bound executor. Runs a declared tool as a FIXED subprocess invocation "
        "(fixed argv, shell=False). The single place real traffic reaches the target.",
        "TODO (Tier 0, reuse)", "Called by: MCP server. Writes results to: parsers, audit log."),
    "capis/tools/rate_limiter.py": (
        "Rate limiter / pacing. Controls how fast tool calls fire.",
        "TODO (Tier 3)", "In the execution path between MCP server and executor."),
    "capis/tools/cache.py": (
        "Result cache — RECON-CLASS ONLY. Avoids re-scanning. Exploit calls skip it "
        "(target state changes after acting).",
        "TODO (Tier 3)", "Consulted by: executor, for recon-class calls only."),
    "capis/tools/parsers.py": (
        "Result parsers / KG updater. Turn raw tool output into typed KG nodes. The ONLY "
        "writers of the knowledge graph.",
        "TODO (Tier 0, reuse)", "Reads: executor output. Writes: knowledge graph."),

    # ---- state and planning (deterministic) ----
    "capis/state/knowledge_graph.py": (
        "Knowledge graph — canonical engagement state (hosts, services, identities, "
        "credentials, access). Everything trusts this. Behavioral-only vuln classes.",
        "TODO (Tier 0, reuse)", "Written by: parsers. Read by: planner, coverage, context manager, reporting."),
    "capis/state/graph_backend.py": (
        "Graph DB backend. Pluggable persistence for the KG (in-memory default; Neo4j for "
        "durability + fast relationship queries).",
        "TODO (Tier 3, migrate)", "Backs: knowledge_graph."),
    "capis/state/planner.py": (
        "Symbolic attack planner. Deterministic graph search over capability pre/post "
        "conditions -> multi-step attack chains, ranked by impact x confidence.",
        "TODO (Tier 2, reuse)", "Reads: KG, registry capabilities. Feeds: verifier."),
    "capis/state/verifier.py": (
        "Verification agent. Grounds each proposed chain in real KG evidence; rejects "
        "ungrounded, duplicate, out-of-scope, or inconsistent opportunities.",
        "TODO (Tier 2, reuse)", "Reads: planner output, KG. Feeds: opportunity queue."),
    "capis/state/opportunity_queue.py": (
        "Attack opportunity queue. Holds validated opportunities awaiting the exploitation "
        "phase.",
        "TODO (Tier 2, formalize)", "Written by: verifier. Read by: context manager."),
    "capis/state/coverage.py": (
        "Coverage validator. Tracks unexplored surface; feeds coverage gaps back so the "
        "agent knows what it hasn't explored.",
        "TODO (Tier 2, build)", "Reads: KG. Feeds: context manager, orchestrator."),

    # ---- output and operations ----
    "capis/output/observability.py": (
        "Observability / operator console feed. Live events + the approval UI surface the "
        "gateway needs.",
        "TODO (Tier 3)", "Reads events from: gateway, executor."),
    "capis/output/reporting.py": (
        "Reporting engine. Produces the pentest deliverable (findings, evidence, "
        "remediation) from the KG + audit log. The point of the whole exercise.",
        "TODO (Tier 3)", "Reads: KG, audit log. Triggered by: orchestrator on termination."),

    # ---- common ----
    "capis/common/types.py": (
        "Shared vocabulary used across subsystems (risk classes, approval modes, common "
        "dataclasses). Imported by engagement/config.py and the control plane. Keeping it "
        "here avoids circular imports between subsystems.",
        "TODO (refactor target)", "Imported by: engagement, control, tools."),
    "capis/common/errors.py": (
        "CAPIS exception hierarchy (ScopeViolation, NotAuthorized, BudgetExceeded, "
        "ToolExecutionError, ...). One place so callers can catch precisely.",
        "TODO", "Imported everywhere."),
}

# Subpackage docstrings for each __init__.py
SUBPACKAGES = {
    "capis": "CAPIS — authorized multi-agent penetration-testing platform (hosted-model architecture).",
    "capis/engagement": "Engagement management: config (authorization), orchestrator (control loop), kill switch.",
    "capis/reasoning": "Reasoning layer: context manager, hosted-model decider, reference store (RAG).",
    "capis/control": "Control plane (deterministic guards): policy gateway, scope enforcer, credential vault, audit log.",
    "capis/tools": "Tool execution (MCP): server, registry, executor, rate limiter, cache, parsers.",
    "capis/state": "State and planning: knowledge graph, graph backend, planner, verifier, opportunity queue, coverage.",
    "capis/output": "Output and operations: observability feed, reporting engine.",
    "capis/common": "Shared types, vocabulary, and errors used across subsystems.",
}

TEST_DIRS = ["engagement", "reasoning", "control", "tools", "state", "output", "common"]

PYPROJECT = '''\
[build-system]
requires = ["setuptools>=68", "wheel"]
build-backend = "setuptools.build_meta"

[project]
name = "capis"
version = "0.1.0"
description = "CAPIS — authorized multi-agent penetration-testing platform"
requires-python = ">=3.10"
dependencies = [
    "pydantic>=2.0",
    "pyyaml>=6.0",
    "networkx>=3.0",
]

[project.optional-dependencies]
model = ["anthropic>=0.39", "openai>=1.0"]
graph = ["neo4j>=5.0"]
dev = ["pytest>=7.0", "pytest-cov", "mypy", "ruff"]

[tool.setuptools.packages.find]
include = ["capis*"]

[tool.pytest.ini_options]
testpaths = ["tests"]
'''

README = '''\
# CAPIS

Authorized multi-agent penetration-testing platform (hosted-model architecture).

Deterministic systems own every safety-critical decision; the hosted model handles only
reasoning. Built component by component — see the build checklist.

## Layout
- `capis/engagement/` — authorization config, orchestrator, kill switch
- `capis/reasoning/`  — context manager, hosted-model decider, reference store (RAG)
- `capis/control/`    — policy gateway, scope enforcer, credential vault, audit log
- `capis/tools/`      — MCP server, registry, executor, rate limiter, cache, parsers
- `capis/state/`      — knowledge graph, planner, verifier, opportunity queue, coverage
- `capis/output/`     — observability, reporting

Each module's docstring states what it is, what reads/writes it, and its build status.

## Install (editable, for development)
    pip install -e ".[dev]"

## Test
    pytest
'''

GITIGNORE = '''\
__pycache__/
*.py[cod]
.pytest_cache/
.mypy_cache/
.ruff_cache/
*.egg-info/
.venv/
venv/
.env
runs/
*.log
'''

RUN_SCRIPT = '''\
"""scripts/run_engagement.py — entry point: wire the components into one engagement run.

Fill this in as components come online. For now it loads and prints the engagement
config to prove the package imports and the authorization source works.
"""
from pathlib import Path
from capis import EngagementConfig

def main():
    cfg = EngagementConfig.load(Path(__file__).parent.parent / "examples" / "engagement.example.yaml")
    print(f"Loaded engagement {cfg.engagement_id} for {cfg.client_name}")
    print(f"Allowlist: {[e.value for e in cfg.allowlist]}")
    print(f"Budgets: {cfg.budgets.max_actions} actions, {cfg.budgets.max_duration_minutes} min")

if __name__ == "__main__":
    main()
'''


def stub(docstring: str, status: str, note: str) -> str:
    return (f'"""{docstring}\n\n'
            f'Status: {status}\n'
            f'{note}\n'
            f'"""\n\n'
            f'# TODO: implement this component.\n')


def write_if_absent(path: Path, content: str) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and path.stat().st_size > 0:
        return "skip"
    path.write_text(content)
    return "write"


def main():
    created, skipped = 0, 0

    # subpackage __init__.py files
    for pkg, doc in SUBPACKAGES.items():
        r = write_if_absent(Path(pkg) / "__init__.py", f'"""{doc}"""\n')
        created += r == "write"; skipped += r == "skip"

    # component modules
    for rel, (doc, status, note) in MODULES.items():
        r = write_if_absent(Path(rel), stub(doc, status, note))
        created += r == "write"; skipped += r == "skip"

    # py.typed
    write_if_absent(ROOT / "py.typed", "")

    # tests mirror
    write_if_absent(Path("tests/__init__.py"), "")
    for d in TEST_DIRS:
        write_if_absent(Path("tests") / d / "__init__.py", "")

    # top-level files
    write_if_absent(Path("pyproject.toml"), PYPROJECT)
    write_if_absent(Path("README.md"), README)
    write_if_absent(Path(".gitignore"), GITIGNORE)
    write_if_absent(Path("examples/.gitkeep"), "")
    write_if_absent(Path("scripts/run_engagement.py"), RUN_SCRIPT)

    print(f"CAPIS skeleton ready — {created} files created, {skipped} kept as-is.")
    print("Next: pip install -e \".[dev]\"  then  pytest")


if __name__ == "__main__":
    main()