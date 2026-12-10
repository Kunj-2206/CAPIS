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
