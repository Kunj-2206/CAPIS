#!/usr/bin/env python3
"""CAPIS end-to-end sample — wires the built components together and prints what each does.

Run it:   python3 examples/demo.py   (from anywhere; it finds the repo + example config)

Nothing here contacts a target: the export MCP server runs with NO executor (inert), so
authorized calls stop at the governance boundary. The values below match the allowlist in
examples/engagement.example.yaml.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from capis.engagement.config import EngagementConfig
from capis.common.types import ProposedAction, RiskClass
from capis.control.scope import ScopeEnforcer
from capis.control.gateway import PolicyGateway
from capis.control.audit_log import AuditLog
from capis.control.credential_vault import CredentialVault, CredentialAccessDenied
from capis.state.knowledge_graph import KnowledgeGraph
from capis.tools.registry import ToolRegistry
from capis.tools.mcp_server import McpToolServer
from capis.tools.mcp_import import McpToolImporter
from capis.reasoning.reference_store import ReferenceStore
from capis.reasoning.context_manager import ContextManager
from capis.reasoning.hosted_model import HostedModelDecider
from capis.state.planner import Planner
from capis.state.verifier import Verifier
from capis.state.opportunity_queue import OpportunityQueue
from capis.state.coverage import Coverage
from capis.tools.executor import InertExecutor
from capis.output.observability import Observability
from capis.output.reporting import ReportingEngine
from capis.engagement.seams import ReportContext

IN_SCOPE = "10.0.0.50"        # inside allowlist CIDR 10.0.0.0/24
OUT_SCOPE = "192.168.99.99"   # not in any allowlist entry


def rule(t):
    print(f"\n=== {t} ===")


cfg = EngagementConfig.load(ROOT / "examples" / "engagement.example.yaml")
audit = AuditLog()
obs = Observability()
registry = ToolRegistry.default()

# gateway: the registry classifies risk; every decision is tee'd to BOTH audit log + observability
gw = PolicyGateway(cfg, ScopeEnforcer(cfg), classify_risk=registry.risk_of,
                   audit_sink=lambda rec: (audit.record(rec), obs.emit(rec)))

rule("1. Catalog (tool artifacts)")
for t in registry.all():
    print(f"  {t.tool_id:18} {t.risk_class.value:14} backend={t.backend.kind}")

rule("2. Export MCP server — gateway-first, inert (no executor)")
server = McpToolServer(registry, gateway=gw, audit_sink=obs.emit)
print("  advertised:", [t["name"] for t in server.list_tools()])
for label, tid, args in [
    ("recon in-scope",        "tcp_scan",         {"target": IN_SCOPE}),
    ("recon out-of-scope",    "tcp_scan",         {"target": OUT_SCOPE}),
    ("exploit (no approver)", "burp_active_scan", {"target": IN_SCOPE}),
]:
    r = server.call_tool(tid, args)
    print(f"  {label:22} -> {r['status']:16} executed={r.get('executed')}")

rule("3. Import a third-party (Burp) MCP server — quarantined until an operator reviews")
burp_adv = [{"name": "active_scan", "description": "Burp active scan",
             "inputSchema": {"type": "object",
                             "properties": {"target": {"type": "string"}},
                             "required": ["target"]}}]
imp = McpToolImporter()
[tool] = imp.import_tools("burp", burp_adv)
print(f"  imported {tool.tool_id!r}: quarantined={tool.quarantined}, suggested={tool.suggested_risk.value}")
try:
    imp.to_definition(tool)
except PermissionError:
    print("  to_definition while quarantined -> refused (fail closed)")
reviewed = imp.review(tool, RiskClass.EXPLOIT, reviewed_by="operator")
defn = imp.to_definition(reviewed, requires=["service"], produces=["finding"])
print(f"  after review -> {defn.tool_id} risk={defn.risk_class.value} backend={defn.backend.kind}")

rule("4. Credential vault — release only against an authorized, scope-matching decision")
vault = CredentialVault(audit_sink=audit.record)
ref = vault.store("S3cr3t!", target=IN_SCOPE, kind="password", label="svc@app")
print(f"  stored {ref.ref_id} (secret absent from the ref: {'S3cr3t' not in repr(ref)})")
ok = gw.authorize(ProposedAction(tool_id="tcp_scan", target=IN_SCOPE))     # authorized
print(f"  release w/ authorized decision -> {vault.release(ref, ok)!r}")
bad = gw.authorize(ProposedAction(tool_id="tcp_scan", target=OUT_SCOPE))   # denied
try:
    vault.release(ref, bad)
except CredentialAccessDenied:
    print("  release w/ denied decision   -> refused")

rule("5. Knowledge graph — facts only; credential stored BY REFERENCE (no raw secret)")
kg = KnowledgeGraph()
kg.observe_service(IN_SCOPE, 445, product="smb")
kg.observe_credential(ref.ref_id, kind="password", source="demo")          # the vault reference
kg.observe_finding(KnowledgeGraph.host_node_id(IN_SCOPE),
                   vuln_class="weak_smb_signing", severity="high")
print("  snapshot:", kg.snapshot())

rule("6. Reference store (RAG) — dependency-free retrieval")
rs = ReferenceStore()
rs.add("SMB signing not required enables relay", tags=("smb",), ref_id="r1")
rs.add("Password spraying tries one password across accounts", tags=("creds",), ref_id="r2")
print("  query 'smb relay' ->", [h.reference.ref_id for h in rs.retrieve("smb relay")])

rule("7. Reasoning pipeline — planner -> verifier -> queue -> context -> model proposes")
planner = Planner(kg, registry)
chains = planner.plan()
print(f"  planner: {len(chains)} chain(s); top = {chains[0].steps} score={chains[0].score}")
queue = OpportunityQueue()
added = queue.add_many(Verifier(kg, registry).verify(chains))
print(f"  verifier + queue: {added} grounded opportunity(ies) queued")
coverage = Coverage(kg)
asm = ContextManager(registry, kg, rs, queue, coverage=coverage).assemble("exploit")
print(f"  context(exploit): {len(asm.eligible_tools)} eligible tools, {len(asm.references)} ref(s), "
      f"{len(asm.opportunities)} opportunity(ies), coverage={asm.coverage['fraction']}")
decider = HostedModelDecider(complete=lambda req: {"tool_id": "pw_spray", "target": IN_SCOPE})
proposed = decider.propose(asm)
decision = gw.authorize(proposed)
print(f"  model proposes {proposed.tool_id} -> gateway says {decision.outcome.value} "
      f"(exploit needs approval; not run)")
# the executor skeleton is inert by default — even an authorized call contacts nothing:
authorized = gw.authorize(ProposedAction(tool_id="tcp_scan", target=IN_SCOPE))
print(f"  inert executor on an authorized recon call -> "
      f"{InertExecutor().execute(authorized.action).status.value} (no target contacted)")

rule("8. Report + audit integrity + observability")
ctx = ReportContext(engagement_id=cfg.engagement_id, outcome="done", outcome_detail="demo",
                    phase={"current": "recon"}, budget=gw.stats(), opportunities=queue.counts(),
                    coverage_diagnostic=coverage.fraction(), kg=kg.snapshot(),
                    kill_switch={"tripped": False}, turns=1, lifecycle=[])
report = ReportingEngine(knowledge_graph=kg, audit_log=audit).generate(ctx)
print("  findings:", report["findings"])
print("  audit events:", audit.count(), "| integrity ok:", audit.verify_integrity())
print("  gateway decisions:", obs.metrics()["decisions_by_outcome"])
print("\nDone — no target was contacted (export server ran with no executor).")
