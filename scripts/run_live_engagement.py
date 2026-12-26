#!/usr/bin/env python3
"""scripts/run_live_engagement.py — the full orchestrator loop with a REAL model + REAL scanner.

This is the "everything live" path: the real orchestrator drives
    LLM proposes (Claude API)  ->  PolicyGateway authorizes  ->  ScannerExecutor runs nmap  ->
    ParserService writes the KG  ->  plan / verify / enqueue  ->  advance  ->  report
against a real in-scope host. It swaps BOTH fakes from examples/engagement_run.py:
  * ScriptedModel      -> build_api_model("anthropic")   (a live Claude decision each turn)
  * SimulatedExecutor  -> ScannerExecutor(...)           (real nmap subprocess)

It does NOTHING on import and runs nothing without an explicit target argument.

Prerequisites (on the machine running CAPIS):
  * nmap installed
  * pip install anthropic              (the SDK is NOT vendored; a live run needs it)
  * export ANTHROPIC_API_KEY=...       (never hardcode it; CAPIS reads it from the env)
  * optional: export CAPIS_MODEL_ID=claude-opus-5-5   (the default; any model your key can call)
  * the target host on the engagement allowlist (edit examples/engagement.example.yaml)

Run:
    python3 scripts/run_live_engagement.py 10.0.0.189
    python3 scripts/run_live_engagement.py 10.0.0.189 --provider anthropic --config my.yaml

WHAT YOU SEE: every turn prints a live trace — the model's chosen tool+target+reason, the
gateway's ALLOW/DENY (with reason), and whether nmap ran and what the parser ingested. The
closing summary reports what ACTUALLY happened (actions proposed, allowed, denied, nmap runs),
not a fixed "it worked" banner. An empty run tells you exactly why it was empty.

THE ONE-LINE SWITCH (vs. examples/engagement_run.py): the model comes from
``build_api_model("anthropic")`` instead of ``ScriptedModel([...])``, and the executor from
``ScannerExecutor(registry, scope, kill_switch=ks)`` instead of ``SimulatedExecutor(...)``.
Everything else in the loop is identical.

COST: a live run makes real Claude API calls (one per turn) and bills your account. If the key
is unset, the run fails loud at startup — it never silently falls back to the scripted model.
Exploit-class tools still require approval at the gateway and the ScannerExecutor refuses them
in code; this live path is recon/enumeration only.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from capis.control.audit_log import AuditLog
from capis.control.gateway import PolicyGateway
from capis.control.scope import ScopeEnforcer
from capis.engagement.config import EngagementConfig
from capis.engagement.kill_switch import KillSwitch
from capis.engagement.orchestrator import EngagementOrchestrator
from capis.reasoning.api_model import (build_api_backend, ModelConfigError)
from capis.reasoning.hosted_model import HostedModelDecider
from capis.reasoning.context_manager import ContextManager
from capis.reasoning.reference_store import ReferenceStore
from capis.state.coverage import Coverage
from capis.state.knowledge_graph import KnowledgeGraph
from capis.state.opportunity_queue import OpportunityQueue
from capis.state.planner import Planner
from capis.state.verifier import Verifier
from capis.output.reporting import ReportingEngine, render_markdown
from capis.learning.ledger import ToolLedger
from capis.tools.parser_service import ParserService
from capis.tools.parsers import ParserRegistry
from capis.tools.registry import ToolRegistry
from capis.tools.scanner_executor import ScannerExecutor
from capis.tools.exploit_executor import OperatorExploitExecutor, SealedLabExecutor
from capis.tools.dispatch_executor import DispatchExecutor
from capis.output.raw_store import RawOutputStore, CapturingExecutor
from capis.output.llm_log import LLMExchangeLog
from capis.state import graph_export

DEFAULT_CONFIG = ROOT / "examples" / "engagement.example.yaml"


def _run_dir(machine: str, target: str, run_id: str) -> Path:
    """Per-run FOLDER under ~/.capis/runs (CAPIS_LOG_DIR to override), named
    <UTC-ts>_<machine>_<target>_<runid>/. Everything for the run lands here: events.jsonl (the
    audit trail), raw/ (every tool's full output + manifest), and graph.json/.cypher/.md (the KG
    export). One folder per run, so concurrent runs never collide."""
    import os
    from datetime import datetime, timezone
    base = os.environ.get("CAPIS_LOG_DIR") or os.path.join(os.path.expanduser("~"), ".capis", "runs")
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    safe = "".join(c if (c.isalnum() or c in "._-") else "_" for c in str(target))
    d = Path(base) / f"{ts}_{machine}_{safe}_{run_id}"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _make_kg():
    """Build the knowledge graph. If CAPIS_NEO4J_URI is set, store it in Neo4j (a durable, browsable
    graph database you can query with Cypher and export); otherwise use the in-memory backend.
    Returns (knowledge_graph, backend_to_close_or_None, label)."""
    import os
    if os.environ.get("CAPIS_NEO4J_URI"):
        from capis.state.neo4j_backend import Neo4jGraphBackend, Neo4jConfigError
        try:
            be = Neo4jGraphBackend.from_env()
            return KnowledgeGraph(backend=be), be, f"neo4j ({os.environ['CAPIS_NEO4J_URI']})"
        except Neo4jConfigError as e:
            print(f"[kg] Neo4j requested but unavailable ({e}); using in-memory graph instead.")
    return KnowledgeGraph(), None, "in-memory"


class _LoudAudit(AuditLog):
    """An audit log that also PRINTS the governance-relevant events as they happen, and tallies
    them, so a live run is a visible trace (not a silent 3-turn empty finish). It is a real
    AuditLog — same hash-chained record — with a print side-effect; it changes no decision."""

    def __init__(self, path=None) -> None:
        super().__init__(path=path)      # path => the per-run JSONL trail is persisted to disk
        self.counts = {"proposed": 0, "denied": 0, "pending_approval": 0,
                       "executed_ok": 0, "executed_err": 0, "nmap_runs": 0}

    def record(self, event: dict) -> dict:
        entry = super().record(event)
        self._announce(event)
        return entry

    def _announce(self, event: dict) -> None:
        kind = event.get("kind")
        if event.get("event") == "orchestrator":
            turn, phase = event.get("turn"), event.get("phase")
            detail = event.get("detail", "")
            if kind == "proposed":
                self.counts["proposed"] += 1
                print(f"  turn {turn} [{phase}] gateway <- proposed: {detail}")
            elif kind == "denied":
                self.counts["denied"] += 1
                print(f"  turn {turn} [{phase}]   DENY: {detail}  (nmap NOT run)")
            elif kind == "pending_approval":
                self.counts["pending_approval"] += 1
                print(f"  turn {turn} [{phase}]   PENDING APPROVAL: {detail}  (nmap NOT run)")
            elif kind == "executed":
                print(f"  turn {turn} [{phase}]   ALLOW -> {detail}")
            elif kind == "advance":
                print(f"  turn {turn} [{phase}]   -- {detail}")
        elif event.get("event") == "execution_result":
            self.counts["nmap_runs"] += 1
            status = event.get("status")
            if status == "ok":
                self.counts["executed_ok"] += 1
            else:
                self.counts["executed_err"] += 1
            print(f"  turn . exec {event.get('tool_id')} -> status={status} "
                  f"cost={event.get('cost')}")


class _InsightExecutor:
    """Wraps the real executor and prints the FULL result of every run — status, timing, the
    error message on failure, and a snippet of the raw tool output on success. This is the
    missing 'what did each tool actually do (or why not)' view. It changes nothing: it calls
    the wrapped executor, prints, and returns its result unchanged."""

    def __init__(self, inner):
        self._inner = inner

    def execute(self, action):
        result = self._inner.execute(action)
        status = getattr(getattr(result, "status", None), "value", str(getattr(result, "status", "?")))
        where = f"{action.target}:{action.port}" if getattr(action, "port", None) else action.target
        print(f"    · insight: {action.tool_id} -> {where}  status={status}  "
              f"({getattr(result, 'duration_s', 0)}s)")
        err = getattr(result, "error", None)
        if err:
            print(f"        why it did NOT produce a result: {err}")
        payload = getattr(result, "payload", None)
        text = "" if payload is None else str(payload).strip()
        if text:
            print(f"        raw output ({len(text)} chars):")
            print("        | " + text[:1200].replace("\n", "\n        | ")
                  + (" …[truncated]" if len(text) > 1200 else ""))
        elif status == "ok":
            # ran cleanly but produced nothing on stdout — say so, so an empty scan is never
            # mistaken for a silent failure (e.g. a severity filter that dropped every match).
            print("        raw output: (empty — the tool ran OK but returned nothing on stdout)")
        return result


def build(target: str, provider: str, config_path: Path,
          audit: AuditLog | None = None, approver=None, run_dir: Path | None = None):
    cfg = EngagementConfig.load(config_path)
    kg, kg_backend, kg_label = _make_kg()
    audit = audit or AuditLog()
    registry = ToolRegistry.default()
    scope = ScopeEnforcer(cfg)
    ks = KillSwitch()

    gateway = PolicyGateway(cfg, scope, classify_risk=registry.risk_of,
                            approver=approver, audit_sink=audit.record)
    references = ReferenceStore()
    queue = OpportunityQueue()
    coverage = Coverage(kg)
    context = ContextManager(registry, kg, references, queue, coverage=coverage,
                             config=cfg, seed_targets=[target])

    # PREFLIGHT: show which tool binaries are installed on THIS host. Tools whose binary is missing
    # are hidden from the model entirely, so it never wastes a turn proposing something it can't run.
    avail = context.available_tool_ids()
    missing = context.unavailable_tool_ids()
    print(f"[preflight] {len(avail)} tools available: {', '.join(avail) or '(none)'}")
    if missing:
        print(f"[preflight] {len(missing)} hidden (binary not installed here): {', '.join(missing)}")

    # BOTH live: a real model proposes, a real executor scans. `logger=print` makes every
    # turn's model decision (and any API error) visible, so a live run is plainly the model
    # deciding — and the _LoudAudit prints the gateway decision + nmap result each turn.
    # Per-turn LLM I/O log: every model exchange (prompt in, raw reply out) appended to
    # <run>/llm.jsonl, in call order, so a run can be audited turn by turn — what the model was
    # actually shown vs. what it concluded. Observability only; it changes nothing the model sees.
    llm_log = LLMExchangeLog(run_dir) if run_dir is not None else None
    backend = build_api_backend(                         # raises loud if the API key is unset
        provider, logger=print,
        exchange_sink=(llm_log.record if llm_log is not None else None))
    model = HostedModelDecider(complete=backend.complete)   # the action-proposing decider seam
    # Two real executors behind one dispatcher. recon/enum -> scanner (runs nmap). exploit-class
    # -> SealedLabExecutor, which actually runs the approved, scope-verified exploit-tool argv as a
    # contained subprocess (same containment as the scanner). It fires only AFTER the gateway
    # authorized the action — and for exploit-class that means a human approved it at the console.
    # To go back to fail-closed (build the argv but never run it), swap in OperatorExploitExecutor.
    scanner = ScannerExecutor(registry, scope, kill_switch=ks)
    exploit = SealedLabExecutor(registry, scope, kill_switch=ks)
    dispatch = DispatchExecutor(registry, recon=scanner, exploit=exploit)
    # Raw-output pipeline: persist every tool's FULL untruncated output to <run>/raw/ (+ manifest).
    # CapturingExecutor is transparent — it stores and returns the result unchanged.
    if run_dir is not None:
        dispatch = CapturingExecutor(dispatch, RawOutputStore(run_dir))
    executor = _InsightExecutor(dispatch)
    parsers = ParserService(registry, ParserRegistry.default(), kg)

    # Learning ledger: the orchestrator records each tool's effectiveness-in-situation into it
    # (best-effort, guarded). Persisted to ~/.capis/tool_ledger.json (CAPIS_LEDGER_PATH to override).
    ledger = ToolLedger()

    orch = EngagementOrchestrator(
        config=cfg, gateway=gateway, context_manager=context, model=model,
        executor=executor, parsers=parsers, knowledge_graph=kg, coverage=coverage,
        reporting=ReportingEngine(knowledge_graph=kg, audit_log=audit),
        opportunity_queue=queue, planner=Planner(kg, registry), verifier=Verifier(kg, registry),
        audit_log=audit, kill_switch=ks, ledger=ledger)
    # backend is returned too so main() can run a free-form LLM ANALYSIS of the collected facts
    # for the report (separate from the per-turn action-proposing calls). kg_backend lets main()
    # close a Neo4j driver; kg_label names which graph store is in use.
    return orch, kg, backend, kg_backend, kg_label


def _honest_summary(report: dict, counts: dict) -> str:
    """Report what the run ACTUALLY did, so an empty run names its own cause instead of
    claiming success. Replaces the old unconditional 'real model decisions, real nmap output.'"""
    c = counts
    lines = [
        "",
        "--- what this run actually did ---",
        f"actions the model proposed : {c['proposed']}",
        f"  allowed by the gateway   : {c['executed_ok'] + c['executed_err']}",
        f"  denied by the gateway    : {c['denied']}  (e.g. out of scope / wrong port)",
        f"  held for approval        : {c['pending_approval']}  (exploit-class, no approver wired)",
        f"tools actually executed    : {c['nmap_runs']} time(s)  "
        f"(ok={c['executed_ok']}, error={c['executed_err']})",
    ]
    if c["proposed"] == 0:
        lines += [
            "",
            "VERDICT: the model proposed NOTHING on every turn, so nmap never ran. This is NOT",
            "the scanner and NOT the scope — it is the model call returning no action each turn.",
            "Scroll up for the per-turn [model] lines: an ERROR line names the cause (bad/expired",
            "key, a model id your key can't call, a rate limit, or an SDK that rejects a param).",
            "If there are NO [model] lines at all, you are running an older copy of this repo that",
            "lacks the logging — pull the latest capis/reasoning/api_model.py and this script.",
        ]
    elif c["nmap_runs"] == 0:
        lines += [
            "",
            "VERDICT: the model proposed actions but the gateway allowed none, so nmap never ran.",
            "See the DENY lines above for the reason (target/port not in the engagement allowlist).",
        ]
    else:
        lines += ["", "VERDICT: real model decisions AND real nmap runs — the full live path fired."]
    return "\n".join(lines)


def _console_approver(action, risk) -> bool:
    """Human-in-the-loop seam the gateway calls for exploit-class (require-approval) tools.
    Returns True to AUTHORIZE, False to DENY. Without an approver wired, such actions stay
    PENDING_APPROVAL and never run."""
    port = f":{action.port}" if action.port else ""
    answer = input(f"\n  >>> APPROVE exploit action  {action.tool_id} ({risk.value}) -> "
                   f"{action.target}{port} ?  [y/N] ")
    return answer.strip().lower() in ("y", "yes")


_ANALYSIS_SYSTEM = (
    "You are a senior penetration-test analyst writing the findings analysis for an AUTHORIZED "
    "engagement report. You are given ONLY the facts the recon/enumeration phase collected "
    "(hosts, services, versions, fingerprint findings). Analyse them: summarise the attack "
    "surface, and for each notable service give security-relevant observations (exposure, "
    "default/weak-auth risk, notable versions) and the next NON-INTRUSIVE enumeration or "
    "verification step an operator should take. Cite the specific host:port. Do NOT write exploit "
    "code, payloads, or step-by-step intrusion instructions — observations and recommended checks "
    "only. If the collected data is thin, say so plainly rather than speculating."
)


def _llm_findings_analysis(backend, kg) -> str:
    """Send the collected KG facts to the LLM for a narrative findings analysis. This is the step
    that puts the model's reasoning about the RESULTS into the report (the per-turn calls only
    choose the next action). Best-effort: returns '' if there is nothing to analyse or the call
    fails."""
    data = kg.export() if hasattr(kg, "export") else {}
    hosts = data.get("hosts", []) or []
    services = data.get("services", []) or []
    findings = data.get("findings", []) or []
    if not (hosts or services or findings):
        return ""
    brief = {
        "hosts": [{"ip": h.get("ip"), "hostname": h.get("hostname")} for h in hosts],
        "services": [{"endpoint": f"{s.get('host_ip')}:{s.get('port')}/{s.get('protocol', 'tcp')}",
                      "service": s.get("product") or s.get("banner") or "unknown"} for s in services],
        "findings": [{"subject": f.get("subject_id"), "class": f.get("vuln_class"),
                      "severity": f.get("severity"), "detail": f.get("detail")} for f in findings],
    }
    user = ("Collected facts from an authorized engagement (JSON). Write the findings analysis.\n\n"
            + json.dumps(brief, indent=2, default=str))
    return (backend.analyze(_ANALYSIS_SYSTEM, user) or "").strip()


def _print_discovered(kg) -> None:
    """Print the concrete hosts / services / findings in the knowledge graph — the 'what did
    we actually discover' that the counts-only state summary leaves out."""
    data = kg.export() if hasattr(kg, "export") else {}
    hosts = data.get("hosts", []) or []
    services = data.get("services", []) or []
    findings = data.get("findings", []) or []
    print("\n--- what was discovered ---")
    if not (hosts or services or findings):
        print("  (nothing recorded in the knowledge graph)")
        return
    for h in hosts:
        name = f" ({h.get('hostname')})" if h.get("hostname") else ""
        print(f"  host     {h.get('ip')}{name}")
    for s in services:
        label = s.get("product") or s.get("banner") or "unknown service"
        print(f"  service  {s.get('host_ip')}:{s.get('port')}/{s.get('protocol', 'tcp')}  {label}")
    for f in findings:
        print(f"  finding  {f.get('subject_id')}  {f.get('vuln_class')} ({f.get('severity')})")


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Run the full live loop (real model + real scanner).")
    p.add_argument("target", help="an in-scope host for the engagement (used by the demo's "
                                  "reference note; the model proposes targets from scope)")
    p.add_argument("--provider", default="anthropic", choices=["anthropic", "openai"])
    p.add_argument("--config", default=str(DEFAULT_CONFIG))
    p.add_argument("--approve", action="store_true",
                   help="prompt for human approval of exploit-class actions at the console; "
                        "without it they stay PENDING_APPROVAL and never run")
    args = p.parse_args(argv)

    # Persist this run's full event trail to its own append-only JSONL, named by machine + time +
    # target under ~/.capis/runs (CAPIS_LOG_DIR to override). One file per run = concurrency-safe.
    import socket
    import uuid as _uuid
    machine = (socket.gethostname() or "unknown-host")
    run_dir = _run_dir(machine, args.target, _uuid.uuid4().hex[:8])
    log_path = run_dir / "events.jsonl"
    audit = _LoudAudit(path=str(log_path))
    approver = _console_approver if args.approve else None
    try:
        orch, kg, backend, kg_backend, kg_label = build(
            args.target, args.provider, Path(args.config),
            audit=audit, approver=approver, run_dir=run_dir)
    except ModelConfigError as e:
        print(f"cannot start: {e}", file=sys.stderr)
        return 2

    print(f"=== live engagement: target {args.target}, provider {args.provider}, kg: {kg_label} ===")
    report = orch.run()
    print("\noutcome      :", report["termination"]["outcome"], "-", report["termination"]["detail"])
    print("turns        :", report["termination"]["turns"])
    print("state        :", report["summary"])
    print("coverage     :", report["coverage"]["explored_fraction"])
    _print_discovered(kg)
    print(_honest_summary(report, audit.counts))

    # Hand the collected facts to the LLM for a narrative analysis — the step that puts the
    # model's reasoning about the RESULTS (not just the next action) into the report.
    print("\n--- LLM analysis of findings ---")
    analysis = _llm_findings_analysis(backend, kg)
    print(analysis if analysis else "  (no facts to analyse, or the analysis call returned nothing)")

    md = render_markdown(report)
    if analysis:
        md += "\n\n## LLM analysis of findings\n\n" + analysis + "\n"
    out = ROOT / "exploration_report.md"
    out.write_text(md, encoding="utf-8")
    print(f"\nFull exploration report written to {out}")

    # Export the WHOLE knowledge graph (every node + edge) for feeding an LLM or loading into Neo4j.
    try:
        gpaths = graph_export.write_graph_exports(kg, run_dir)
    except Exception as e:                                # noqa: BLE001 — export is best-effort
        gpaths = {}
        print(f"[graph export] skipped: {e}")

    print(f"\nthis run's folder: {run_dir}")
    print(f"  events log : {log_path}")
    print(f"  raw output : {run_dir / 'raw'}  (full untruncated output per tool + manifest.jsonl)")
    print(f"  llm log    : {run_dir / 'llm.jsonl'}  (every model turn — prompt in, raw reply out)")
    if gpaths:
        print(f"  graph (LLM): {gpaths.get('json')}")
        print(f"  graph (md) : {gpaths.get('markdown')}  — paste-ready for ChatGPT/Claude")
        print(f"  graph (DB) : {gpaths.get('cypher')}  — load into Neo4j (cypher-shell < graph.cypher)")

    # what the system has LEARNED so far — aggregated from ALL run logs in ~/.capis/runs
    print("\n--- tool effectiveness learned so far (ranked findings/run per situation) ---")
    print(ToolLedger().summary())

    if kg_backend is not None and hasattr(kg_backend, "close"):
        kg_backend.close()                                # close the Neo4j driver if one was opened
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
