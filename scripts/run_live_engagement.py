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
from capis.reasoning.api_model import build_api_model, ModelConfigError
from capis.reasoning.context_manager import ContextManager
from capis.reasoning.reference_store import ReferenceStore
from capis.state.coverage import Coverage
from capis.state.knowledge_graph import KnowledgeGraph
from capis.state.opportunity_queue import OpportunityQueue
from capis.state.planner import Planner
from capis.state.verifier import Verifier
from capis.output.reporting import ReportingEngine
from capis.tools.parser_service import ParserService
from capis.tools.parsers import ParserRegistry
from capis.tools.registry import ToolRegistry
from capis.tools.scanner_executor import ScannerExecutor

DEFAULT_CONFIG = ROOT / "examples" / "engagement.example.yaml"


class _LoudAudit(AuditLog):
    """An audit log that also PRINTS the governance-relevant events as they happen, and tallies
    them, so a live run is a visible trace (not a silent 3-turn empty finish). It is a real
    AuditLog — same hash-chained record — with a print side-effect; it changes no decision."""

    def __init__(self) -> None:
        super().__init__()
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
            print(f"  turn . nmap {event.get('tool_id')} -> status={status} "
                  f"cost={event.get('cost')}")


def build(target: str, provider: str, config_path: Path,
          audit: AuditLog | None = None) -> EngagementOrchestrator:
    cfg = EngagementConfig.load(config_path)
    kg = KnowledgeGraph()
    audit = audit or AuditLog()
    registry = ToolRegistry.default()
    scope = ScopeEnforcer(cfg)
    ks = KillSwitch()

    gateway = PolicyGateway(cfg, scope, classify_risk=registry.risk_of, audit_sink=audit.record)
    references = ReferenceStore()
    queue = OpportunityQueue()
    coverage = Coverage(kg)
    context = ContextManager(registry, kg, references, queue, coverage=coverage)

    # BOTH live: a real model proposes, a real executor scans. `logger=print` makes every
    # turn's model decision (and any API error) visible, so a live run is plainly the model
    # deciding — and the _LoudAudit prints the gateway decision + nmap result each turn.
    model = build_api_model(provider, logger=print)      # raises loud if the API key is unset
    executor = ScannerExecutor(registry, scope, kill_switch=ks)
    parsers = ParserService(registry, ParserRegistry.default(), kg)

    return EngagementOrchestrator(
        config=cfg, gateway=gateway, context_manager=context, model=model,
        executor=executor, parsers=parsers, knowledge_graph=kg, coverage=coverage,
        reporting=ReportingEngine(knowledge_graph=kg, audit_log=audit),
        opportunity_queue=queue, planner=Planner(kg, registry), verifier=Verifier(kg, registry),
        audit_log=audit, kill_switch=ks)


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
        f"nmap actually invoked      : {c['nmap_runs']} time(s)  "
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


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Run the full live loop (real model + real scanner).")
    p.add_argument("target", help="an in-scope host for the engagement (used by the demo's "
                                  "reference note; the model proposes targets from scope)")
    p.add_argument("--provider", default="anthropic", choices=["anthropic", "openai"])
    p.add_argument("--config", default=str(DEFAULT_CONFIG))
    args = p.parse_args(argv)

    audit = _LoudAudit()
    try:
        orch = build(args.target, args.provider, Path(args.config), audit=audit)
    except ModelConfigError as e:
        print(f"cannot start: {e}", file=sys.stderr)
        return 2

    print(f"=== live engagement: target {args.target}, provider {args.provider} ===")
    report = orch.run()
    print("\noutcome      :", report["termination"]["outcome"], "-", report["termination"]["detail"])
    print("turns        :", report["termination"]["turns"])
    print("state        :", report["summary"])
    print("coverage     :", report["coverage"]["explored_fraction"])
    print(_honest_summary(report, audit.counts))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
