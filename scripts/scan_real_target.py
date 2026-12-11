#!/usr/bin/env python3
"""scripts/scan_real_target.py — run ONE real scan against an in-scope target, governed.

This is the "go live" path: it swaps the inert/simulated executor for the real
``ScannerExecutor`` and runs a single authorized action end to end —

    model proposes  ->  PolicyGateway authorizes  ->  ScannerExecutor runs nmap  ->
    ParserService writes the KG

against a REAL host, but only if that host is inside the engagement allowlist. The gateway
checks scope, and the executor re-checks it independently before any binary runs; an
out-of-scope target is refused by both and nothing is contacted.

It does NOTHING on import and runs nothing without an explicit target argument, so importing
or testing this module never launches a scan.

Authorize a target first. Edit ``examples/engagement.example.yaml`` (or your own config) so
the friend's machine is on the allowlist, e.g.::

    allowlist:
      - 192.168.1.0/24          # the lab subnet, or
      - 192.168.1.42            # just the one host (restrict ports under the entry if you like)

Then, with nmap installed on THIS machine:

    # TCP discovery sweep (recon)
    python3 scripts/scan_real_target.py tcp_scan 192.168.1.42 --ports 1-1000

    # service/version detection on the open ports (enumeration)
    python3 scripts/scan_real_target.py service_scan 192.168.1.42 --ports 139,445

    # SMB enumeration — OS, dialects, signing posture (enumeration)
    python3 scripts/scan_real_target.py smb_enum 192.168.1.42

    # point at a different config
    python3 scripts/scan_real_target.py tcp_scan 192.168.1.42 --config /path/to/engagement.yaml

Only recon/enumeration tools run through this executor; exploit-class tools are refused in
code and remain the operator's sealed-lab executor (Tier 4).

THE ONE-LINE SWITCH (to run the full orchestrator loop against a real target instead of the
simulated fixture): in your run wiring (e.g. ``examples/engagement_run.py``), replace

    executor = SimulatedExecutor({"tcp_scan": _NMAP_TCP, "service_scan": _NMAP_SVC}, kill_switch=ks)

with

    from capis.tools.scanner_executor import ScannerExecutor
    executor = ScannerExecutor(registry, ScopeEnforcer(cfg), kill_switch=ks)

Nothing else in the loop changes: the gateway, parsers, KG, planner, queue and reporting are
identical. The model's proposed targets must be in scope or the gateway denies them.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from capis.common.types import ProposedAction
from capis.control.audit_log import AuditLog
from capis.control.gateway import PolicyGateway
from capis.control.scope import ScopeEnforcer
from capis.engagement.config import EngagementConfig
from capis.engagement.kill_switch import KillSwitch
from capis.state.knowledge_graph import KnowledgeGraph
from capis.tools.parser_service import ParserService
from capis.tools.parsers import ParserRegistry
from capis.tools.registry import ToolRegistry
from capis.tools.scanner_executor import ScannerExecutor

DEFAULT_CONFIG = ROOT / "examples" / "engagement.example.yaml"


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Run one governed real scan against an in-scope target.")
    p.add_argument("tool_id", choices=["tcp_scan", "service_scan", "smb_enum"],
                   help="which recon/enumeration tool to run")
    p.add_argument("target", help="the target IP/host — MUST be inside the engagement allowlist")
    p.add_argument("--ports", default=None, help="port spec for tcp_scan/service_scan (e.g. 139,445)")
    p.add_argument("--config", default=str(DEFAULT_CONFIG), help="path to the engagement config YAML")
    args = p.parse_args(argv)

    cfg = EngagementConfig.load(Path(args.config))
    registry = ToolRegistry.default()
    scope = ScopeEnforcer(cfg)
    kg = KnowledgeGraph()
    audit = AuditLog()
    ks = KillSwitch()

    gateway = PolicyGateway(cfg, scope, classify_risk=registry.risk_of, audit_sink=audit.record)
    executor = ScannerExecutor(registry, scope, kill_switch=ks)
    parsers = ParserService(registry, ParserRegistry.default(), kg)

    arguments = {"ports": args.ports} if args.ports else {}
    action = ProposedAction(tool_id=args.tool_id, target=args.target, arguments=arguments)

    print(f"engagement : {cfg.engagement_id}  (client {cfg.client_name})")
    print(f"action     : {args.tool_id} -> {args.target}  args={arguments or '{}'}")

    decision = gateway.authorize(action)
    ok = decision.authorized()
    print(f"gateway    : {decision.outcome.value}", "" if ok else f"- {decision.reason}")
    if not ok:
        print("\nRefused before any scan ran. Add the target to the allowlist if it is authorized.")
        return 2

    print("running    : contacting the real target now ...")
    result = executor.execute(action)
    print(f"result     : {result.status.value}  ({result.duration_s}s)")
    if result.error:
        print(f"error      : {result.error}")
    if result.ok:
        new_facts = parsers.ingest(result)
        print(f"kg         : +{new_facts} new facts  {kg.snapshot()}")
        payload = result.payload or ""
        preview = payload if len(payload) < 1200 else payload[:1200] + "\n... (truncated)"
        print("\n--- raw tool output ---\n" + preview)
    return 0 if result.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
