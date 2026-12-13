"""tools/dispatch_executor.py — routes an authorized action to the right executor by risk class.

The orchestrator binds ONE ``Executor`` seam. Once there is more than one real executor — the
recon/enum scanner and the Tier-4 exploit executor — something has to choose between them. That
is all this does: look up the action's tool, read its risk class, and forward to the matching
executor. It satisfies the ``Executor`` protocol structurally (it has ``execute``), so it drops
into the orchestrator in place of a single executor with no other change.

It adds NO authority. By the orchestrator's contract an action reaches ``execute`` only after the
PolicyGateway AUTHORIZED it, and for exploit-class that means a human already approved it. The
dispatcher never re-opens that decision; it only picks a lane. Each sub-executor then re-runs its
own containment (scope, args, class) as defence in depth, so routing is not a trust shortcut.

Default lanes:
  * recon / enumeration  -> the scanner (runs real nmap-class subprocess tools)
  * exploit              -> the exploit executor (fail-closed skeleton until an operator wires it)
  * post_exploitation    -> no executor by default (forbidden); returns a clean ERROR if reached
"""
from __future__ import annotations

from capis.common.types import ProposedAction, RiskClass
from capis.engagement.seams import ExecutionResult, ExecStatus


class DispatchExecutor:
    """Forwards each authorized action to the executor for its risk class."""

    def __init__(self, registry, *, recon, exploit, post_exploit=None) -> None:
        self._registry = registry
        self._recon = recon            # ScannerExecutor (or any Executor): recon + enumeration
        self._exploit = exploit        # OperatorExploitExecutor: exploit-class (inert by default)
        self._post = post_exploit      # usually None — post_exploitation stays forbidden

    def execute(self, action: ProposedAction) -> ExecutionResult:
        defn = self._registry.get(action.tool_id)
        if defn is None:
            return ExecutionResult(action, ExecStatus.ERROR,
                                   error=f"unknown tool_id {action.tool_id!r}")
        rc = defn.risk_class

        if rc in (RiskClass.RECON, RiskClass.ENUMERATION):
            return self._recon.execute(action)
        if rc == RiskClass.EXPLOIT:
            return self._exploit.execute(action)
        if rc == RiskClass.POST_EXPLOITATION:
            if self._post is None:
                return ExecutionResult(
                    action, ExecStatus.ERROR,
                    error="post_exploitation has no executor wired (forbidden by default)")
            return self._post.execute(action)
        return ExecutionResult(action, ExecStatus.ERROR,
                               error=f"no executor for risk class {rc.value!r}")
