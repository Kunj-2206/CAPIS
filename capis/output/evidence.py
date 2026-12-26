"""Report-only evidence metrics. No DNS, model calls, or changes to authorization."""
from collections import Counter, defaultdict
from ipaddress import ip_address

from capis.state.knowledge_graph import KnowledgeGraph


def _identity(value):
    value = str(value).strip().lower().rstrip(".")
    try:
        return str(ip_address(value))
    except ValueError:
        return value


def inventory(data, events):
    """Count direct links separately from a run-local network endpoint estimate.

    Count an alias only when a gateway resolution has exactly one consistent IP
    in this run and the IP is also a graph host. Keep virtual hosts distinct
    in the graph, findings, and authorization policy.
    """
    hosts = {_identity(h["ip"]) for h in data.get("hosts", [])}
    resolutions = defaultdict(set)
    for event in events:
        if event.get("event") == "gateway_decision" and event.get("target"):
            resolutions[_identity(event["target"])].update(
                _identity(ip) for ip in event.get("resolved_ips", ()))
    aliases = {}
    for name, ips in resolutions.items():
        if name in hosts and len(ips) == 1:
            ip = next(iter(ips))
            if ip in hosts and ip != name:
                aliases[name] = ip

    findings = data.get("findings", [])
    subjects = {f.get("subject_id") for f in findings}
    endpoints = set()
    linked = set()
    direct = 0
    services = data.get("services", [])
    for service in services:
        host, port = service["host_ip"], service["port"]
        proto = service.get("protocol", "tcp")
        ip = _identity(host)
        key = (aliases.get(ip, ip), port, proto)
        endpoints.add(key)
        if KnowledgeGraph.service_node_id(host, port, proto) in subjects:
            direct += 1
            linked.add(key)
    return {
        "service_records": len(services), "directly_linked": direct,
        "address_groups": len(hosts.difference(aliases)),
        "network_endpoints": len(endpoints), "linked_endpoints": len(linked),
        "host_findings": sum(str(f.get("subject_id", "")).startswith("host:") for f in findings),
        "severity": dict(Counter(f.get("severity") or "unknown" for f in findings)),
    }


def quality(data, events, *, outcome, pending=0, integrity=None):
    metrics = inventory(data, events)
    results = [e for e in events if e.get("event") == "execution_result"]
    ingestion = Counter(e["status"] for e in events if e.get("event") == "ingestion_result")
    successes = sum(r.get("status") == "ok" for r in results)
    gaps = []
    if not metrics["service_records"] or metrics["directly_linked"] < metrics["service_records"]:
        gaps.append("incomplete_service_evidence")
    if not results:
        gaps.append("no_execution_evidence")
    if len(results) > successes:
        gaps.append("execution_errors")
    if ingestion["empty_output"] or ingestion["parser_error"]:
        gaps.append("ingestion_gaps")
    if any(e.get("event") == "capture_failed" for e in events):
        gaps.append("capture_failed")
    if pending:
        gaps.append("unresolved_reviews")
    if integrity is False:
        gaps.append("audit_chain_error")
    status = outcome
    if outcome in {"exploration_done", "done"}:
        status = "completed_with_gaps" if gaps else "completed"
    return dict(status=status, gaps=gaps, inventory=metrics,
                executions=len(results), successful=successes,
                failed=len(results)-successes, ingestion=dict(ingestion))
