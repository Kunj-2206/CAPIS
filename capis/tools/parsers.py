"""tools/parsers.py - output parsers: raw tool output -> knowledge-graph facts.

The ONLY component that writes to the knowledge graph; everything else reads it. An
artifact's backend names its parser (``backend.output_parser``); after an AUTHORIZED call
runs, the executor's raw output is handed to the matching parser, which records FACTS —
hosts, services, identities — and only the findings the output itself states.

Two engagement rules shape this:
  * NO SIGNATURES. A parser extracts what the output literally reports. It does not match
    output against a vulnerability database or infer a CVE; a finding is recorded only when
    the tool's own output asserts the behaviour, as a behavioural ``vuln_class``.
  * NO ASSUMED TOOLS. Parsing uses the standard library only — no tool bindings, no network.
    Tool output is operator-run (sealed-lab) data; it is parsed defensively (never executed,
    external XML entities never resolved) and a malformed blob yields zero facts, not a crash.

A parser is ``(raw: str, *, target: str, kg) -> int`` and returns the number of NEW facts it
caused the graph to record — the KG's ``observe_*`` writers are idempotent and return their
own delta, so re-parsing the same output adds nothing. Parsers are looked up by name in a
``ParserRegistry``; an unknown name is an error. The built-in ``raw`` parser records nothing:
it keeps output for the operator without asserting any fact.
"""
from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from collections import Counter
from typing import Callable, Optional

from capis.state.knowledge_graph import KnowledgeGraph

# a parser: raw output + the action's target + the graph -> count of new facts recorded
Parser = Callable[..., int]


class ParserRegistry:
    """Maps a parser name (an artifact's ``output_parser``) to a parser function."""

    def __init__(self) -> None:
        self._parsers: dict[str, Parser] = {}

    def register(self, name: str, fn: Parser) -> None:
        if name in self._parsers:
            raise ValueError(f"duplicate parser: {name!r}")
        self._parsers[name] = fn

    def get(self, name: str) -> Optional[Parser]:
        return self._parsers.get(name)

    def names(self) -> list[str]:
        return list(self._parsers)

    def __contains__(self, name: object) -> bool:
        return name in self._parsers

    def parse(self, name: str, raw: str, *, target: str, kg) -> int:
        """Dispatch to the named parser, which writes its facts to ``kg`` and returns the
        number of new facts recorded. An unknown parser name is an error (fail loud — a tool
        whose output nobody can read should not have been registered)."""
        fn = self._parsers.get(name)
        if fn is None:
            raise KeyError(f"no parser named {name!r}; known: {sorted(self._parsers)}")
        return int(fn(raw or "", target=target, kg=kg))

    @classmethod
    def default(cls) -> "ParserRegistry":
        """The built-in parsers, keyed to match the shipped catalog's ``output_parser`` names."""
        reg = cls()
        reg.register("raw", _parse_raw)
        reg.register("nmap_xml", _parse_nmap_xml)
        reg.register("ldap_users", _parse_ldap_users)
        reg.register("nmap_fingerprint", _parse_nmap_fingerprint)
        reg.register("nmap_scripts", _parse_nmap_scripts)
        reg.register("zap_baseline", _parse_zap_baseline)
        reg.register("nuclei_jsonl", _parse_nuclei_jsonl)
        reg.register("nikto_text", _parse_nikto_text)
        reg.register("sqlmap_text", _parse_sqlmap_text)
        reg.register("wapiti_json", _parse_wapiti_json)
        reg.register("gobuster_text", _parse_gobuster_text)
        reg.register("ffuf_json", _parse_ffuf_json)
        reg.register("arjun_json", _parse_arjun_json)
        reg.register("katana_jsonl", _parse_katana_jsonl)
        reg.register("httpx_json", _parse_httpx_json)
        reg.register("dalfox_json", _parse_dalfox_json)
        return reg


# ---- built-in parsers ----

def _parse_raw(raw: str, *, target: str, kg) -> int:
    """Assert nothing. Output is kept for the operator; no fact is inferred from it."""
    return 0


def _parse_nmap_xml(raw: str, *, target: str, kg) -> int:
    """nmap XML -> hosts + open services. A host is recorded ONLY if it has at least one open
    port. This is deliberate: with ``-Pn`` nmap reports every address in a range as "up", so
    recording every <host> would flood the graph with phantom hosts (a /24 -> 256 ghosts). A
    host with no open port is not actionable, so it is skipped; closed/filtered ports assert
    nothing. Malformed XML yields zero facts."""
    try:
        root = ET.fromstring(raw)                     # no DTD/entity resolution by default
    except ET.ParseError:
        return 0

    delta = 0
    for host in root.findall("host"):
        addr = _nmap_address(host)
        if not addr:
            continue

        open_ports = []
        for port in host.findall("ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue                              # record only what is actually open
            try:
                portid = int(port.get("portid", ""))
            except (TypeError, ValueError):
                continue
            open_ports.append((portid, port.get("protocol", "tcp"),
                               _nmap_service_label(port.find("service"))))

        if not open_ports:
            continue                                  # no open port -> not a recorded host (skip -Pn phantoms)

        hn = host.find("hostnames/hostname")
        hostname = hn.get("name") if hn is not None else None
        delta += kg.observe_host(addr, hostname=hostname)
        for portid, proto, product in open_ports:
            delta += kg.observe_service(addr, portid, protocol=proto, product=product)
    return delta


def _parse_nmap_fingerprint(raw: str, *, target: str, kg) -> int:
    """nmap -sV + safe NSE fingerprint output -> services (with product/version) AND a
    behavioural 'service_fingerprint' finding per service, capturing what the target
    DISCLOSED about itself (server header, page title, OS hint). This is an observation of
    what was advertised — never a CVE/signature lookup. Hosts with no open port are skipped."""
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        return 0

    delta = 0
    for host in root.findall("host"):
        addr = _nmap_address(host)
        if not addr:
            continue

        open_ports = []
        for port in host.findall("ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            try:
                portid = int(port.get("portid", ""))
            except (TypeError, ValueError):
                continue
            scripts = {}
            for s in port.findall("script"):
                sid, out = s.get("id"), (s.get("output") or "").strip()
                if sid and out:
                    scripts[sid] = out
            open_ports.append((portid, port.get("protocol", "tcp"), port.find("service"), scripts))

        if not open_ports:
            continue

        hn = host.find("hostnames/hostname")
        hostname = hn.get("name") if hn is not None else None
        delta += kg.observe_host(addr, hostname=hostname)
        for portid, proto, svc, scripts in open_ports:
            delta += kg.observe_service(addr, portid, protocol=proto,
                                        product=_nmap_service_label(svc))
            detail = _fingerprint_detail(svc, scripts)
            if detail:
                subject = KnowledgeGraph.service_node_id(addr, portid, proto)
                delta += kg.observe_finding(subject, vuln_class="service_fingerprint",
                                            detail=detail, severity="info")
    return delta


def _fingerprint_detail(svc, scripts: dict) -> str:
    """Summarise what the fingerprint identified: service/version, OS hint, and the HTTP
    server header / page title when present."""
    parts = []
    label = _nmap_service_label(svc)
    if label:
        parts.append(f"service={label}")
    ostype = svc.get("ostype") if svc is not None else None
    if ostype:
        parts.append(f"os_hint={ostype}")
    for key in ("http-server-header", "http-title", "banner"):
        if scripts.get(key):
            parts.append(f"{key}={scripts[key][:160]}")
    return "; ".join(parts)


def _parse_nmap_scripts(raw: str, *, target: str, kg) -> int:
    """Generic nmap NSE-script output -> findings. Reusable by every enum tool that runs NSE
    scripts (web_content/http-enum, vnc_info, smb_shares, rpc_enum, ...): it records the host,
    its open services, and one behavioural finding per meaningful line of each script's output.

    Multi-line script output (e.g. http-enum's list of discovered paths, smb-enum-shares' share
    list) becomes ONE finding PER LINE, so each discovered path/share/user is its own fact — much
    more useful to the planner and the report than a single opaque blob. Single-line output
    becomes one finding. These are observations of what the target disclosed, severity 'info';
    they are NOT CVE/signature verdicts. Hosts with no open port are skipped."""
    try:
        root = ET.fromstring(raw)
    except ET.ParseError:
        return 0

    delta = 0
    for host in root.findall("host"):
        addr = _nmap_address(host)
        if not addr:
            continue

        open_ports = []
        for port in host.findall("ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            try:
                portid = int(port.get("portid", ""))
            except (TypeError, ValueError):
                continue
            open_ports.append((portid, port.get("protocol", "tcp"),
                               port.find("service"), port.findall("script")))

        if not open_ports:
            continue                                   # skip -Pn phantom hosts

        hn = host.find("hostnames/hostname")
        hostname = hn.get("name") if hn is not None else None
        delta += kg.observe_host(addr, hostname=hostname)

        # host-level scripts (e.g. smb-os-discovery runs as a hostscript) attach to the host
        for script in host.findall("hostscript/script"):
            delta += _script_findings(kg, KnowledgeGraph.host_node_id(addr), script)

        for portid, proto, svc, scripts in open_ports:
            delta += kg.observe_service(addr, portid, protocol=proto,
                                        product=_nmap_service_label(svc))
            subject = KnowledgeGraph.service_node_id(addr, portid, proto)
            for script in scripts:
                delta += _script_findings(kg, subject, script)
    return delta


def _script_findings(kg, subject_id: str, script) -> int:
    """One NSE <script> element -> finding(s) on the subject node. One finding per non-empty
    output line (capped), so each discovered path/share/user/security-type is a distinct fact."""
    sid = script.get("id")
    out = (script.get("output") or "").strip()
    if not sid or not out:
        return 0
    vclass = "nmap_" + re.sub(r"[^a-z0-9]+", "_", sid.lower()).strip("_")
    lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
    delta = 0

    def _sev(text: str) -> str:
        # a vuln-detection script that reports VULNERABLE must not be logged as mere 'info'.
        return "high" if "vulnerable" in text.lower() else "info"

    if len(lines) <= 1:
        delta += kg.observe_finding(subject_id, vuln_class=vclass,
                                    detail=f"{sid}: {out[:400]}", severity=_sev(out))
    else:
        for ln in lines[:30]:                          # cap so a chatty script can't flood the KG
            delta += kg.observe_finding(subject_id, vuln_class=vclass,
                                        detail=f"{sid}: {ln[:300]}", severity=_sev(ln))
    return delta


_ZAP_ALERT = re.compile(r"^(FAIL|WARN|INFO)(?:-NEW|-INPROG)?:\s+(.+?)\s+\[(\d+)\]\s+x\s+(\d+)",
                        re.MULTILINE)
_ZAP_SEVERITY = {"FAIL": "high", "WARN": "medium", "INFO": "info"}


def _parse_zap_baseline(raw: str, *, target: str, kg) -> int:
    """OWASP ZAP baseline (spider + passive) stdout -> behavioural findings on the host. Each
    alert line (e.g. 'WARN-NEW: X-Frame-Options Header Not Set [10020] x 2') becomes a finding
    recording WHAT ZAP observed passively — an observation, not a CVE verdict. Findings attach
    to the host (ZAP's summary lines do not carry the port)."""
    if not target:
        return 0
    delta = kg.observe_host(target)                      # ensure the host node exists (idempotent)
    subject = KnowledgeGraph.host_node_id(target)
    for level, name, plugin_id, count in _ZAP_ALERT.findall(raw):
        name = name.strip()
        vclass = "zap_" + re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")[:48]
        detail = f"{name} [zap:{plugin_id}] x{count} (passive)"
        delta += kg.observe_finding(subject, vuln_class=vclass, detail=detail,
                                    severity=_ZAP_SEVERITY.get(level, "info"))
    return delta


# Nikto prints each result on a line beginning "+ "; these are metadata, not findings.
_NIKTO_META = re.compile(
    r"^(Target\s|Start Time|End Time|Nikto\s|Scan terminated|Host\(s\) tested|"
    r"\d[\d,]*\s+requests?:|No web server found|ERROR:)", re.IGNORECASE)


def _parse_nikto_text(raw: str, *, target: str, kg) -> int:
    """Nikto text output -> findings on the host. Nikto prints each result as a line starting
    with '+ '; we keep the substantive ones (dangerous files, missing headers, outdated server,
    disclosed server banner) and drop the run metadata (target/time/request-count lines). Each
    kept item is a behavioural observation of what Nikto reported — not a CVE verdict."""
    if not target:
        return 0
    delta = kg.observe_host(target)
    subject = KnowledgeGraph.host_node_id(target)
    for line in raw.splitlines():
        s = line.strip()
        if not s.startswith("+ "):
            continue
        item = s[2:].strip()
        if not item or _NIKTO_META.match(item):
            continue
        delta += kg.observe_finding(subject, vuln_class="nikto_item",
                                    detail=f"nikto: {item[:400]}", severity="info")
    return delta


def _parse_arjun_json(raw: str, *, target: str, kg) -> int:
    """Arjun JSON output -> one finding per DISCOVERED hidden parameter. Arjun writes a JSON doc
    keyed by URL, each value carrying a ``params`` list (older/alternate shapes — a bare list, or
    a list of {url, params} objects — are handled too). Each hidden parameter is surface a crawler
    would miss and a prime target for injection/IDOR testing; recorded as an observation."""
    if not target:
        return 0
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError:
        return 0

    delta = kg.observe_host(target)
    subject = KnowledgeGraph.host_node_id(target)
    seen: set = set()

    def add(url: str, params) -> None:
        nonlocal delta
        if not isinstance(params, list):
            return
        for p in params:
            if not p or (url, p) in seen:
                continue
            seen.add((url, p))
            delta += kg.observe_finding(
                subject, vuln_class="http_parameter",
                detail=f"arjun: hidden parameter '{p}'" + (f" at {url}" if url else ""),
                severity="info")

    if isinstance(doc, dict):
        for url, val in doc.items():
            if isinstance(val, dict):
                add(url, val.get("params") or val.get("parameters") or [])
            elif isinstance(val, list):
                add(url, val)
    elif isinstance(doc, list):
        for item in doc:
            if isinstance(item, dict):
                add(item.get("url") or target, item.get("params") or item.get("parameters") or [])
    return delta


def _parse_ffuf_json(raw: str, *, target: str, kg) -> int:
    """ffuf -json output -> one finding per discovered path. ffuf prints newline-delimited JSON
    records (one per match); some builds instead emit a single {"results": [...]} document, so
    both are handled. ffuf's -ac auto-calibration already filters the SPA catch-all, so these
    records are the genuinely-distinct paths. Each record carries the matched URL/word, status
    and length."""
    if not target:
        return 0
    delta = kg.observe_host(target)
    subject = KnowledgeGraph.host_node_id(target)
    seen: set[str] = set()
    found = {"n": 0}

    def emit(obj) -> None:
        nonlocal delta
        if not isinstance(obj, dict):
            return
        inp = obj.get("input") if isinstance(obj.get("input"), dict) else {}
        path = obj.get("url") or inp.get("FUZZ") or ""
        if not path or path in seen:
            return
        seen.add(path)
        found["n"] += 1
        bits = []
        if obj.get("status") is not None:
            bits.append(f"Status {obj.get('status')}")
        if obj.get("length") is not None:
            bits.append(f"Size {obj.get('length')}")
        suffix = f" ({', '.join(bits)})" if bits else ""
        delta += kg.observe_finding(subject, vuln_class="web_path",
                                    detail=f"ffuf: {path}{suffix}"[:300], severity="info")

    for line in raw.splitlines():                 # newline-delimited JSON records
        s = line.strip()
        if s.startswith("{"):
            try:
                emit(json.loads(s))
            except json.JSONDecodeError:
                pass
    if found["n"] == 0:                           # fallback: single {"results": [...]} document
        try:
            doc = json.loads(raw)
        except json.JSONDecodeError:
            doc = None
        if isinstance(doc, dict) and isinstance(doc.get("results"), list):
            for obj in doc["results"]:
                emit(obj)
    return delta


def _parse_katana_jsonl(raw: str, *, target: str, kg) -> int:
    """katana -jsonl output -> one finding per discovered endpoint. katana nests the URL under
    request.endpoint and the status under response.status_code (older builds put endpoint at the
    top level); both are handled. Each crawled URL is a mapped surface fact, not a vulnerability."""
    if not target:
        return 0
    delta = kg.observe_host(target)
    subject = KnowledgeGraph.host_node_id(target)
    seen: set[str] = set()
    for line in raw.splitlines():
        s = line.strip()
        if not s:
            continue
        try:
            obj = json.loads(s)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        req = obj.get("request") if isinstance(obj.get("request"), dict) else {}
        endpoint = req.get("endpoint") or obj.get("endpoint")
        if not endpoint or endpoint in seen:
            continue
        seen.add(endpoint)
        resp = obj.get("response") if isinstance(obj.get("response"), dict) else {}
        status = resp.get("status_code") or obj.get("status_code")
        detail = f"katana: {endpoint}" + (f" (Status {status})" if status else "")
        delta += kg.observe_finding(subject, vuln_class="web_endpoint",
                                    detail=detail[:300], severity="info")
    return delta


def _parse_httpx_json(raw: str, *, target: str, kg) -> int:
    """httpx -json output -> a fingerprint finding per line, capturing status, title, web server
    and detected tech stack. One probe per line (httpx writes JSONL)."""
    if not target:
        return 0
    delta = kg.observe_host(target)
    subject = KnowledgeGraph.host_node_id(target)
    for line in raw.splitlines():
        s = line.strip()
        if not s:
            continue
        try:
            obj = json.loads(s)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        url = obj.get("url") or obj.get("input") or ""
        tech = obj.get("tech") or obj.get("technologies") or []
        if isinstance(tech, list):
            tech = ",".join(str(t) for t in tech)
        bits = [b for b in (
            f"status {obj.get('status_code')}" if obj.get("status_code") else "",
            f"title='{obj.get('title')}'" if obj.get("title") else "",
            f"server={obj.get('webserver')}" if obj.get("webserver") else "",
            f"tech=[{tech}]" if tech else "",
        ) if b]
        detail = f"httpx {url}: " + "; ".join(bits) if bits else f"httpx {url}"
        delta += kg.observe_finding(subject, vuln_class="http_fingerprint",
                                    detail=detail[:300], severity="info")
    return delta


def _parse_dalfox_json(raw: str, *, target: str, kg) -> int:
    """dalfox --format json output -> one XSS finding per injectable parameter, recording the
    param, method and PoC URL. dalfox emits a JSON array (terminated by an empty {} that is not a
    result) or JSONL; both are handled. Severity follows dalfox's type tier: V (verified) -> high,
    A (aggressive) -> medium, otherwise low; an explicit severity field wins when present."""
    if not target:
        return 0
    delta = kg.observe_host(target)
    subject = KnowledgeGraph.host_node_id(target)

    objs = []
    rs = raw.strip()
    if rs.startswith("["):
        try:
            objs = json.loads(rs)
        except json.JSONDecodeError:
            objs = []
    if not objs:                                   # fall back to JSONL
        for line in raw.splitlines():
            s = line.strip().rstrip(",")
            if not s or s in ("[", "]"):
                continue
            try:
                objs.append(json.loads(s))
            except json.JSONDecodeError:
                continue

    sev_map = {"critical": "critical", "high": "high", "medium": "medium",
               "low": "low", "info": "info"}
    for obj in objs:
        if not isinstance(obj, dict) or not obj:   # skip dalfox's trailing empty {}
            continue
        param = obj.get("param") or ""
        poc = obj.get("poc") or obj.get("data") or ""
        if not (param or poc):
            continue
        typ = obj.get("type") or ""
        method = obj.get("method") or ""
        sev = sev_map.get(str(obj.get("severity", "")).lower()) or (
            "high" if typ == "V" else "medium" if typ == "A" else "info")
        detail = f"dalfox XSS [{typ}] param '{param}' {method}: {poc}"
        delta += kg.observe_finding(subject, vuln_class="xss", detail=detail[:400], severity=sev)
    return delta


# gobuster dir prints one line per discovered path: "/admin (Status: 301) [Size: 178]".
_GOBUSTER = re.compile(r"^(\S+)\s+\(Status:\s*(\d+)\)(?:\s+\[Size:\s*(\d+)\])?", re.MULTILINE)


def _parse_gobuster_text(raw: str, *, target: str, kg) -> int:
    """gobuster dir stdout -> one finding per discovered path (path + HTTP status) on the host.

    SPA handling: run with --wildcard, gobuster reports EVERY path on a single-page app because
    it answers 200 with the same body for all of them. That is noise, not surface. So when one
    (status, size) pair dominates the hits (a catch-all baseline), we drop those and keep only the
    paths whose status/size genuinely differ — the real pages. On an ordinary server sizes vary,
    no baseline dominates, and every hit is kept."""
    if not target:
        return 0
    hits = [(m.group(1), m.group(2), m.group(3)) for m in _GOBUSTER.finditer(raw)]
    if not hits:
        return 0

    # detect a wildcard/catch-all baseline: a (status, size) pair covering most of many hits
    baseline = None
    sized = [(st, sz) for (_p, st, sz) in hits if sz]
    if sized:
        (common, count) = Counter(sized).most_common(1)[0]
        if count >= 8 and count >= 0.6 * len(hits):
            baseline = common

    delta = kg.observe_host(target)
    subject = KnowledgeGraph.host_node_id(target)
    for path, status, size in hits:
        if baseline is not None and size and (status, size) == baseline:
            continue                                   # SPA catch-all noise, not a real path
        detail = f"gobuster: {path} (Status {status}" + (f", Size {size})" if size else ")")
        delta += kg.observe_finding(subject, vuln_class="web_path", detail=detail, severity="info")
    return delta


_WAPITI_SEV = {1: "low", 2: "medium", 3: "high", 4: "critical"}


def _parse_wapiti_json(raw: str, *, target: str, kg) -> int:
    """Wapiti JSON report -> findings on the host. Wapiti's report nests results under
    ``vulnerabilities`` as {category: [ {method, path, info, level, parameter, module, ...} ]}.
    Each entry becomes a finding; Wapiti's numeric level (1..4) maps to low/medium/high/critical.
    These are active-scan results (XSS, SQLi, command injection, path traversal, SSRF, ...)."""
    if not target:
        return 0
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError:
        return 0
    if not isinstance(doc, dict) or not isinstance(doc.get("vulnerabilities"), dict):
        return 0

    delta = kg.observe_host(target)
    subject = KnowledgeGraph.host_node_id(target)
    for category, items in doc["vulnerabilities"].items():
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            param = item.get("parameter") or ""
            path = item.get("path") or ""
            info = (item.get("info") or "").strip()
            lvl = item.get("level")
            severity = _WAPITI_SEV.get(lvl if isinstance(lvl, int) else 0, "low")
            vclass = "wapiti_" + re.sub(r"[^a-z0-9]+", "_", str(category).lower()).strip("_")[:40]
            detail = f"{category}: {info}".rstrip(": ")
            if param:
                detail += f" (param '{param}')"
            if path:
                detail += f" at {path}"
            delta += kg.observe_finding(subject, vuln_class=vclass,
                                        detail=detail[:400], severity=severity)
    return delta


# sqlmap reports injectable parameters, the injection type/title, and the back-end DBMS.
_SQLMAP_HIT = re.compile(
    r"(Parameter:\s.+|back-end DBMS:\s?.+|is vulnerable|injection point|Type:\s.+|Title:\s.+)",
    re.IGNORECASE)


def _parse_sqlmap_text(raw: str, *, target: str, kg) -> int:
    """sqlmap stdout -> findings on the host. Captures the lines reporting an injectable
    parameter, the injection type/title, and the detected back-end DBMS. An injectable parameter
    is a high-severity finding; the DBMS banner is informational. If sqlmap found nothing
    injectable there are no such lines and no findings are recorded."""
    if not target:
        return 0
    delta = kg.observe_host(target)
    subject = KnowledgeGraph.host_node_id(target)
    for line in raw.splitlines():
        s = line.strip()
        if not s or not _SQLMAP_HIT.search(s):
            continue
        low = s.lower()
        sev = "high" if (low.startswith("parameter:") or "is vulnerable" in low
                         or "injection point" in low) else "info"
        delta += kg.observe_finding(subject, vuln_class="sqli",
                                    detail=f"sqlmap: {s[:300]}", severity=sev)
    return delta


def _parse_nuclei_jsonl(raw: str, *, target: str, kg) -> int:
    """Nuclei JSONL output -> findings on the host. Each line is one matched template; we
    record its name, template id, severity and matched-at URL. These come from predefined
    templates (a signature engine) — recorded as what the template matched, attributed to
    nuclei, not asserted as independent CAPIS truth."""
    if not target:
        return 0
    delta = kg.observe_host(target)                      # ensure the host node exists
    subject = KnowledgeGraph.host_node_id(target)
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        info = obj.get("info") if isinstance(obj.get("info"), dict) else {}
        tid = str(obj.get("template-id") or obj.get("templateID") or "")
        name = str(info.get("name") or tid or "nuclei finding")
        severity = str(info.get("severity") or "info")
        matched = str(obj.get("matched-at") or obj.get("matched") or obj.get("host") or "")
        vclass = "nuclei_" + re.sub(r"[^a-z0-9]+", "_", (tid or name).lower()).strip("_")[:48]
        detail = f"{name} [nuclei:{tid}] at {matched} (severity {severity})"
        delta += kg.observe_finding(subject, vuln_class=vclass, detail=detail, severity=severity)
    return delta


def _parse_ldap_users(raw: str, *, target: str, kg) -> int:
    """LDAP/LDIF-style output -> identities. Extracts account names from uid / sAMAccountName
    / cn lines, de-duplicated. Records identities only — never credentials."""
    delta = 0
    seen: set[str] = set()
    for m in _LDAP_NAME.finditer(raw):
        name = m.group(1).strip()
        if name and name not in seen:
            seen.add(name)
            delta += kg.observe_identity(name)
    return delta


# ---- helpers ----

_LDAP_NAME = re.compile(r"^(?:uid|sAMAccountName|cn):\s*(.+)$", re.IGNORECASE | re.MULTILINE)


def _nmap_address(host) -> Optional[str]:
    for a in host.findall("address"):
        if a.get("addrtype") in ("ipv4", "ipv6"):
            return a.get("addr")
    return None


def _nmap_service_label(svc) -> Optional[str]:
    """A readable service label from nmap's <service> element (product/version, else name)."""
    if svc is None:
        return None
    parts = [svc.get("product"), svc.get("version")]
    label = " ".join(p for p in parts if p)
    return label or svc.get("name")
