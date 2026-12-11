"""tools/parsers.py — output parsers: raw tool output -> knowledge-graph facts.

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

import re
import xml.etree.ElementTree as ET
from typing import Callable, Optional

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
        return reg


# ---- built-in parsers ----

def _parse_raw(raw: str, *, target: str, kg) -> int:
    """Assert nothing. Output is kept for the operator; no fact is inferred from it."""
    return 0


def _parse_nmap_xml(raw: str, *, target: str, kg) -> int:
    """nmap XML -> hosts + open services. Only open ports become services; closed/filtered
    ports assert nothing. Malformed XML yields zero facts."""
    try:
        root = ET.fromstring(raw)                     # no DTD/entity resolution by default
    except ET.ParseError:
        return 0

    delta = 0
    for host in root.findall("host"):
        addr = _nmap_address(host)
        if not addr:
            continue
        hn = host.find("hostnames/hostname")
        hostname = hn.get("name") if hn is not None else None
        delta += kg.observe_host(addr, hostname=hostname)

        for port in host.findall("ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue                              # record only what is actually open
            try:
                portid = int(port.get("portid", ""))
            except (TypeError, ValueError):
                continue
            proto = port.get("protocol", "tcp")
            svc = port.find("service")
            product = _nmap_service_label(svc)
            delta += kg.observe_service(addr, portid, protocol=proto, product=product)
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
