"""Tests for the output parsers — the only writers of the knowledge graph.

Domain inputs: raw tool output (nmap XML, LDAP lines) parsed into a real KnowledgeGraph.
Not config-dependent, so no scenario fixture. Asserts facts are recorded, re-parsing is
idempotent, only open ports count, and malformed/unknown input fails safely.
"""
from __future__ import annotations

import pytest

from capis.state.knowledge_graph import KnowledgeGraph
from capis.tools.parsers import ParserRegistry

_NMAP_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <address addr="10.0.0.50" addrtype="ipv4"/>
    <hostnames><hostname name="app-01"/></hostnames>
    <ports>
      <port protocol="tcp" portid="445">
        <state state="open"/><service name="microsoft-ds" product="Samba"/>
      </port>
      <port protocol="tcp" portid="23">
        <state state="closed"/><service name="telnet"/>
      </port>
    </ports>
  </host>
</nmaprun>"""

_LDAP = """dn: uid=alice,ou=people,dc=lab
uid: alice
dn: uid=bob,ou=people,dc=lab
uid: bob
sAMAccountName: alice
"""


def test_default_registry_has_catalog_parsers():
    reg = ParserRegistry.default()
    assert {"raw", "nmap_xml", "ldap_users"} <= set(reg.names())


def test_nmap_xml_records_host_and_only_open_services():
    reg, kg = ParserRegistry.default(), KnowledgeGraph()
    delta = reg.parse("nmap_xml", _NMAP_XML, target="10.0.0.50", kg=kg)
    assert delta > 0
    snap = kg.snapshot()
    assert snap["hosts"] == 1
    assert snap["services"] == 1                         # the closed port is not a service


def test_reparsing_is_idempotent():
    reg, kg = ParserRegistry.default(), KnowledgeGraph()
    reg.parse("nmap_xml", _NMAP_XML, target="10.0.0.50", kg=kg)
    assert reg.parse("nmap_xml", _NMAP_XML, target="10.0.0.50", kg=kg) == 0


def test_malformed_xml_yields_no_facts_and_does_not_raise():
    reg, kg = ParserRegistry.default(), KnowledgeGraph()
    assert reg.parse("nmap_xml", "<not-xml", target="x", kg=kg) == 0
    assert kg.snapshot()["nodes"] == 0


def test_ldap_users_extracts_deduplicated_identities():
    reg, kg = ParserRegistry.default(), KnowledgeGraph()
    delta = reg.parse("ldap_users", _LDAP, target="10.0.1.5", kg=kg)
    assert delta > 0
    assert kg.snapshot()["identities"] == 2              # alice, bob — alice not double-counted


def test_raw_parser_records_nothing():
    reg, kg = ParserRegistry.default(), KnowledgeGraph()
    assert reg.parse("raw", "anything at all", target="x", kg=kg) == 0
    assert kg.snapshot()["nodes"] == 0


def test_unknown_parser_name_is_an_error():
    reg, kg = ParserRegistry.default(), KnowledgeGraph()
    with pytest.raises(KeyError):
        reg.parse("does_not_exist", "data", target="x", kg=kg)


def test_duplicate_registration_is_rejected():
    reg = ParserRegistry.default()
    with pytest.raises(ValueError):
        reg.register("raw", _parse_noop)


def _parse_noop(raw, *, target, kg):
    return 0
