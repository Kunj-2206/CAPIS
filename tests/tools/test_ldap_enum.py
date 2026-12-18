"""Tests for the rewritten ldap_enum (#2): nmap ldap-rootdse/ldap-search XML -> identities + findings,
anonymous, no base_dn. Confirms it restores identity production for the planner chain."""
from __future__ import annotations

from capis.state.knowledge_graph import KnowledgeGraph
from capis.tools.parsers import ParserRegistry

_LDAP_XML = """<?xml version="1.0"?>
<nmaprun>
 <host>
  <status state="up"/>
  <address addr="10.129.2.211" addrtype="ipv4"/>
  <hostnames><hostname name="darkness.htb" type="PTR"/></hostnames>
  <ports>
   <port protocol="tcp" portid="389">
    <state state="open"/>
    <service name="ldap"/>
    <script id="ldap-rootdse" output="defaultNamingContext: DC=darkness,DC=htb"/>
    <script id="ldap-search" output="dn: CN=Alice Admin,CN=Users,DC=darkness,DC=htb
sAMAccountName: alice
dn: CN=Bob,CN=Users,DC=darkness,DC=htb
sAMAccountName: bob"/>
   </port>
  </ports>
 </host>
</nmaprun>"""


def test_ldap_parser_extracts_identities_and_findings():
    kg = KnowledgeGraph()
    ParserRegistry.default().parse("nmap_ldap", _LDAP_XML, target="10.129.2.211", port=389, kg=kg)

    names = {i.name.lower() for i in kg.identities()}        # case-insensitive (CN vs sAMAccountName)
    assert {"alice", "bob"} <= names                         # account names became identities

    findings = kg.findings()
    assert findings, "the RootDSE / entries should be recorded as findings"
    # findings attach to the LDAP service node (port-level), not the host
    assert all(f.subject_id == "service:10.129.2.211:389/tcp" for f in findings)
    assert any("DC=darkness,DC=htb" in (f.detail or "") for f in findings)


def test_ldap_enum_still_feeds_the_planner_chain():
    # ldap_enum must still 'produce identity' so the planner's tcp_scan -> ldap_enum -> pw_spray
    # credential/access chain survives the rewrite.
    from capis.tools.registry import ToolRegistry
    d = ToolRegistry.default().get("ldap_enum")
    assert "identity" in d.produces
    assert "base_dn" not in d.backend.arguments            # the old hard-required arg is gone
