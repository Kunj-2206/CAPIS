"""Tests for the AD enumeration tools (#3): netexec / enum4linux-ng / rpcclient parsers extract
domain-user identities and host/share/policy findings. Samples are representative tool output;
the parsers are tolerant by design (a line they don't recognise is simply skipped)."""
from __future__ import annotations

from capis.state.knowledge_graph import KnowledgeGraph
from capis.tools.parsers import ParserRegistry
from capis.tools.registry import ToolRegistry

_NXC = """SMB  10.129.2.211  445  DC01  [*] Windows Server 2019 (name:DC01) (domain:darkness.htb) (signing:True) (SMBv1:False)
SMB  10.129.2.211  445  DC01  [*] Enumerated shares
SMB  10.129.2.211  445  DC01  SYSVOL          READ            Logon server share
SMB  10.129.2.211  445  DC01  darkness.htb\\alice
SMB  10.129.2.211  445  DC01  darkness.htb\\bob
SMB  10.129.2.211  445  DC01  darkness.htb\\DC01$
SMB  10.129.2.211  445  DC01  Minimum password length: 7"""

_E4L = """ =================( Users on 10.129.2.211 )=================
user:[alice] rid:[0x457]
user:[svc_backup] rid:[0x458]
 =================( Shares )=================
share: SYSVOL
Password Policy: Minimum password length 7"""

_RPC = """user:[administrator] rid:[0x1f4]
user:[alice] rid:[0x457]
Domain: DARKNESS
Domain SID: S-1-5-21-...
min_password_length: 7"""


def _reg():
    return ParserRegistry.default()


def test_netexec_identities_shares_policy():
    kg = KnowledgeGraph()
    _reg().parse("netexec_smb", _NXC, target="10.129.2.211", port=445, kg=kg)
    names = {i.name.lower() for i in kg.identities()}
    assert {"alice", "bob"} <= names
    assert "dc01$" not in names                       # machine accounts skipped
    # findings attach to the SMB service node
    assert kg.findings() and all(f.subject_id == "service:10.129.2.211:445/tcp" for f in kg.findings())


def test_enum4linux_users_and_findings():
    kg = KnowledgeGraph()
    _reg().parse("enum4linux_text", _E4L, target="10.129.2.211", port=445, kg=kg)
    names = {i.name.lower() for i in kg.identities()}
    assert {"alice", "svc_backup"} <= names
    assert kg.findings()


def test_rpcclient_users():
    kg = KnowledgeGraph()
    _reg().parse("rpcclient_text", _RPC, target="10.129.2.211", port=445, kg=kg)
    names = {i.name.lower() for i in kg.identities()}
    assert {"administrator", "alice"} <= names


def test_ad_tools_feed_identity_chain():
    reg = ToolRegistry.default()
    for t in ("netexec_smb", "enum4linux", "rpcclient_enum"):
        assert "identity" in reg.get(t).produces      # all feed the pw_spray / AS-REP chain
