"""Tests for the Layer-2 GENERAL transform/decoder capability: the stdlib transform tool
(auto-detect decode, ROT-N Caesar break, JWT, hash identification, name permutation), its governed
artifact + executor derivation (data carried in a temp file, op allowlisted), and the
``transform_json`` parser (decoded content + endpoint leads into the KG, hashes/usernames as
clearly-uncertain findings). The capability is general and target-agnostic — nothing here encodes a
box-specific decoder or attack step."""
from __future__ import annotations

import base64
import gzip
import json
import subprocess
import sys
from pathlib import Path

import pytest

from capis.common.types import ProposedAction
from capis.state.knowledge_graph import KnowledgeGraph
from capis.tools import transform as T
from capis.tools.parsers import ParserRegistry
from capis.tools.registry import ToolRegistry
from capis.tools.scanner_executor import ScannerExecutor, ScannerError

_SCRIPT = Path(__file__).resolve().parents[2] / "capis" / "tools" / "transform.py"


def _rot13(s: str) -> str:
    return "".join(chr((ord(c) - 97 + 13) % 26 + 97) if "a" <= c <= "z" else c for c in s)


# --------------------------------------------------------------------------- the script

def test_auto_recovers_rot13_generically():
    # the 2million-style case, but with NO box-specific logic: a ROT-obfuscated hint the model fed
    # to op=auto is recovered and ranked best, purely by the general Caesar break.
    enc = _rot13("make a post request to /api/v1/invite/generate")
    doc = T.transform("auto", enc)
    assert doc["best"]["op"] == "rot13"
    assert doc["best"]["output"].startswith("make a post request")


def test_auto_recovers_base64_and_two_stage_gzip():
    doc = T.transform("auto", base64.b64encode(b"GET /api/v1/users").decode())
    assert doc["best"]["op"] == "base64" and "api/v1/users" in doc["best"]["output"]

    wrapped = base64.b64encode(gzip.compress(b'{"endpoint":"/api/flag"}')).decode()
    doc = T.transform("auto", wrapped)
    assert doc["best"]["op"] == "base64+gzip" and "/api/flag" in doc["best"]["output"]


def test_auto_recovers_hex():
    doc = T.transform("auto", b"/admin/login".hex())
    assert "/admin/login" in doc["best"]["output"]


def test_rot_all_picks_the_english_rotation():
    enc = _rot13("the quick brown fox jumps over the lazy dog")
    doc = T.transform("rot-all", enc)
    assert doc["best"]["op"] == "rot13"
    assert "quick brown fox" in doc["best"]["output"]
    assert len(doc["results"]) == 25            # the full table is returned


def test_jwt_decodes_without_verifying():
    tok = (base64.urlsafe_b64encode(b'{"alg":"HS256"}').decode().rstrip("=") + "." +
           base64.urlsafe_b64encode(b'{"user":"admin"}').decode().rstrip("=") + ".sig")
    doc = T.transform("jwt", tok)
    assert doc["best"]["decoded"]["payload"] == {"user": "admin"}
    assert doc["best"]["decoded"]["signature_verified"] is False


def test_hashid_is_identification_only_and_uncertain():
    doc = T.transform("hashid", "5f4dcc3b5aa765d61d8327deb882cf99")
    assert "MD5" in doc["hashid"]["candidates"] and "NTLM" in doc["hashid"]["candidates"]
    assert "not cracked" in doc["hashid"]["note"]
    assert T.transform("hashid", "$2b$12$abcdefghijklmnopqrstuv")["hashid"]["candidates"] == ["bcrypt"]


def test_permute_name_formats_candidates_with_domain():
    doc = T.transform("permute-name", "Adam Keith@darkness.htb")
    perms = doc["names"]["permutations"]
    assert "adam.keith@darkness.htb" in perms
    assert "a.keith@darkness.htb" in perms
    assert all(p.endswith("@darkness.htb") for p in perms)
    assert "UNCONFIRMED" in doc["names"]["note"]


def test_unknown_op_and_empty_data_are_clean_errors():
    assert "unknown op" in T.transform("frobnicate", "x")["error"]
    assert T.transform("gzip", "not compressed at all")["error"]   # undecodable -> reported, no crash


def test_cli_roundtrip_via_subprocess():
    enc = _rot13("fetch /api/v1/invite/generate")
    p = subprocess.run([sys.executable, str(_SCRIPT), "--op", "auto", "--data", enc],
                       capture_output=True, text=True)
    assert p.returncode == 0
    doc = json.loads(p.stdout)
    assert doc["best"]["output"].startswith("fetch /api/v1/invite/generate")


# --------------------------------------------------------------------------- artifact + executor

def test_artifact_loads_and_parser_is_registered():
    reg = ToolRegistry.default()
    defn = reg.get("transform")
    assert defn is not None
    assert defn.risk_class.value == "enumeration"          # pure local data processing, no network
    assert defn.backend.output_parser == "transform_json"
    assert "transform_json" in ParserRegistry.default().names()


def _transform_backend():
    return ToolRegistry.default().get("transform").backend


def test_executor_carries_data_in_a_tempfile_not_the_argv(tmp_path):
    ex = ScannerExecutor.__new__(ScannerExecutor)          # _build_argv needs no registry/scope
    act = ProposedAction(tool_id="transform", target="2million.htb", port=None,
                         arguments={"op": "auto", "data": "-rk5 looks like a flag"})
    argv = ex._build_argv(_transform_backend(), act, "10.10.11.221")
    assert argv[0].endswith("transform.py")
    assert argv[1] == "--op" and argv[2] == "auto"
    assert argv[3] == "--data-file"
    body = Path(argv[4])
    # the value — even starting with '-' — rides a file, never the command line (option-injection safe)
    assert body.read_text() == "-rk5 looks like a flag"
    body.unlink()


def test_executor_requires_data():
    ex = ScannerExecutor.__new__(ScannerExecutor)
    act = ProposedAction(tool_id="transform", target="x", port=None, arguments={"op": "auto"})
    with pytest.raises(ScannerError, match="arguments.data"):
        ex._build_argv(_transform_backend(), act, "10.0.0.1")


def test_executor_enforces_op_allowlist():
    ex = ScannerExecutor.__new__(ScannerExecutor)
    act = ProposedAction(tool_id="transform", target="x", port=None,
                         arguments={"op": "evil;rm -rf", "data": "x"})
    with pytest.raises(ScannerError):
        ex._build_argv(_transform_backend(), act, "10.0.0.1")


# --------------------------------------------------------------------------- parser -> KG

def _parse(op, data, port=80):
    p = subprocess.run([sys.executable, str(_SCRIPT), "--op", op, "--data", data],
                       capture_output=True, text=True)
    kg = KnowledgeGraph()
    kg.observe_service("2million.htb", port)
    n = ParserRegistry.default().parse("transform_json", p.stdout, target="2million.htb",
                                       port=port, kg=kg)
    return n, kg.export()


def test_parser_turns_a_decode_into_an_actionable_endpoint_lead():
    enc = _rot13("make a post request to /api/v1/invite/generate")
    _, exp = _parse("auto", enc)
    classes = {f["vuln_class"] for f in exp["findings"]}
    assert "decoded_content" in classes
    assert any(f["vuln_class"] == "web_endpoint" and "/api/v1/invite/generate" in f["detail"]
               for f in exp["findings"])


def test_parser_records_hash_identification():
    _, exp = _parse("hashid", "5f4dcc3b5aa765d61d8327deb882cf99")
    f = [f for f in exp["findings"] if f["vuln_class"] == "hash_identification"]
    assert f and "MD5" in f[0]["detail"]


def test_parser_records_usernames_as_findings_not_identities():
    _, exp = _parse("permute-name", "Adam Keith")
    assert any(f["vuln_class"] == "username_candidates" for f in exp["findings"])
    # unconfirmed guesses must NOT be asserted as real identities in the graph
    assert not exp.get("identities")


def test_parser_ignores_transform_errors():
    kg = KnowledgeGraph()
    kg.observe_host("x")
    n = ParserRegistry.default().parse("transform_json", '{"op":"auto","error":"boom"}',
                                       target="x", kg=kg)
    assert n == 0


# --------------------- encoded-data detection in responses/pages (general routing to transform) ---
# A response that DECLARES an encoding (or hands back an opaque blob) must be flagged so the model
# decodes it, and its ciphertext must not masquerade as real endpoints. General, not box-specific.

_ROT13_RESPONSE = (
    r'{"url": "http://10.129.229.66:80/api/v1/invite/how/to/generate", "method": "POST", '
    r'"status": 200, "content_type": "application/json", "session_cookies": ["PHPSESSID"], '
    r'"body_excerpt": "{\"data\":{\"data\":\"Va beqre gb trarengr gur vaivgr pbqr, znxr n '
    r'CBFG erdhrfg gb \\/ncv\\/i1\\/vaivgr\\/trarengr\",\"enctype\":\"ROT13\"},'
    r'\"hint\":\"Data is encrypted ...\"}"}')


def _parse_action(raw, target="2million.htb", port=80):
    kg = KnowledgeGraph()
    kg.observe_service(target, port)
    ParserRegistry.default().parse("http_action_json", raw, target=target, port=port, kg=kg)
    return kg.export()["findings"]


def test_declared_encoding_response_is_flagged_for_decoding():
    findings = _parse_action(_ROT13_RESPONSE)
    enc = [f for f in findings if f["vuln_class"] == "encoded_data"]
    assert enc, "a response declaring enctype must produce an encoded_data lead"
    assert "transform" in enc[0]["detail"] and "ROT13" in enc[0]["detail"]


def test_ciphertext_fragments_are_not_surfaced_as_endpoints():
    eps = [f["detail"] for f in _parse_action(_ROT13_RESPONSE) if f["vuln_class"] == "web_endpoint"]
    # the ROT13 path fragments (/ncv, /vaivgr, /trarengr) must NOT look like real endpoints
    assert not any(any(frag in e for frag in ("/ncv", "/vaivgr", "/trarengr")) for e in eps)


def test_hostname_redirect_becomes_a_retarget_lead():
    rb = ('{"url":"http://10.129.229.66:80/x","method":"POST","status":301,'
          '"location":"http://2million.htb/x","body_excerpt":"<html>301</html>"}')
    rt = [f for f in _parse_action(rb, target="10.129.229.66") if f["vuln_class"] == "redirect_retarget"]
    assert rt and "2million.htb" in rt[0]["detail"]


def test_decoding_the_flagged_value_recovers_the_real_path():
    # closes the loop end to end: the flagged ROT13 value -> transform -> the real endpoint lead
    val = "Va beqre gb trarengr gur vaivgr pbqr, znxr n CBFG erdhrfg gb /ncv/i1/vaivgr/trarengr"
    _, exp = _parse("auto", val)
    assert any(f["vuln_class"] == "web_endpoint" and "/api/v1/invite/generate" in f["detail"]
               for f in exp["findings"])


def test_plain_json_response_is_not_flagged_as_encoded():
    rb = ('{"url":"http://h/x","method":"GET","status":200,'
          '"body_excerpt":"{\\"user\\":\\"alice\\",\\"role\\":\\"admin\\",\\"ok\\":true}"}')
    assert not any(f["vuln_class"] == "encoded_data" for f in _parse_action(rb))
