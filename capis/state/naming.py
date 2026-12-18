"""state/naming.py — turn a tool's raw finding slug into a readable, practical title.

This is PRESENTATION only. It does not detect, classify, or look up vulnerabilities — it just
makes an already-recorded label readable (``cors-x-header-not-present`` -> ``CORS X Header
Missing``). So it does not breach the "no predefined vulnerability signatures" rule: the finding
still comes solely from the tool's own output; this only prettifies the string.

Two small, transparent, EDITABLE maps do the "light cleanup":
  * ``_ACRONYMS`` — tokens to show upper-cased (CORS, HTTP, SMB, XSS, SQL, …) instead of Title-cased.
  * ``_PHRASES``  — a few readability swaps applied to the whole label (e.g. "not present" -> "missing").
Tune either map to taste; nothing else needs to change.
"""
from __future__ import annotations

import re

# tokens shown in caps rather than Title Case
_ACRONYMS = {
    "cors", "http", "https", "tls", "ssl", "smb", "smtp", "xss", "sql", "csrf", "api", "url",
    "uri", "jwt", "idor", "rce", "lfi", "rfi", "ssrf", "xxe", "dns", "ftp", "ssh", "vnc", "rdp",
    "ldap", "cve", "waf", "cms", "php", "ip", "os", "ns", "ms", "id", "tcp", "udp", "ajp", "wsdl",
}
# special-cased mixed-caps tokens
_MIXED = {"sqli": "SQLi", "graphql": "GraphQL", "openapi": "OpenAPI", "wordpress": "WordPress",
          "https": "HTTPS", "javascript": "JavaScript"}
# whole-label readability swaps (applied on the spaced, lower-cased label)
_PHRASES = {
    "not present": "missing",
    "not set": "missing",
    "misconfig": "misconfiguration",
    "unauth ": "unauthenticated ",
}
# tool-name prefixes worth dropping so the title describes the finding, not the tool
_TOOL_PREFIXES = ("nuclei", "nmap", "nikto", "wapiti", "dalfox", "ffuf", "katana", "httpx",
                  "gobuster", "arjun", "zap", "sqlmap")


def humanize_label(label: str) -> str:
    """``http-cors-not-present`` -> ``HTTP CORS Missing``; ``nuclei_swagger-api`` -> ``Swagger API``."""
    s = (label or "").strip()
    if not s:
        return "Finding"
    s = re.sub(r"[_\-]+", " ", s)
    s = re.sub(r"\s+", " ", s).strip().lower()
    # drop a leading tool name so the title is about the finding, not the scanner
    parts = s.split(" ")
    if len(parts) > 1 and parts[0] in _TOOL_PREFIXES:
        parts = parts[1:]
    s = " ".join(parts)
    for a, b in _PHRASES.items():
        s = s.replace(a, b)
    words = []
    for w in s.split(" "):
        if not w:
            continue
        if w in _MIXED:
            words.append(_MIXED[w])
        elif w in _ACRONYMS:
            words.append(w.upper())
        else:
            words.append(w[:1].upper() + w[1:])
    return " ".join(words) or "Finding"


def slugify(text: str, maxlen: int = 28) -> str:
    """A compact, URL/id-safe slug for a readable finding node id (lower, alnum, dashes)."""
    s = re.sub(r"[^a-z0-9]+", "-", (text or "").lower()).strip("-")
    s = s[:maxlen].rstrip("-")
    return s or "finding"
