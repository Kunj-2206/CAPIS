"""tools/content_fetch.py — Layer 1: fetch a discovered endpoint's BODY into the KG.

Run as a standalone stdlib script by the ``http_fetch`` tool:

    python content_fetch.py <url> [--host-header "Host: <name>"] [--max-bytes N] [--timeout S]

Tier 0 tools record that an endpoint *exists*; this records what it *says*. It issues one
read-only GET to the scope-verified URL (connecting by IP, presenting the hostname in the Host
header, exactly like the other web tools), then extracts the signal the intelligence module needs
to make its next decision: the page title, links, HTML comments, **referenced endpoints/paths**
(the chaining seed — e.g. an `/api/v1/invite/generate` named inside `inviteapi.min.js`), and
interesting strings (token/key/invite/auth…), plus a bounded excerpt of the body. Output is JSON
read by the ``content_json`` parser. Stdlib only (urllib/re), so it runs anywhere without installs.

Scope: the caller passes a scope-verified URL; redirects are NOT followed (the Location is reported
instead), so a 30x can't walk the fetch to another host.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.request
from http.cookiejar import LoadError, MozillaCookieJar

_UA = "Mozilla/5.0 (CAPIS content_fetch)"

# Same fixed-salt, one-way, truncated cookie fingerprint as http_action: lets the engine see whether
# an authenticated read is riding the SAME session value as the http_request calls, without ever
# recording the secret. (Shares the salt so fingerprints are comparable across the two tools.)
_FP_SALT = b"capis-session-fp-v1"


def _session_fingerprint(jar) -> dict:
    out: dict = {}
    if jar is None:
        return out
    try:
        for c in jar:
            if c.name and c.value:
                out[c.name] = hashlib.sha256(
                    _FP_SALT + c.value.encode("utf-8", "replace")).hexdigest()[:8]
    except Exception:                                   # noqa: BLE001
        pass
    return out

# paths/URLs referenced inside a page or script — the leads the model should pursue next
_ENDPOINT_RE = re.compile(r"""(?:https?://[^\s"'`<>()]+)|(?:/[A-Za-z0-9_\-./]{2,}(?:\?[^\s"'`<>()]*)?)""")
# words that flag an interesting line (auth flows, secrets, api surface)
_INTEREST_RE = re.compile(
    r"(?i)\b(?:invite|token|api[_-]?key|secret|password|passwd|auth|bearer|jwt|session|"
    r"admin|register|login|upload|debug|flag|cmd|exec|redirect|graphql|/v\d)\b")
_TITLE_RE = re.compile(r"(?is)<title[^>]*>(.*?)</title>")
_COMMENT_RE = re.compile(r"(?s)<!--(.*?)-->")
_ATTR_RE = re.compile(r"""(?i)(?:href|src|action|data-url|formaction)\s*=\s*["']([^"'<>]+)["']""")
# form extraction, so a discovered form becomes a structured SINK (action + field names) the model
# can match an obtained value against — not just free text buried in the body.
_FORM_RE = re.compile(r"(?is)<form\b([^>]*)>(.*?)</form>")
_ACTION_ATTR_RE = re.compile(r"""(?i)\baction\s*=\s*["']([^"']+)["']""")
_METHOD_ATTR_RE = re.compile(r"""(?i)\bmethod\s*=\s*["']([^"']+)["']""")
_FIELD_RE = re.compile(r"(?is)<(?:input|select|textarea|button)\b([^>]*)>")
_NAME_ATTR_RE = re.compile(r"""(?i)\bname\s*=\s*["']([^"']+)["']""")


def _forms(body: str):
    """Extract each <form>'s action, method, and field NAMES (never values). Best-effort regex —
    good enough to surface the form as a sink the model can reason about."""
    out = []
    for attrs, inner in _FORM_RE.findall(body)[:10]:
        am = _ACTION_ATTR_RE.search(attrs)
        mm = _METHOD_ATTR_RE.search(attrs)
        fields = []
        for fattrs in _FIELD_RE.findall(inner):
            nm = _NAME_ATTR_RE.search(fattrs)
            if nm and nm.group(1)[:40] not in fields:
                fields.append(nm.group(1)[:40])
        out.append({"action": (am.group(1) if am else "")[:200],
                    "method": (mm.group(1).upper() if mm else "GET"),
                    "fields": fields[:20]})
    return out


def _host_of(host_header: str | None) -> str | None:
    if not host_header:
        return None
    m = re.match(r"(?i)^\s*Host:\s*(.+)$", host_header.strip())
    return (m.group(1) if m else host_header).split(":")[0].strip() or None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):   # don't follow — a 30x could leave scope
        return None


def _fetch(url: str, host: str | None, timeout: float, max_bytes: int, jar=None):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    handlers = [_NoRedirect(), urllib.request.HTTPSHandler(context=ctx)]
    if jar is not None:
        # send any cookies this host's session jar holds, so a READ runs authenticated once a prior
        # http_request logged in (the jar is shared per host). Reads stay read-only; this only adds
        # the session so access-controlled endpoints become reachable.
        handlers.insert(0, urllib.request.HTTPCookieProcessor(jar))
    opener = urllib.request.build_opener(*handlers)
    headers = {"User-Agent": _UA}
    if host:
        headers["Host"] = host
    req = urllib.request.Request(url, headers=headers)
    try:
        r = opener.open(req, timeout=timeout)
        status, resp, final = r.getcode(), r, r.geturl()
    except urllib.error.HTTPError as e:
        status, resp, final = e.code, e, url                 # 4xx/5xx still carry a body
    raw = resp.read(max_bytes + 1)
    truncated = len(raw) > max_bytes
    body = raw[:max_bytes].decode("utf-8", "replace")
    ctype = ""
    try:
        ctype = (resp.headers.get("Content-Type") or "").split(";")[0].strip()
    except Exception:                                         # noqa: BLE001
        pass
    location = ""
    try:
        location = resp.headers.get("Location") or ""
    except Exception:                                         # noqa: BLE001
        pass
    return status, ctype, final, location, body, truncated


def _classify(ctype: str, url: str, body: str) -> str:
    c = ctype.lower()
    if "javascript" in c or url.endswith(".js"):
        return "javascript"
    if "json" in c:
        return "json"
    if "html" in c or body.lstrip()[:15].lower().startswith(("<!doctype", "<html")):
        return "html"
    if "css" in c or url.endswith(".css"):
        return "css"
    return c or "text"


def _extract(kind: str, body: str):
    endpoints, interesting, comments, links, title = set(), [], [], set(), ""
    m = _TITLE_RE.search(body)
    if m:
        title = re.sub(r"\s+", " ", m.group(1)).strip()[:160]
    for c in _COMMENT_RE.findall(body):
        c = re.sub(r"\s+", " ", c).strip()
        if c:
            comments.append(c[:200])
    for href in _ATTR_RE.findall(body):
        links.add(href[:200])
    for ep in _ENDPOINT_RE.findall(body):
        ep = ep.strip().rstrip(",;)")
        # skip obvious static assets and schema-ish noise
        if ep.lower().endswith((".css", ".png", ".jpg", ".jpeg", ".svg", ".gif", ".woff", ".woff2",
                                ".ico", ".map")):
            continue
        if ep.startswith("http") or ep.startswith("/"):
            endpoints.add(ep[:200])
    for line in body.splitlines():
        if _INTEREST_RE.search(line):
            s = line.strip()
            if s:
                interesting.append(s[:200])
    return {
        "title": title,
        "comments": comments[:15],
        "links": sorted(links)[:40],
        "endpoints": sorted(endpoints)[:60],
        "interesting": interesting[:40],
        "forms": _forms(body) if kind in ("html", "text") else [],
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Fetch an endpoint's body + extract leads (Layer 1)")
    ap.add_argument("url")
    ap.add_argument("--host-header", default=None, help='e.g. "Host: darkness.htb"')
    ap.add_argument("--max-bytes", type=int, default=6000, help="body excerpt kept for the KG")
    ap.add_argument("--read-bytes", type=int, default=600000, help="max bytes fetched for parsing")
    ap.add_argument("--timeout", type=float, default=12.0)
    ap.add_argument("--session-file", default=None,
                    help="per-host cookie jar (shared with http_request) so reads run authenticated")
    args = ap.parse_args(argv)

    jar = None
    if args.session_file:
        jar = MozillaCookieJar(args.session_file)
        if os.path.exists(args.session_file):
            try:
                jar.load(ignore_discard=True, ignore_expires=True)
            except (LoadError, OSError):
                pass                                             # a fresh/partial jar is fine

    host = _host_of(args.host_header)
    try:
        status, ctype, final, location, body, truncated = _fetch(
            args.url, host, args.timeout, max(args.read_bytes, args.max_bytes), jar)
    except Exception as e:                                    # noqa: BLE001 — report, never crash the loop
        print(json.dumps({"url": args.url, "error": str(e)}))
        print(f"content_fetch: could not fetch {args.url!r}: {e}", file=sys.stderr)
        return 0

    kind = _classify(ctype, final, body)
    doc = {
        "url": args.url,
        "final_url": final,
        "status": status,
        "content_type": ctype,
        "kind": kind,
        "length": len(body),
        "truncated": truncated,
        "location": location,
        **_extract(kind, body),
        "body_excerpt": body[: args.max_bytes],
    }
    if jar is not None:
        doc["session_cookies"] = sorted({c.name for c in jar})      # names only
        doc["session_fp"] = _session_fingerprint(jar)               # one-way fingerprint, no values
    print(json.dumps(doc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
