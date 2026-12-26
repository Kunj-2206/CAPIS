"""tools/http_action.py — Layer 3: the governed generic HTTP primitive (the agent's hands).

Run as a standalone stdlib script by the ``http_request`` tool (EXPLOIT-class, approval-gated):

    python http_action.py <url> --method POST --host-header "Host: <name>"
        [--body-file <f>] [--headers-file <f>] [--session-file <f>] [--max-bytes N] [--timeout S]

This sends ONE HTTP request that the intelligence module composed (method / path / headers / body)
to the **scope-verified** URL. Containment is structural: the executor fixes `<url>` to the in-scope
host and passes the in-scope hostname in `--host-header`; THIS script forces that Host and ignores
any host the model put in its headers/body, and it does NOT follow redirects (a 30x Location is
reported, not chased), so a composed request can never walk off the authorized target. Cookies are
persisted to `--session-file`, so a sequence of calls builds a real session (login → cookie → authed
request → …) — the stateful loop. The output records response content + which cookies were set (names
only, never values); secrets never enter the KG. Stdlib only (urllib), so it runs anywhere.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import ssl
import sys
import urllib.error
import urllib.request
from http.cookiejar import MozillaCookieJar

_UA = "Mozilla/5.0 (CAPIS http_action)"
_METHODS = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}

# A fixed (non-random) salt so the SAME cookie value yields the SAME short fingerprint across calls:
# that lets the engine OBSERVE session continuity (did the PHPSESSID I'm sending now match the one
# that was authenticated earlier?) without ever storing the secret. The value is one-way hashed and
# truncated — a session id has far too much entropy to recover from an 8-hex prefix — so this keeps
# the "secrets never enter the KG" rule while making a silent session swap/drop detectable.
_FP_SALT = b"capis-session-fp-v1"


def _session_fingerprint(jar) -> dict:
    """Map each cookie NAME -> an 8-hex one-way fingerprint of its value (never the value)."""
    out: dict = {}
    try:
        for c in jar:
            if c.name and c.value:
                out[c.name] = hashlib.sha256(
                    _FP_SALT + c.value.encode("utf-8", "replace")).hexdigest()[:8]
    except Exception:                                   # noqa: BLE001 — never break the request
        pass
    return out


def _host_of(host_header):
    if not host_header:
        return None
    m = re.match(r"(?i)^\s*Host:\s*(.+)$", host_header.strip())
    return (m.group(1) if m else host_header).split(":")[0].strip() or None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):      # a 30x could leave scope — report, don't follow
        return None


def _read_file(path):
    if not path:
        return None
    try:
        with open(path, "rb") as fh:
            return fh.read()
    except OSError:
        return None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Governed single HTTP request (Layer 3)")
    ap.add_argument("url")
    ap.add_argument("--method", default="GET")
    ap.add_argument("--host-header", default=None)
    ap.add_argument("--body-file", default=None)
    ap.add_argument("--headers-file", default=None)
    ap.add_argument("--session-file", default=None)
    ap.add_argument("--max-bytes", type=int, default=8000)
    ap.add_argument("--timeout", type=float, default=15.0)
    args = ap.parse_args(argv)

    method = args.method.strip().upper()
    if method not in _METHODS:
        print(json.dumps({"url": args.url, "error": f"method {method!r} not allowed"}))
        return 0
    host = _host_of(args.host_header)

    headers = {"User-Agent": _UA}
    if host:
        headers["Host"] = host
    hb = _read_file(args.headers_file)
    if hb:
        try:
            for k, v in (json.loads(hb.decode("utf-8", "replace")) or {}).items():
                if str(k).lower() != "host":           # Host is scope-fixed; never model-overridden
                    headers[str(k)] = str(v)
        except (ValueError, AttributeError):
            pass
    body = _read_file(args.body_file) or None

    # ERGONOMICS + ECHO. If the model composed a body but set no Content-Type, infer one so the
    # server can actually parse the fields — a JSON (or form) body sent with no Content-Type is a
    # common reason an API replies "fill in all fields". Respect any Content-Type the model DID set.
    # Also compute an echo of WHAT WE SENT (method, content-type, field names) so the parser can
    # show it back and the model can self-correct a rejected request.
    have_ct = any(k.lower() == "content-type" for k in headers)
    body_fields: list = []
    body_kind = None
    if body:
        text = body.decode("utf-8", "replace").strip()
        if text[:1] in ("{", "["):
            body_kind = "json"
            if not have_ct:
                headers["Content-Type"] = "application/json"
            try:
                obj = json.loads(text)
                if isinstance(obj, dict):
                    body_fields = [str(k) for k in obj.keys()]
            except ValueError:
                pass
        elif re.fullmatch(r"[^=&\s]+=[^&]*(?:&[^=&\s]+=[^&]*)*", text):
            body_kind = "form"
            if not have_ct:
                headers["Content-Type"] = "application/x-www-form-urlencoded"
            body_fields = [p.split("=", 1)[0] for p in text.split("&")]
        else:
            body_kind = "raw"
    sent_ct = next((v for k, v in headers.items() if k.lower() == "content-type"), "")

    jar = MozillaCookieJar(args.session_file) if args.session_file else MozillaCookieJar()
    if args.session_file:
        try:
            jar.load(ignore_discard=True, ignore_expires=True)
        except (OSError, ValueError):
            pass                                        # no prior session yet
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    opener = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(jar), _NoRedirect(),
        urllib.request.HTTPSHandler(context=ctx))

    req = urllib.request.Request(args.url, data=body, headers=headers, method=method)
    try:
        r = opener.open(req, timeout=args.timeout)
        status, resp = r.getcode(), r
    except urllib.error.HTTPError as e:
        status, resp = e.code, e
    except Exception as e:                              # noqa: BLE001 — report, never crash the loop
        print(json.dumps({"url": args.url, "method": method, "error": str(e)}))
        print(f"http_action: request failed: {e}", file=sys.stderr)
        return 0

    raw = resp.read(args.max_bytes + 1)
    truncated = len(raw) > args.max_bytes
    out_headers, ctype, location, set_cookie_names = {}, "", "", []
    try:
        for k, v in resp.headers.items():
            out_headers[k] = v
            if k.lower() == "content-type":
                ctype = v.split(";")[0].strip()
            elif k.lower() == "location":
                location = v
            elif k.lower() == "set-cookie":
                nm = v.split("=", 1)[0].strip()
                if nm:
                    set_cookie_names.append(nm)          # NAME only — never the value
    except Exception:                                    # noqa: BLE001
        pass
    if args.session_file:
        try:
            jar.save(ignore_discard=True, ignore_expires=True)
        except OSError:
            pass

    print(json.dumps({
        "url": args.url, "method": method, "status": status,
        "content_type": ctype, "length": len(raw), "truncated": truncated,
        "location": location, "set_cookie": sorted(set(set_cookie_names)),
        "session_cookies": sorted({c.name for c in jar}),   # names only
        "session_fp": _session_fingerprint(jar),            # name -> one-way fingerprint (no values)
        "body_excerpt": raw[: args.max_bytes].decode("utf-8", "replace"),
        # echo of the request WE sent, so the model can see what it submitted (and why a server
        # might have rejected it) and correct the next call. No secret values — field NAMES only.
        "sent": {"method": method, "content_type": sent_ct, "body_kind": body_kind,
                 "body_fields": body_fields[:30], "body_bytes": len(body) if body else 0},
    }))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
