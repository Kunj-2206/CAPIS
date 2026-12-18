"""tools/login_probe.py — DYNAMIC login-form discovery + username enumeration.

Run as a subprocess by the ``login_fuzz`` artifact (exploit-class, approval-gated):

    python -m capis.tools.login_probe <url> --userlist <path> [--max N] [--timeout S]

There is NO saved request file per target. At runtime this helper:
  1. fetches the target (and, if the given page has no login form, a few common login paths on the
     SAME host) and auto-detects the login form with the stdlib HTML parser — form action, method,
     the username field, the password field, and any hidden/CSRF fields;
  2. calibrates a baseline by submitting a couple of random (non-existent) usernames with a
     deliberately WRONG fixed password;
  3. submits each candidate username from the wordlist with that same wrong password and reports
     the usernames whose response differs from the baseline (classic user enumeration).

It only ever submits a KNOWN-WRONG password, never a real credential, and it records no secret.
Password spraying / brute force is a separate, explicitly-approved step — not done here. Output is
JSON in ffuf's ``{"results": [...]}`` shape so the existing ``ffuf_login`` parser consumes it
unchanged. Stdlib only (urllib/html.parser) so it runs on any box without extra installs.

Scope: the caller passes a scope-verified URL; this helper keeps every request on that URL's host
(a form ``action`` pointing at another host is rewritten back to the in-scope host), so it cannot be
walked off-target.
"""
from __future__ import annotations

import argparse
import json
import random
import ssl
import string
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from http.cookiejar import CookieJar

_UA = "Mozilla/5.0 (CAPIS login_probe)"
# Common login endpoints to try when the given page itself has no login form (same host only).
_COMMON_LOGIN_PATHS = ["", "/login", "/login.php", "/admin", "/admin/login", "/signin", "/sign-in",
                       "/account/login", "/users/login", "/user/login", "/auth/login", "/wp-login.php"]
_USER_HINTS = ("user", "email", "login", "uname", "account", "name")
_TOKEN_HINTS = ("csrf", "token", "authenticity", "nonce", "verificationtoken", "__requestverification")
_WRONG_PASSWORD = "CapisWrongPw!" + "".join(random.choice(string.ascii_letters) for _ in range(6))


class _FormParser(HTMLParser):
    """Collect every <form> and its fields (name/type/value). Tolerant of unclosed forms."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms: list[dict] = []
        self._cur = None

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "form":
            if self._cur is not None:                     # a prior form never closed — flush it
                self.forms.append(self._cur)
            self._cur = {"action": a.get("action", ""),
                         "method": (a.get("method") or "").lower(), "inputs": []}
        elif tag in ("input", "button", "select", "textarea") and self._cur is not None:
            self._cur["inputs"].append({"name": a.get("name", ""),
                                        "type": (a.get("type") or "text").lower(),
                                        "value": a.get("value", "")})

    def handle_endtag(self, tag):
        if tag == "form" and self._cur is not None:
            self.forms.append(self._cur)
            self._cur = None

    def close(self):
        super().close()
        if self._cur is not None:
            self.forms.append(self._cur)
            self._cur = None


def _pick_login_form(forms):
    """Choose the form that has a named password field; infer its username field and hidden inputs."""
    for f in forms:
        pw = [i for i in f["inputs"] if i["type"] == "password" and i["name"]]
        if not pw:
            continue
        text_inputs = [i for i in f["inputs"] if i["type"] in ("text", "email", "") and i["name"]]
        user = next((i["name"] for i in text_inputs
                     if any(h in i["name"].lower() for h in _USER_HINTS)), None)
        if user is None and text_inputs:
            user = text_inputs[0]["name"]
        if user is None:
            continue
        hidden = {i["name"]: i["value"] for i in f["inputs"]
                  if i["type"] == "hidden" and i["name"]}
        return {"action": f["action"], "method": (f["method"] or "post"),
                "user_field": user, "pass_field": pw[0]["name"], "hidden": hidden}
    return None


def _opener():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE                       # HTB targets use self-signed certs
    return urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(CookieJar()),
        urllib.request.HTTPSHandler(context=ctx))


def _get(opener, url, timeout):
    req = urllib.request.Request(url, headers={"User-Agent": _UA})
    try:
        with opener.open(req, timeout=timeout) as r:
            return r.getcode(), r.read().decode("utf-8", "replace"), r.geturl()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace"), url
    except Exception:                                     # noqa: BLE001 — unreachable path, try next
        return None, "", url


def _same_host_action(action, page_url, allowed_host):
    """Resolve the form action against the page URL, then force it back onto the in-scope host so a
    cross-host action can never move the fuzzer off-target. Returns an absolute URL."""
    resolved = urllib.parse.urljoin(page_url, action or "")
    p = urllib.parse.urlparse(resolved)
    base = urllib.parse.urlparse(allowed_host)
    # keep scheme+host+port from the in-scope target; keep path/query from the action
    return urllib.parse.urlunparse((base.scheme, base.netloc, p.path or "/", "", p.query, ""))


def _post(opener, action_url, form, username, timeout):
    data = {form["user_field"]: username, form["pass_field"]: _WRONG_PASSWORD}
    data.update(form.get("hidden") or {})
    body = urllib.parse.urlencode(data).encode()
    req = urllib.request.Request(action_url, data=body, headers={
        "User-Agent": _UA, "Content-Type": "application/x-www-form-urlencoded"})
    try:
        with opener.open(req, timeout=timeout) as r:
            return r.getcode(), len(r.read())
    except urllib.error.HTTPError as e:
        return e.code, len(e.read())
    except Exception:                                     # noqa: BLE001
        return None, None


def _has_token(form):
    return any(any(h in n.lower() for h in _TOKEN_HINTS) for n in (form.get("hidden") or {}))


def _discover(opener, url, timeout):
    """Find a login form at the URL, else at common login paths on the same host. Returns
    (form, page_url) or (None, None)."""
    base = urllib.parse.urlparse(url)
    root = urllib.parse.urlunparse((base.scheme, base.netloc, "", "", "", ""))
    tried = []
    # the given URL first (it may already be the login page), then common paths on the same host
    candidates = [url] + [root + p for p in _COMMON_LOGIN_PATHS if root + p != url]
    for cand in candidates:
        if cand in tried:
            continue
        tried.append(cand)
        code, html, page_url = _get(opener, cand, timeout)
        if not html:
            continue
        parser = _FormParser()
        try:
            parser.feed(html)
            parser.close()
        except Exception:                                 # noqa: BLE001 — malformed HTML
            continue
        form = _pick_login_form(parser.forms)
        if form:
            return form, page_url
    return None, None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Dynamic login-form discovery + username enumeration")
    ap.add_argument("url", help="scope-verified target URL (http://host:port[/path])")
    ap.add_argument("--userlist", required=True, help="path to a username wordlist")
    ap.add_argument("--max", type=int, default=1500, help="max usernames to try")
    ap.add_argument("--timeout", type=float, default=8.0, help="per-request timeout (s)")
    ap.add_argument("--deadline", type=float, default=300.0, help="overall wall-clock cap (s)")
    args = ap.parse_args(argv)

    opener = _opener()
    form, page_url = _discover(opener, args.url, args.timeout)
    if not form:
        print(json.dumps({"form": None, "results": []}))
        print("login_probe: no login form found on the target (no <form> with a password field).",
              file=sys.stderr)
        return 0

    action_url = _same_host_action(form["action"], page_url, args.url)
    form_out = {**form, "login_url": action_url, "page_url": page_url}

    try:
        with open(args.userlist, "r", encoding="utf-8", errors="replace") as fh:
            users, seen = [], set()
            for ln in fh:
                u = ln.strip()
                if u and u not in seen:
                    seen.add(u)
                    users.append(u)
    except OSError as e:
        print(json.dumps({"form": form_out, "results": [], "error": f"userlist: {e}"}))
        return 0
    users = users[: max(1, args.max)]

    token = _has_token(form)
    deadline = time.monotonic() + args.deadline

    def refreshed_form():
        if not token:
            return form, action_url
        f2, pg2 = _discover(opener, page_url or args.url, args.timeout)  # refresh CSRF+cookie
        if f2:
            return f2, _same_host_action(f2["action"], pg2, args.url)
        return form, action_url

    # calibrate: two random non-existent usernames -> baseline response
    cal = []
    for _ in range(2):
        f, au = refreshed_form()
        cal.append(_post(opener, au, f, "nope_" + "".join(random.choice(string.ascii_lowercase)
                                                           for _ in range(10)), args.timeout))
    baseline = cal[0] if (cal[0] == cal[1] and cal[0][0] is not None) else None

    results = []
    for u in users:
        if time.monotonic() > deadline:
            break
        f, au = refreshed_form()
        status, length = _post(opener, au, f, u, args.timeout)
        if status is None:
            continue
        if baseline is not None and (status, length) == baseline:
            continue                                      # same as a known-invalid username
        results.append({"input": {"FUZZ": u}, "status": status, "length": length})

    print(json.dumps({"form": form_out, "baseline": baseline, "results": results}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
