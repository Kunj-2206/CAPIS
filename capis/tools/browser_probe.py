"""tools/browser_probe.py — Layer 4: the governed BROWSER primitive (render + interact).

Run as a standalone script by the ``browser_fetch`` (read) and ``browser_action`` (interact) tools:

    python browser_probe.py --mode read --url http://<host>[:port]/<path> --resolve <verified-ip>
    python browser_probe.py --mode act  --url http://<host>[:port]/<path> --resolve <verified-ip> \
        --actions-file <json> --storage-file <state.json>

WHY THIS LAYER: Layers 1/3 (http_fetch/http_request) speak raw HTTP. Some apps only exist after a
real browser runs their JavaScript (client-rendered SPAs, client-side crypto, multi-step UI flows,
forms wired up by JS). This primitive drives a real headless browser so the intelligence module can
READ the rendered DOM and ACT through the actual UI — without any hardcoded, box-specific flow.

GENERAL & GOVERNED, like every other layer:
  * The MODEL decides when to use it and what to do; this script only performs it. In ``act`` mode
    the model supplies a list of STRUCTURED steps (fill/click/submit/select/press/wait/goto) — never
    arbitrary JavaScript. The browser is driven through a fixed, allowlisted verb set, so this is a
    governed primitive, not a code-execution hole.
  * SCOPE IS PINNED AT THE DNS LAYER. The engagement's verified IP is passed as --resolve, and the
    browser is launched with Chromium's host-resolver rule MAPping the target hostname to THAT IP.
    So navigating to the hostname (which lets a name-based vhost serve its real content) can only
    ever connect to the authorized IP — no DNS rebinding. A request router also ABORTS every request
    whose host is not the target host, so third-party/CDN loads, an off-host redirect, or a ``goto``
    to another host cannot leave scope.
  * Secrets never leave: only cookie NAMES are recorded, never their values.

Output is a single JSON document (read by ``browser_content_json`` / ``browser_action_json``). It
NEVER crashes the decision loop: a missing Playwright install, a navigation error, or a failed step
is reported in the JSON, not raised. Playwright is an optional dependency; the tool is hidden by the
preflight on any host where it (and a browser) is not installed.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import urllib.parse

# the structured UI verbs the model may compose — a FIXED allowlist, never arbitrary JS/code
_ALLOWED_OPS = {"goto", "fill", "click", "submit", "select", "press", "wait", "check", "uncheck"}
# paths/URLs referenced in the rendered DOM — leads the model should pursue next
_ENDPOINT_RE = re.compile(r"""(?:https?://[^\s"'`<>()]+)|(?:/[A-Za-z0-9_\-./]{2,}(?:\?[^\s"'`<>()]*)?)""")

# fixed, OUR-OWN extraction script (not model-supplied) run in the page to pull its structure
_EXTRACT_JS = r"""() => {
  const forms = [...document.querySelectorAll('form')].map(f => ({
    action: f.getAttribute('action') || '',
    method: (f.getAttribute('method') || 'GET').toUpperCase(),
    fields: [...f.querySelectorAll('input,select,textarea,button')].map(i => ({
      name: i.getAttribute('name') || i.id || '',
      type: (i.getAttribute('type') || i.tagName || '').toLowerCase()
    })).filter(x => x.name)
  }));
  const links = [...document.querySelectorAll('a[href]')].map(a => a.getAttribute('href'));
  const body = document.body ? document.body.innerText : '';
  return {title: document.title || '', text: body, forms, links};
}"""


def _fail(msg: str) -> int:
    print(json.dumps({"error": msg}))
    return 0


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _endpoints(text: str, links, observed):
    out, seen = [], set()
    for src in (list(links or []), list(_ENDPOINT_RE.findall(text or "")), list(observed or [])):
        for ep in src:
            ep = str(ep).strip().rstrip(",;)")
            if not (ep.startswith("/") or ep.startswith("http")):
                continue
            if ep.lower().endswith((".css", ".png", ".jpg", ".jpeg", ".svg", ".gif", ".ico",
                                    ".map", ".woff", ".woff2")):
                continue
            if ep in seen:
                continue
            seen.add(ep)
            out.append(ep[:200])
            if len(out) >= 80:
                return out
    return out


def _normalise_selector(step: dict) -> str:
    sel = step.get("selector") or step.get("name") or ""
    sel = str(sel)
    if sel and not sel.startswith(("#", ".", "[", "/", "text=", "css=", "xpath=")) and "=" not in sel:
        return f"[name=\"{sel}\"]"          # a bare field name -> a name selector
    return sel


def _run(mode, url, resolve_ip, actions, storage_file, max_bytes, timeout, step_timeout=None):
    from playwright.sync_api import sync_playwright   # imported here so a missing install is caught

    # Per-UI-step timeout: a wrong selector then fails fast instead of blocking the whole act at the
    # (larger) page-navigation timeout. Defaults to a short slice of the nav timeout when unset.
    step_timeout = float(step_timeout) if step_timeout else min(timeout, 8.0)

    allowed_host = urllib.parse.urlsplit(url).hostname
    observed: list[str] = []
    out = {"mode": mode, "url": url, "requests": observed}

    # Pin the hostname to the engagement's verified IP at the DNS layer (no rebinding). Only add the
    # rule for a hostname target; a bare-IP target needs no mapping.
    launch_args = ["--no-sandbox"]
    if resolve_ip and allowed_host and not _is_ip(allowed_host):
        launch_args.append(f"--host-resolver-rules=MAP {allowed_host} {resolve_ip},EXCLUDE localhost")

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True, args=launch_args)
        ctx_kw = {"ignore_https_errors": True}
        if mode == "act" and storage_file and os.path.exists(storage_file) \
                and os.path.getsize(storage_file) > 0:
            try:
                context = browser.new_context(storage_state=storage_file, **ctx_kw)
            except Exception:                                 # noqa: BLE001 — fresh context is fine
                context = browser.new_context(**ctx_kw)
        else:
            context = browser.new_context(**ctx_kw)

        # SCOPE ROUTER: allow only requests to the target host (which the resolver pins to the
        # verified IP); abort everything else so the browser can't leave scope.
        def _route(route):
            try:
                h = urllib.parse.urlsplit(route.request.url).hostname
            except Exception:                                 # noqa: BLE001
                h = None
            if h and allowed_host and h != allowed_host:
                return route.abort()
            return route.continue_()

        context.route("**/*", _route)
        page = context.new_page()
        page.on("request", lambda r: observed.append(r.url) if len(observed) < 200 else None)

        try:
            resp = page.goto(url, wait_until="domcontentloaded", timeout=timeout * 1000)
            out["status"] = resp.status if resp else None
        except Exception as e:                                # noqa: BLE001 — report, don't crash
            out["nav_error"] = str(e)[:300]

        if mode == "act":
            step_log = []
            for step in (actions or []):
                if not isinstance(step, dict):
                    continue
                op = str(step.get("op") or "").lower()
                sel = _normalise_selector(step)
                val = step.get("value")
                rec = {"op": op, "selector": step.get("selector") or step.get("name") or "", "ok": True}
                try:
                    # GUARD: don't attempt an element verb against a field the page doesn't have
                    # (e.g. filling 'username' on a login form that only has email/password). A quick
                    # existence check skips it cleanly instead of burning the whole step timeout, and
                    # a later submit still proceeds with the fields that ARE present.
                    if op in ("fill", "click", "check", "uncheck", "select", "press") and sel:
                        try:
                            if page.locator(sel).count() == 0:
                                rec.update(ok=False, skipped=True,
                                           error="no such field/element on the page")
                                step_log.append(rec)
                                continue
                        except Exception:                     # noqa: BLE001 — fall through to the op
                            pass
                    if op not in _ALLOWED_OPS:
                        rec.update(ok=False, error=f"op {op!r} not allowed")
                    elif op == "goto":
                        dest = str(step.get("value") or step.get("url") or "")
                        parts = urllib.parse.urlsplit(url)
                        if dest.startswith("/"):
                            dest = f"{parts.scheme}://{parts.netloc}{dest}"
                        if urllib.parse.urlsplit(dest).hostname != allowed_host:
                            rec.update(ok=False, error="goto blocked: off-scope host")
                        else:
                            page.goto(dest, wait_until="domcontentloaded", timeout=timeout * 1000)
                    elif op == "fill":
                        page.fill(sel, "" if val is None else str(val), timeout=step_timeout * 1000)
                    elif op == "click":
                        page.click(sel, timeout=step_timeout * 1000)
                    elif op == "check":
                        page.check(sel, timeout=step_timeout * 1000)
                    elif op == "uncheck":
                        page.uncheck(sel, timeout=step_timeout * 1000)
                    elif op == "select":
                        page.select_option(sel, str(val), timeout=step_timeout * 1000)
                    elif op == "press":
                        page.press(sel, str(val or "Enter"), timeout=step_timeout * 1000)
                    elif op == "submit":
                        # Robust form submit — no need to guess the button selector. Prefer a real
                        # submit control (so a JS submit handler fires), else requestSubmit()/submit()
                        # the form the given selector belongs to (or the first/only form on the page).
                        btn = page.locator(
                            "button[type=submit], input[type=submit], input[type=image], "
                            "form button:not([type=button]):not([type=reset])").first
                        if btn.count() > 0:
                            btn.click(timeout=step_timeout * 1000)
                        else:
                            page.locator(sel or "form").first.evaluate(
                                "el => { const f = el.tagName==='FORM' ? el : el.closest('form'); "
                                "if (f) { f.requestSubmit ? f.requestSubmit() : f.submit(); } }")
                    elif op == "wait":
                        page.wait_for_timeout(min(int(val or 1000), 15000))
                    try:
                        page.wait_for_load_state("networkidle", timeout=3000)
                    except Exception:                         # noqa: BLE001
                        pass
                except Exception as e:                        # noqa: BLE001 — a bad step is recorded, not fatal
                    rec.update(ok=False, error=str(e)[:200])
                step_log.append(rec)
            out["steps"] = step_log

        # extract the (possibly post-interaction) rendered page
        try:
            page.wait_for_load_state("networkidle", timeout=3000)
        except Exception:                                     # noqa: BLE001
            pass
        out["final_url"] = page.url
        try:
            data = page.evaluate(_EXTRACT_JS)
        except Exception as e:                                # noqa: BLE001
            data = {"title": "", "text": "", "forms": [], "links": []}
            out["extract_error"] = str(e)[:200]
        text = (data.get("text") or "")
        out["title"] = (data.get("title") or "")[:200]
        out["forms"] = data.get("forms") or []
        out["text_excerpt"] = text[:max_bytes]
        out["endpoints"] = _endpoints(text, data.get("links"), observed)
        try:                                                  # cookie NAMES only — values never leave
            out["cookies"] = sorted({c.get("name") for c in context.cookies() if c.get("name")})
        except Exception:                                     # noqa: BLE001
            out["cookies"] = []
        if mode == "act" and storage_file:
            try:
                context.storage_state(path=storage_file)      # persist for the next browser_action
            except Exception:                                 # noqa: BLE001
                pass
        out["requests"] = observed[:60]
        browser.close()
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Governed browser primitive (Layer 4)")
    ap.add_argument("--mode", choices=["read", "act"], default="read")
    ap.add_argument("--url", required=True)
    ap.add_argument("--resolve", default=None, help="verified IP to pin the URL hostname to (DNS map)")
    ap.add_argument("--actions-file", default=None, help="JSON list of structured steps (act mode)")
    ap.add_argument("--storage-file", default=None, help="browser storage-state file (stateful act)")
    ap.add_argument("--max-bytes", type=int, default=8000)
    ap.add_argument("--timeout", type=float, default=20.0, help="page-navigation timeout (s)")
    ap.add_argument("--step-timeout", type=float, default=None,
                    help="per-UI-step timeout (s) for fill/click/etc.; a bad selector fails fast")
    args = ap.parse_args(argv)

    try:
        import playwright  # noqa: F401
    except Exception as e:  # noqa: BLE001 — optional dependency; report cleanly, never crash
        return _fail(f"playwright not available ({e}); install it on the executor host: "
                     f"'pip install playwright' then 'playwright install chromium'")

    actions = []
    if args.actions_file:
        try:
            with open(args.actions_file, "r", encoding="utf-8") as fh:
                raw = fh.read().strip()
            actions = json.loads(raw) if raw else []
            if isinstance(actions, dict):
                actions = [actions]
            if not isinstance(actions, list):
                return _fail("actions must be a JSON list of step objects")
        except (OSError, ValueError) as e:
            return _fail(f"cannot read actions file: {e}")

    try:
        doc = _run(args.mode, args.url, args.resolve, actions, args.storage_file,
                   max(256, args.max_bytes), args.timeout, args.step_timeout)
    except Exception as e:                                    # noqa: BLE001 — never crash the loop
        return _fail(f"browser run failed: {type(e).__name__}: {e}")
    print(json.dumps(doc, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
