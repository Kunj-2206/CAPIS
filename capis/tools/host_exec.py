"""tools/host_exec.py — Layer 5: the governed command primitive on a GAINED FOOTHOLD.

Run as a standalone stdlib script by the ``host_exec`` tool (EXPLOIT-class, approval-gated):

    python host_exec.py --channel ssh  --command-file <f> --ssh-host <ip> --ssh-user <u>
                        --cred-file <f> [--ssh-port 22] [--timeout S]
    python host_exec.py --channel web  --command-file <f> --inject-url <url> --inject-method POST
                        --inject-template-file <f> [--host-header "Host: <name>"] [--session-file <f>]

This is the post-foothold analogue of http_action: http_request acts over HTTP against a service;
host_exec runs ONE command the MODEL composed on a foothold the engagement has already gained, and
returns its stdout/stderr/exit. Two interchangeable channels, the model's choice:

  * ``ssh``  — authenticate to the SCOPE-FIXED host and run the command. Credential material is read
               from --cred-file (first line), NEVER the command line, and is a password (paramiko or
               sshpass) or a private-key path (ssh -i). Tries, in order, paramiko -> sshpass -> key;
               if none is available it says so plainly (per the project's "don't assume tools" rule).
  * ``web``  — run the command through a command-injection point the model already found: the model
               supplies the request template with a ``__CMD__`` marker; this substitutes the command
               and sends the request (reusing the per-host session so an authed injection point works).

Containment: the ssh host is fixed by the executor to the scope-verified target; the web URL is the
scope-verified URL. The COMMAND itself is composed by the model (CAPIS ships no payloads). Secrets
never touch the argv and are never printed back. Stdlib only, with optional paramiko.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import ssl
import subprocess
import sys
import urllib.error
import urllib.request
from http.cookiejar import MozillaCookieJar

_CMD_MARKER = "__CMD__"
_MAX_OUT = 12000


def _read(path, default=""):
    if not path:
        return default
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return default


def _clip(s: str, n: int = _MAX_OUT) -> tuple:
    s = s or ""
    return (s[:n], len(s) > n)


# ---------------------------------------------------------------- ssh channel
def _run_ssh(command: str, *, host: str, port: int, user: str, cred: str, timeout: float) -> dict:
    """Run ``command`` on host over SSH. ``cred`` is a password OR a path to a private key.
    Mechanism preference: paramiko (in-process, no secret on argv) -> sshpass (secret via env) ->
    key file (ssh -i). The command is the MODEL's; it is passed as a single remote arg."""
    cred = (cred or "").strip()
    is_key = bool(cred) and os.path.exists(cred)

    # 1) paramiko — cleanest: password/key stays in memory, never on the process table.
    try:
        import paramiko                                     # type: ignore
    except Exception:                                       # noqa: BLE001
        paramiko = None
    if paramiko is not None:
        try:
            cli = paramiko.SSHClient()
            cli.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            kwargs = dict(hostname=host, port=port, username=user, timeout=timeout,
                          allow_agent=False, look_for_keys=False, banner_timeout=timeout)
            if is_key:
                cli.connect(key_filename=cred, **kwargs)
            else:
                cli.connect(password=cred, **kwargs)
            _in, _out, _err = cli.exec_command(command, timeout=timeout)
            out = _out.read().decode("utf-8", "replace")
            err = _err.read().decode("utf-8", "replace")
            code = _out.channel.recv_exit_status()
            cli.close()
            return {"mechanism": "paramiko", "exit": code, "stdout": out, "stderr": err}
        except Exception as e:                              # noqa: BLE001 — fall through / report
            return {"mechanism": "paramiko", "error": f"ssh failed: {e}"}

    base = ["ssh", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
            "-o", "BatchMode=no", "-o", f"ConnectTimeout={int(timeout)}", "-p", str(port)]
    # 2) key file — no password needed.
    if is_key:
        argv = base + ["-i", cred, f"{user}@{host}", "--", command]
        return _run_subprocess(argv, timeout, mechanism="ssh-key")
    # 3) sshpass — password supplied via env (NOT argv), so it never shows on the process table.
    if shutil.which("sshpass"):
        argv = ["sshpass", "-e"] + base + [f"{user}@{host}", "--", command]
        env = dict(os.environ, SSHPASS=cred)
        return _run_subprocess(argv, timeout, mechanism="sshpass", env=env)
    return {"error": "no SSH mechanism available: install paramiko or sshpass, or supply a key path "
                     "in the credential. (Password auth over the system ssh client needs one of these.)"}


def _run_subprocess(argv, timeout, *, mechanism, env=None) -> dict:
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                           env=env, check=False)                      # shell=False: argv is fixed
        return {"mechanism": mechanism, "exit": p.returncode,
                "stdout": p.stdout or "", "stderr": p.stderr or ""}
    except subprocess.TimeoutExpired:
        return {"mechanism": mechanism, "error": f"ssh timed out after {timeout}s"}
    except Exception as e:                                  # noqa: BLE001
        return {"mechanism": mechanism, "error": f"ssh exec failed: {e}"}


# ---------------------------------------------------------------- web channel
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def _run_web(command: str, *, url: str, method: str, template: str, host_header: str,
             session_file: str, timeout: float) -> dict:
    """Run ``command`` through a command-injection point: substitute it into the model's request
    template (``__CMD__``) and send the request, reusing the per-host session. The response body is
    the command's observable output."""
    if _CMD_MARKER not in (template or ""):
        return {"error": f"the injection template must contain the {_CMD_MARKER} marker where the "
                         "command is placed"}
    body = template.replace(_CMD_MARKER, command).encode("utf-8", "replace")
    headers = {"User-Agent": "Mozilla/5.0 (CAPIS host_exec)"}
    if host_header:
        h = host_header.split(":", 1)[1].strip() if ":" in host_header else host_header.strip()
        if h:
            headers["Host"] = h
    if template.lstrip()[:1] in ("{", "["):
        headers.setdefault("Content-Type", "application/json")
    else:
        headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
    jar = MozillaCookieJar(session_file) if session_file else MozillaCookieJar()
    if session_file:
        try:
            jar.load(ignore_discard=True, ignore_expires=True)
        except (OSError, ValueError):
            pass
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    opener = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(jar), _NoRedirect(),
        urllib.request.HTTPSHandler(context=ctx))
    req = urllib.request.Request(url, data=body, headers=headers, method=method.upper())
    try:
        r = opener.open(req, timeout=timeout)
        status, raw = r.getcode(), r.read(_MAX_OUT + 1)
    except urllib.error.HTTPError as e:
        status, raw = e.code, e.read(_MAX_OUT + 1)
    except Exception as e:                                  # noqa: BLE001
        return {"error": f"web channel request failed: {e}"}
    text = raw.decode("utf-8", "replace")
    return {"mechanism": "web-injection", "http_status": status, "stdout": text, "stderr": "",
            "exit": 0 if 200 <= status < 400 else status}


# ---------------------------------------------------------------- public runner
def run_command(channel: str, command: str, opts: dict) -> dict:
    """Run one model-composed command over the chosen foothold channel. Returns a dict with
    stdout/stderr/exit (or an 'error'). The command is never authored here — only transported."""
    if not command.strip():
        return {"error": "empty command"}
    timeout = float(opts.get("timeout") or 30.0)
    if channel == "ssh":
        host = (opts.get("ssh_host") or "").strip()
        user = (opts.get("ssh_user") or "").strip()
        if not host or not user:
            return {"error": "ssh channel needs ssh_host and ssh_user"}
        return _run_ssh(command, host=host, port=int(opts.get("ssh_port") or 22), user=user,
                        cred=opts.get("cred") or "", timeout=timeout)
    if channel == "web":
        url = (opts.get("inject_url") or "").strip()
        if not url:
            return {"error": "web channel needs inject_url"}
        return _run_web(command, url=url, method=opts.get("inject_method") or "POST",
                        template=opts.get("inject_template") or "", host_header=opts.get("host_header") or "",
                        session_file=opts.get("session_file") or "", timeout=timeout)
    return {"error": f"unknown channel {channel!r} (expected 'ssh' or 'web')"}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Governed command on a gained foothold (Layer 5)")
    ap.add_argument("--channel", required=True, choices=["ssh", "web"])
    ap.add_argument("--command-file", required=True)
    ap.add_argument("--ssh-host", default=None)
    ap.add_argument("--ssh-port", type=int, default=22)
    ap.add_argument("--ssh-user", default=None)
    ap.add_argument("--cred-file", default=None)            # first line: password OR private-key path
    ap.add_argument("--inject-url", default=None)
    ap.add_argument("--inject-method", default="POST")
    ap.add_argument("--inject-template-file", default=None)
    ap.add_argument("--host-header", default=None)
    ap.add_argument("--session-file", default=None)
    ap.add_argument("--timeout", type=float, default=30.0)
    args = ap.parse_args(argv)

    command = _read(args.command_file).strip()
    opts = {
        "ssh_host": args.ssh_host, "ssh_port": args.ssh_port, "ssh_user": args.ssh_user,
        # first line of the cred file, or "" when the file is empty — the web channel needs no
        # credential, so the executor writes an EMPTY cred file for it; never index a blank list.
        "cred": (_read(args.cred_file).splitlines() or [""])[0] if args.cred_file else "",
        "inject_url": args.inject_url, "inject_method": args.inject_method,
        "inject_template": _read(args.inject_template_file), "host_header": args.host_header,
        "session_file": args.session_file, "timeout": args.timeout,
    }
    res = run_command(args.channel, command, opts)
    out, out_trunc = _clip(res.get("stdout", ""))
    err, _ = _clip(res.get("stderr", ""), 2000)
    print(json.dumps({
        "channel": args.channel,
        "command_preview": command[:200],                   # the command (not a secret); creds are never echoed
        "mechanism": res.get("mechanism"),
        "status": "error" if res.get("error") else "ok",
        "error": res.get("error"),
        "exit": res.get("exit"),
        "http_status": res.get("http_status"),
        "stdout": out,
        "stdout_truncated": out_trunc,
        "stderr": err,
    }))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
