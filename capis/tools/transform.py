"""tools/transform.py — Layer 2: a GENERAL, model-selected data transform / decoder.

Run as a standalone stdlib script by the ``transform`` tool:

    python transform.py --op auto --data-file <path> [--max-bytes N]

This is a GENERAL-PURPOSE capability, NOT a box-specific decoder. The intelligence module
decides WHEN to use it and on WHAT (a random-looking string it read from a page, a token, a
digest, a person's name); this tool only performs the transform it is asked for — or, with
``--op auto``, tries a battery of common encodings and RANKS the candidates by how meaningful
each decode looks. Nothing here is tied to any particular target, challenge, or attack path:
the same tool turns ROT13 into plaintext on one machine and base64+gzip into JSON on the next,
because the model — not this script — chooses what to feed it and what to do with the result.

Operations (all general, model-selected):
  auto          try base64 / base64url / base32 / ascii85 / hex / url / html / gzip / zlib and
                ROT rotations (and common two-stage wrappings like base64->gzip), rank candidates
  base64        decode one specific encoding      (also: base64url, base32, ascii85, hex, url, html)
  rot-all       try all 25 ROT-N rotations, return the best-scoring one plus the full table
  rot13         the classic single rotation
  gzip / zlib   decompress (accepts raw, or base64/hex-wrapped, bytes)
  jwt           decode a JWT's header + payload as JSON (NO signature verification)
  hashid        identify the LIKELY hash algorithm(s) of a digest (identification only; no cracking)
  permute-name  generate common username permutations from a name (pure string formatting)

Output is a single JSON document read by the ``transform_json`` parser. Stdlib only (base64,
binascii, gzip, zlib, html, urllib, re), so it runs anywhere with no installs. It never crashes
the decision loop: any failure for a given op is reported as a skipped candidate, not an exception.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import gzip
import html as _html
import json
import re
import string
import sys
import urllib.parse
import zlib

# ----------------------------------------------------------------------------- scoring

_PRINTABLE = set(string.printable)
_WORD_RE = re.compile(r"[A-Za-z]{3,}")
# general "this decode carries signal" markers — not tied to any one target; just the kinds of
# content a decode is interesting for (URLs/paths, api surface, auth/flow words, flags).
_SIGNAL_RE = re.compile(
    r"(?i)(?:https?://|/[A-Za-z0-9]|\bapi\b|invite|token|secret|flag|password|user|login|"
    r"register|request|generate|method|post|get|json|href|<[a-z!/])")


# relative English monogram frequencies — used to pick the RIGHT Caesar rotation (the classic way
# to break ROT-N): the correct rotation maximises average letter-frequency weight, so this cuts
# through the generic scorer's tie (every rotation keeps the same punctuation/slashes).
_ENG = {"e": 12.7, "t": 9.1, "a": 8.2, "o": 7.5, "i": 7.0, "n": 6.7, "s": 6.3, "h": 6.1,
        "r": 6.0, "d": 4.3, "l": 4.0, "c": 2.8, "u": 2.8, "m": 2.4, "w": 2.4, "f": 2.2,
        "g": 2.0, "y": 2.0, "p": 1.9, "b": 1.5, "v": 1.0, "k": 0.8, "j": 0.15, "x": 0.15,
        "q": 0.10, "z": 0.07}


def _english_score(text: str) -> float:
    """Average English letter-frequency weight of a string. English plaintext scores high (~6+);
    a wrong Caesar rotation scrambles letters and scores low. Used ONLY to choose the rotation."""
    letters = [c.lower() for c in text if c.isalpha()]
    if not letters:
        return 0.0
    return sum(_ENG.get(c, 0.0) for c in letters) / len(letters)


def _printable_ratio(s: str) -> float:
    if not s:
        return 0.0
    return sum(1 for c in s if c in _PRINTABLE) / len(s)


def _score(text: str) -> float:
    """How 'meaningful' a decode looks, in [0, ~1.7]. Rewards printable/readable text and the
    general content signals above; penalises control-character soup. Used only to RANK candidates
    for --op auto; it is a heuristic hint, never a verdict."""
    if not text:
        return 0.0
    pr = _printable_ratio(text)
    score = pr
    letters = sum(len(w) for w in _WORD_RE.findall(text))
    if letters:
        score += min(0.4, letters / len(text))          # lots of real letters => readable
    if _SIGNAL_RE.search(text):
        score += 0.3
    ctrl = sum(1 for c in text if ord(c) < 9 or 13 < ord(c) < 32)
    score -= min(0.6, ctrl / len(text))
    return round(score, 4)


def _as_text(raw: bytes) -> str:
    return raw.decode("utf-8", "replace")


# ----------------------------------------------------------------------------- decoders
# Each returns bytes or raises. They are intentionally strict (validate=True etc.) so that for
# --op auto a random blob does not "successfully" decode into garbage and crowd the ranking.

def _d_base64(s: str) -> bytes:
    t = re.sub(r"\s+", "", s)
    return base64.b64decode(t + "=" * ((4 - len(t) % 4) % 4), validate=True)


def _d_base64url(s: str) -> bytes:
    t = re.sub(r"\s+", "", s)
    return base64.urlsafe_b64decode(t + "=" * ((4 - len(t) % 4) % 4))


def _d_base32(s: str) -> bytes:
    t = re.sub(r"\s+", "", s).upper()
    return base64.b32decode(t + "=" * ((8 - len(t) % 8) % 8))


def _d_ascii85(s: str) -> bytes:
    return base64.a85decode(re.sub(r"\s+", "", s))


def _d_hex(s: str) -> bytes:
    t = re.sub(r"(?i)\s+|^0x", "", s)
    return bytes.fromhex(t)


def _d_url(s: str) -> bytes:
    if "%" not in s and "+" not in s:
        raise ValueError("no percent/plus escapes")
    return urllib.parse.unquote_to_bytes(s.replace("+", " "))


def _d_html(s: str) -> bytes:
    if "&" not in s:
        raise ValueError("no HTML entities")
    out = _html.unescape(s)
    if out == s:
        raise ValueError("no HTML entities decoded")
    return out.encode("utf-8", "replace")


def _d_gzip(data: bytes) -> bytes:
    return gzip.decompress(data)


def _d_zlib(data: bytes) -> bytes:
    return zlib.decompress(data)


# single-encoding decoders that operate on the TEXT input and return bytes
_TEXT_DECODERS = {
    "base64": _d_base64,
    "base64url": _d_base64url,
    "base32": _d_base32,
    "ascii85": _d_ascii85,
    "hex": _d_hex,
    "url": _d_url,
    "html": _d_html,
}


# ----------------------------------------------------------------------------- ROT-N

def _rot(s: str, n: int) -> str:
    out = []
    for c in s:
        if "a" <= c <= "z":
            out.append(chr((ord(c) - 97 + n) % 26 + 97))
        elif "A" <= c <= "Z":
            out.append(chr((ord(c) - 65 + n) % 26 + 65))
        else:
            out.append(c)
    return "".join(out)


# ----------------------------------------------------------------------------- JWT

def _jwt(s: str) -> dict:
    parts = s.strip().split(".")
    if len(parts) < 2:
        raise ValueError("not a JWT (need at least header.payload)")

    def seg(b: str):
        raw = base64.urlsafe_b64decode(b + "=" * ((4 - len(b) % 4) % 4))
        try:
            return json.loads(raw)
        except ValueError:
            return _as_text(raw)

    doc = {"header": seg(parts[0]), "payload": seg(parts[1])}
    doc["signature_present"] = len(parts) >= 3 and bool(parts[2])
    doc["signature_verified"] = False                 # we NEVER verify — identification only
    return doc


# ----------------------------------------------------------------------------- hash id
# Identification only — by length + alphabet, or a known crypt/prefix format. No cracking, no
# lookups. Candidates are LABELLED UNCERTAIN on purpose (same length == several possibilities).

_HEX_LEN_HASHES = {
    32: ["MD5", "NTLM", "MD4", "LM (half)"],
    40: ["SHA-1", "RIPEMD-160"],
    56: ["SHA-224", "SHA3-224"],
    64: ["SHA-256", "SHA3-256", "BLAKE2s-256"],
    96: ["SHA-384", "SHA3-384"],
    128: ["SHA-512", "SHA3-512", "BLAKE2b-512"],
}
_PREFIX_HASHES = [
    (re.compile(r"^\$2[aby]\$\d\d\$"), "bcrypt"),
    (re.compile(r"^\$1\$"), "md5crypt"),
    (re.compile(r"^\$5\$"), "sha256crypt"),
    (re.compile(r"^\$6\$"), "sha512crypt"),
    (re.compile(r"^\$argon2[id]{0,2}\$"), "argon2"),
    (re.compile(r"^\$y\$"), "yescrypt"),
    (re.compile(r"^\$pbkdf2"), "PBKDF2"),
    (re.compile(r"^{SSHA}"), "SSHA (LDAP)"),
    (re.compile(r"^[0-9a-f]{32}:[0-9a-zA-Z]+$", re.I), "MD5 with salt (hash:salt)"),
    (re.compile(r"^[0-9a-f]{16}$", re.I), "MySQL<4.1 / crc / half-digest"),
]


def _hashid(s: str) -> dict:
    t = s.strip()
    candidates: list[str] = []
    for pat, label in _PREFIX_HASHES:
        if pat.search(t):
            candidates.append(label)
    if re.fullmatch(r"[0-9a-fA-F]+", t) and len(t) in _HEX_LEN_HASHES:
        candidates.extend(_HEX_LEN_HASHES[len(t)])
    # NTLM-style uppercase hex is common; note it when 32 hex.
    return {
        "input": t[:120],
        "length": len(t),
        "candidates": candidates or ["unknown — not a recognised hash shape"],
        "note": "identification only (by length/format); not cracked, not verified",
    }


# ----------------------------------------------------------------------------- name permute
# Pure string formatting: turn "Adam Keith" (optionally "Adam Keith@domain") into the common
# username shapes an org might use. These are GUESSES to try, never confirmed accounts.

def _permute_name(s: str) -> dict:
    raw = s.strip()
    domain = ""
    if "@" in raw:
        raw, domain = raw.rsplit("@", 1)
        domain = domain.strip()
    toks = [re.sub(r"[^A-Za-z0-9]", "", t) for t in re.split(r"[\s,._-]+", raw) if t.strip()]
    toks = [t.lower() for t in toks if t]
    out: list[str] = []
    if toks:
        first = toks[0]
        last = toks[-1]
        fi, li = first[0], last[0]
        forms = [first, last, f"{first}.{last}", f"{first}{last}", f"{fi}.{last}", f"{fi}{last}",
                 f"{first}.{li}", f"{first}{li}", f"{last}.{first}", f"{last}{first}",
                 f"{last}.{fi}", f"{last}{fi}", f"{first}_{last}", f"{fi}_{last}",
                 f"{first}-{last}", f"{li}{first}"]
        if len(toks) >= 3:                               # middle name/initial variants
            mid = toks[1]
            forms += [f"{fi}{mid[0]}{last}", f"{first}.{mid}.{last}", f"{fi}{li}"]
        seen: set[str] = set()
        for f in forms:
            f = f.strip(".-_")
            if f and f not in seen:
                seen.add(f)
                out.append(f)
    if domain:
        out = [f"{u}@{domain}" for u in out]
    return {"input": s.strip(), "domain": domain, "permutations": out[:40],
            "note": "candidate usernames (string permutations) — UNCONFIRMED; feed to a username "
                    "test, do not treat as known accounts"}


# ----------------------------------------------------------------------------- auto / dispatch

def _candidate(op: str, raw: bytes, note: str = "") -> dict:
    text = _as_text(raw)
    return {"op": op, "output": text, "bytes_len": len(raw), "score": _score(text), "note": note}


def _auto(s: str) -> list[dict]:
    """Try the general battery and return ranked candidates (best first). Each single-encoding
    result is also fed to gzip/zlib (the common base64->gzip wrapping) and surfaced if it helps."""
    cands: list[dict] = []
    for name, fn in _TEXT_DECODERS.items():
        try:
            raw = fn(s)
        except (ValueError, binascii.Error, Exception):   # noqa: BLE001 — a failed op is just skipped
            continue
        if not raw:
            continue
        cands.append(_candidate(name, raw))
        for z, zname in ((_d_gzip, "gzip"), (_d_zlib, "zlib")):
            try:
                cands.append(_candidate(f"{name}+{zname}", z(raw), "two-stage"))
            except Exception:                              # noqa: BLE001
                pass
    # raw gzip/zlib on the input bytes (rare but cheap)
    for z, zname in ((_d_gzip, "gzip"), (_d_zlib, "zlib")):
        try:
            cands.append(_candidate(zname, z(s.encode("latin1", "ignore")), "raw"))
        except Exception:                                  # noqa: BLE001
            pass
    # best ROT rotation (only if the input has letters to rotate). The rotation is chosen by
    # ENGLISH letter-frequency (the correct Caesar break), then scored for cross-decoder ranking
    # with the generic _score like any other candidate.
    if re.search(r"[A-Za-z]", s):
        best_n = max(range(1, 26), key=lambda n: _english_score(_rot(s, n)))
        best = _rot(s, best_n)
        cands.append({"op": f"rot{best_n}", "output": best[:100000], "bytes_len": len(s),
                      "score": _score(best), "note": f"best of 25 ROT-N rotations (ROT{best_n})"})
    # JWT if it has the shape
    if re.fullmatch(r"[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]*", s.strip()):
        try:
            doc = _jwt(s)
            txt = json.dumps(doc)
            cands.append({"op": "jwt", "output": txt, "bytes_len": len(txt),
                          "score": _score(txt) + 0.3, "note": "decoded JWT header+payload (unverified)"})
        except Exception:                                  # noqa: BLE001
            pass
    # keep only candidates that look meaningful, de-dup identical outputs, rank by score
    seen: set[str] = set()
    ranked: list[dict] = []
    for c in sorted(cands, key=lambda c: c["score"], reverse=True):
        key = c["output"][:200]
        if c["score"] < 0.75:                              # below this it's almost surely garbage
            continue
        if key in seen:
            continue
        seen.add(key)
        ranked.append(c)
    return ranked


def transform(op: str, data: str) -> dict:
    """Dispatch one operation. Returns a JSON-able dict; never raises (errors are reported)."""
    op = (op or "auto").lower().strip()
    try:
        if op == "auto":
            results = _auto(data)
            return {"op": "auto", "input_len": len(data), "results": results,
                    "best": (results[0] if results else None)}
        if op in ("rot-all", "rotall", "rot"):
            table = [{"op": f"rot{n}", "output": _rot(data, n), "score": _score(_rot(data, n)),
                      "english": round(_english_score(_rot(data, n)), 3)} for n in range(1, 26)]
            # rank by English-likeness (the correct Caesar break), not the generic signal scorer
            table.sort(key=lambda c: c["english"], reverse=True)
            return {"op": "rot-all", "input_len": len(data), "results": table,
                    "best": table[0] if table else None}
        if op == "rot13":
            out = _rot(data, 13)
            r = {"op": "rot13", "output": out, "score": _score(out)}
            return {"op": "rot13", "input_len": len(data), "results": [r], "best": r}
        if op in _TEXT_DECODERS:
            c = _candidate(op, _TEXT_DECODERS[op](data))
            return {"op": op, "input_len": len(data), "results": [c], "best": c}
        if op in ("gzip", "zlib"):
            fn = _d_gzip if op == "gzip" else _d_zlib
            # accept raw, base64-wrapped, or hex-wrapped compressed input
            for pre, prelabel in ((lambda x: x.encode("latin1", "ignore"), "raw"),
                                  (_d_base64, "base64"), (_d_hex, "hex")):
                try:
                    c = _candidate(op, fn(pre(data)), f"{prelabel}-wrapped" if prelabel != "raw" else "raw")
                    return {"op": op, "input_len": len(data), "results": [c], "best": c}
                except Exception:                          # noqa: BLE001
                    continue
            return {"op": op, "input_len": len(data), "error": f"could not {op}-decompress the input"}
        if op == "jwt":
            doc = _jwt(data)
            txt = json.dumps(doc)
            r = {"op": "jwt", "output": txt, "decoded": doc, "score": _score(txt)}
            return {"op": "jwt", "input_len": len(data), "results": [r], "best": r}
        if op in ("hashid", "hash-id", "hash"):
            return {"op": "hashid", "input_len": len(data), "hashid": _hashid(data)}
        if op in ("permute-name", "permute", "names"):
            return {"op": "permute-name", "input_len": len(data), "names": _permute_name(data)}
        return {"op": op, "error": f"unknown op {op!r}"}
    except Exception as e:                                 # noqa: BLE001 — report, never crash the loop
        return {"op": op, "input_len": len(data), "error": f"{type(e).__name__}: {e}"}


def _cap(doc: dict, max_bytes: int) -> dict:
    """Bound every 'output' string so a huge decode can't flood the KG/context."""
    def clip(o):
        if isinstance(o, dict):
            for k, v in list(o.items()):
                if k == "output" and isinstance(v, str) and len(v) > max_bytes:
                    o[k] = v[:max_bytes]
                    o["output_truncated"] = True
                else:
                    clip(v)
        elif isinstance(o, list):
            for v in o:
                clip(v)
    clip(doc)
    return doc


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="General data transform / decoder (Layer 2)")
    ap.add_argument("--op", default="auto", help="auto|base64|base64url|base32|ascii85|hex|url|html|"
                                                 "rot-all|rot13|gzip|zlib|jwt|hashid|permute-name")
    ap.add_argument("--data", default=None, help="the value to transform (prefer --data-file)")
    ap.add_argument("--data-file", default=None, help="read the value to transform from this file")
    ap.add_argument("--max-bytes", type=int, default=4000, help="cap on each decoded output string")
    args = ap.parse_args(argv)

    data = args.data
    if args.data_file:
        try:
            with open(args.data_file, "r", encoding="utf-8", errors="replace") as fh:
                data = fh.read()
        except OSError as e:
            print(json.dumps({"op": args.op, "error": f"cannot read data file: {e}"}))
            return 0
    if data is None or data == "":
        print(json.dumps({"op": args.op, "error": "no data supplied (use --data or --data-file)"}))
        return 0

    doc = _cap(transform(args.op, data), max(256, args.max_bytes))
    print(json.dumps(doc, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
