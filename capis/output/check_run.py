"""Read an existing run directory offline. Emit aggregate diagnostics only."""
import argparse
import hashlib
import json
import re
from pathlib import Path
from xml.etree import ElementTree

from capis.control.audit_log import _hash
from capis.output.evidence import quality
from capis.state.graph_export import to_markdown, to_cypher


def _lines(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8-sig").splitlines() if line.strip()]


def _chain(events):
    previous = "0" * 64
    for index, e in enumerate(events):
        core = {k: v for k, v in e.items() if k not in {"prev_hash", "hash"}}
        if (e.get("seq") != index or e.get("prev_hash") != previous
                or e.get("hash") != _hash(previous, core)):
            return False
        previous = e["hash"]
    return bool(events)


def _valid_document(suffix, body):
    """Check document syntax only. No extraction, imports, or external entities."""
    try:
        if suffix == ".json":
            try:
                json.loads(body)
            except json.JSONDecodeError:
                for line in body.splitlines():
                    if line.strip():
                        json.loads(line)
        elif suffix == ".xml":
            if b"<!ENTITY" in body.upper():
                return False
            ElementTree.fromstring(body)
    except (ValueError, ElementTree.ParseError, LookupError, RecursionError):
        return False
    return True


def check_run(directory):
    base = Path(directory)
    raw = base / "raw"
    if raw.is_symlink() or any((base / name).is_symlink() for name in (
            "events.jsonl", "graph.json", "graph.md", "graph.cypher", "raw/manifest.jsonl")):
        raise ValueError("symlinked evidence")
    events = _lines(base / "events.jsonl")
    rows = _lines(raw / "manifest.jsonl")
    graph = json.loads((base / "graph.json").read_text(encoding="utf-8-sig"))
    data = {kind+"s": [n for n in graph["nodes"] if n["kind"] == kind]
            for kind in ("host", "service", "finding")}
    last = events[-1] if events else {}
    match = re.search(r"(\d+) opportunit", last.get("detail", ""))
    pending = last.get("pending", int(match[1]) if match else None)
    outcome = last.get("outcome") or ("exploration_done" if last.get("phase") == "done" else "unknown")
    intact = _chain(events)
    summary = quality(data, events, outcome=outcome, pending=pending, integrity=intact)
    results = [e for e in events if e["event"] == "execution_result"]
    gaps = summary["gaps"]
    if last.get("kind") != "stop" or not events or events[0].get("kind") != "start":
        gaps.append("incomplete_audit")
    if len(results) != len(rows):
        gaps.append("manifest_count_mismatch")
    ids = {node["id"] for node in graph["nodes"]}
    if (len(ids) != len(graph["nodes"])
            or graph["counts"]["nodes"] != len(ids)
            or graph["counts"]["edges"] != len(graph["edges"])
            or any(edge["src"] not in ids or edge["dst"] not in ids for edge in graph["edges"])
            or any(f["subject_id"] not in ids for f in data["findings"])):
        gaps.append("inconsistent_graph")
    missing, empty, invalid, malformed = [], [], [], []
    seen = set()
    for i, row in enumerate(rows, 1):
        name = row["file"]
        if (i <= len(results) and "port" in results[i-1]
                and row.get("port") != results[i-1]["port"]):
            invalid.append(i)
            continue
        if (not re.fullmatch(r"[\w.-]+", name) or name in {".", ".."} or name in seen
                or row["seq"] != i or i > len(results)
                or any(row.get(k) != results[i-1].get(k) for k in ("target", "tool_id", "status"))):
            invalid.append(i)
            continue
        seen.add(name)
        path = raw / name
        if path.is_symlink():
            invalid.append(i)
            continue
        if row.get("bytes") == 0:
            empty.append(i)
        if not path.is_file():
            missing.append(i)
            continue
        # Older Windows captures counted bytes before text-mode CRLF conversion.
        body = path.read_bytes()
        if row["status"] == "ok" and body and not _valid_document(path.suffix, body):
            malformed.append(i)
        if "sha256" in row:
            if (hashlib.sha256(body).hexdigest() != row["sha256"]
                    or len(body) != row["bytes"]):
                invalid.append(i)
        elif row["bytes"] not in {len(body), len(body.replace(b"\r\n", b"\n"))}:
            invalid.append(i)
    if malformed:
        gaps.append("malformed_documents")
    if missing or empty or invalid:
        gaps.append("capture_gaps")
    export_checks = {}
    for name, render in (("graph.md", to_markdown), ("graph.cypher", to_cypher)):
        path = base / name
        if path.exists():
            export_checks[name] = path.read_text(encoding="utf-8-sig") == render(graph)
            if not export_checks[name]:
                gaps.append("export_mismatch")
        else:
            export_checks[name] = None
            gaps.append("missing_export")
    if (summary["ingestion"] and
            sum(summary["ingestion"].values()) != summary["successful"]):
        gaps.append("ingestion_count_mismatch")
    if gaps and summary["status"] == "completed":
        summary["status"] = "completed_with_gaps"
    deltas = [int(m[1]) for e in events if e.get("kind") == "executed"
              if (m := re.search(r"status=ok \+facts=(\d+)", e.get("detail", "")))]
    summary.update(audit_events=len(events), chain_consistent=intact,
                   manifest_entries=len(rows), missing=missing, empty=empty, invalid=invalid,
                   malformed=malformed,
                   hashed_files=sum(bool(r.get("sha256")) for r in rows),
                   exports_match=export_checks, unresolved_reviews=pending,
                   successful_without_new_facts=deltas.count(0))
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    try:
        summary = check_run(args.directory)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        parser.error(f"Unreadable or malformed run ({type(error).__name__})")
    print(json.dumps(summary, indent=2))
    return 0 if summary["status"] == "completed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
