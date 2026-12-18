"""knowledge_graph.py — canonical engagement state.

Everything trusts this. It is the single typed record of what the engagement
has learned: hosts, services, identities, credential *references*, access
gained, and behavioural findings — plus the relationships between them.

Two invariants, both load-bearing for the project's safety story:

  1. PARSERS ARE THE ONLY WRITERS. The discovery model decides *what* to run;
     a deterministic parser turns raw tool output into typed facts and calls
     the ``observe_*`` methods here. There is deliberately no free-form write
     path — you cannot hand this graph a sentence, only typed observations —
     so model text never becomes canonical state.
  2. NO RAW SECRETS. A credential node holds a *reference* into the credential
     vault plus metadata (username, kind, where it was seen), never the secret
     itself. The vault releases secrets only for already-approved calls; the
     KG, which the model's context is drawn from, must never carry plaintext.

Writers: parsers. Readers: planner (graph search over this state), coverage
(what is unexplored), context manager (the slice the model sees), reporting
(the deliverable). It sits on a ``GraphBackend`` (in-memory by default,
Neo4j later) so persistence can change without touching this domain logic.

Every ``observe_*`` call is idempotent and returns the count of NEW nodes +
edges it created — re-observing a known fact returns 0, which is what makes the
orchestrator's "no new facts this turn" signal meaningful.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from enum import Enum
from typing import Optional

from capis.state.graph_backend import GraphBackend, InMemoryGraphBackend
from capis.state.naming import humanize_label, slugify


class KnowledgeGraphError(ValueError):
    """Raised on a malformed observation (e.g. a plaintext secret)."""


class NodeKind(str, Enum):
    HOST = "host"
    SERVICE = "service"
    IDENTITY = "identity"
    CREDENTIAL = "credential"
    ACCESS = "access"
    FINDING = "finding"


class Rel(str, Enum):
    RUNS = "runs"                      # host -> service
    HAS_FINDING = "has_finding"        # host|service -> finding
    AUTHENTICATES_TO = "authenticates_to"  # identity -> service|host
    CREDENTIAL_FOR = "credential_for"  # credential -> identity
    GRANTS = "grants"                  # credential -> access
    ON = "on"                          # access -> host
    VIA = "via"                        # access -> identity
    REACHABLE_FROM = "reachable_from"  # host -> host (dst reachable from src)


class AccessLevel(str, Enum):
    NONE = "none"
    USER = "user"
    ADMIN = "admin"
    ROOT = "root"


# ---- read views (what queries return) -----------------------------------

@dataclass(frozen=True)
class Host:
    ip: str
    hostname: Optional[str] = None
    os: Optional[str] = None
    up: bool = True


@dataclass(frozen=True)
class Service:
    host_ip: str
    port: int
    protocol: str = "tcp"
    product: Optional[str] = None
    banner: Optional[str] = None

    @property
    def id(self) -> str:
        return _service_id(self.host_ip, self.port, self.protocol)


@dataclass(frozen=True)
class Identity:
    name: str
    realm: Optional[str] = None


@dataclass(frozen=True)
class Credential:
    ref: str                 # handle into the credential vault — NOT the secret
    identity: Optional[str] = None
    kind: Optional[str] = None
    source: Optional[str] = None


@dataclass(frozen=True)
class Access:
    host_ip: str
    level: str
    via_identity: Optional[str] = None


@dataclass(frozen=True)
class Finding:
    subject_id: str
    vuln_class: str
    detail: Optional[str] = None
    severity: Optional[str] = None
    title: Optional[str] = None        # human-readable name derived from the tool's own label


# ---- id helpers (deterministic -> idempotency) --------------------------

def _host_id(ip: str) -> str:
    return f"host:{ip}"


def _service_id(ip: str, port: int, protocol: str) -> str:
    return f"service:{ip}:{port}/{protocol}"


def _identity_id(name: str, realm: Optional[str]) -> str:
    return f"identity:{(realm or '').lower()}/{name.lower()}"


def _credential_id(ref: str) -> str:
    return f"credential:{ref}"


def _access_id(ip: str, level: str, via_identity: Optional[str]) -> str:
    return f"access:{ip}:{level}:{via_identity or '-'}"


def _finding_locator(subject_id: str) -> str:
    """Turn a finding's subject node id into a readable, port-organised locator:
    ``service:<ip>:<port>/<proto>`` -> ``<ip>:<port>`` ; ``host:<ip>`` -> ``<ip>:host``.
    So finding ids sort and group by host then port."""
    if subject_id.startswith("service:"):
        return subject_id[len("service:"):].split("/", 1)[0]      # <ip>:<port>
    if subject_id.startswith("host:"):
        return f"{subject_id[len('host:'):]}:host"
    return subject_id.replace(":", "_")


def _finding_id(subject_id: str, vuln_class: str, detail: Optional[str]) -> str:
    """Readable id: ``finding:<ip>:<port>:<slug>:<4hex>`` (host-wide: ``<ip>:host:...``). The slug
    comes from the finding class; the 4-hex suffix (of the detail) keeps distinct findings of the
    same class on the same subject unique, while identical ones collapse (idempotent)."""
    loc = _finding_locator(subject_id)
    slug = slugify(vuln_class)
    suffix = hashlib.sha1((detail or "").encode()).hexdigest()[:4]
    return f"finding:{loc}:{slug}:{suffix}"


# Field names a credential observation must never carry — a defensive guard so
# a careless parser cannot stash plaintext in the graph.
_FORBIDDEN_SECRET_FIELDS = {"secret", "password", "passwd", "hash", "ntlm",
                            "token", "key", "private_key", "plaintext"}


class KnowledgeGraph:
    """The domain API over a GraphBackend. Parser-facing writes + reader queries."""

    def __init__(self, backend: Optional[GraphBackend] = None) -> None:
        self._g: GraphBackend = backend or InMemoryGraphBackend()

    # ================= WRITES (parsers only) =========================
    # Each returns the number of new nodes+edges created (0 if all known).

    def observe_host(self, ip: str, *, hostname: Optional[str] = None,
                     os: Optional[str] = None, up: bool = True) -> int:
        created = self._g.upsert_node(_host_id(ip), NodeKind.HOST.value,
                                      {"ip": ip, "hostname": hostname, "os": os, "up": up})
        return int(created)

    def observe_service(self, ip: str, port: int, *, protocol: str = "tcp",
                        product: Optional[str] = None, banner: Optional[str] = None) -> int:
        if not (0 < port <= 65535):
            raise KnowledgeGraphError(f"port out of range: {port}")
        delta = self.observe_host(ip)                      # a service implies its host
        sid = _service_id(ip, port, protocol)
        delta += int(self._g.upsert_node(sid, NodeKind.SERVICE.value,
                                         {"host_ip": ip, "port": port, "protocol": protocol,
                                          "product": product, "banner": banner}))
        delta += int(self._g.upsert_edge(Rel.RUNS.value, _host_id(ip), sid))
        return delta

    def observe_identity(self, name: str, *, realm: Optional[str] = None) -> int:
        return int(self._g.upsert_node(_identity_id(name, realm), NodeKind.IDENTITY.value,
                                       {"name": name, "realm": realm}))

    def observe_credential(self, ref: str, *, identity: Optional[str] = None,
                           realm: Optional[str] = None, kind: Optional[str] = None,
                           source: Optional[str] = None, **extra) -> int:
        """Record a credential *reference* (a vault handle) and metadata.

        Never a secret. ``ref`` is an opaque handle the credential vault
        resolves; passing a field that looks like a plaintext secret is a
        programming error and is refused.
        """
        bad = _FORBIDDEN_SECRET_FIELDS.intersection({k.lower() for k in extra})
        if bad:
            raise KnowledgeGraphError(
                f"refusing to store raw secret material in the KG: {sorted(bad)}; "
                "store a vault reference, not the secret")
        delta = int(self._g.upsert_node(_credential_id(ref), NodeKind.CREDENTIAL.value,
                                        {"ref": ref, "kind": kind, "source": source}))
        if identity is not None:
            delta += self.observe_identity(identity, realm=realm)
            delta += int(self._g.upsert_edge(Rel.CREDENTIAL_FOR.value,
                                             _credential_id(ref),
                                             _identity_id(identity, realm)))
        return delta

    def observe_access(self, ip: str, *, level: "str | AccessLevel",
                       via_identity: Optional[str] = None,
                       realm: Optional[str] = None) -> int:
        level = level.value if isinstance(level, AccessLevel) else AccessLevel(level).value
        delta = self.observe_host(ip)
        aid = _access_id(ip, level, via_identity)
        delta += int(self._g.upsert_node(aid, NodeKind.ACCESS.value,
                                         {"host_ip": ip, "level": level,
                                          "via_identity": via_identity}))
        delta += int(self._g.upsert_edge(Rel.ON.value, aid, _host_id(ip)))
        if via_identity is not None:
            delta += self.observe_identity(via_identity, realm=realm)
            delta += int(self._g.upsert_edge(Rel.VIA.value, aid,
                                             _identity_id(via_identity, realm)))
        return delta

    def observe_finding(self, subject_id: str, *, vuln_class: str,
                        detail: Optional[str] = None, severity: Optional[str] = None,
                        title: Optional[str] = None) -> int:
        """Record a behavioural finding against a subject node (host or service).

        ``subject_id`` is a node id from this graph (``host_node_id(ip)`` or a
        Service's ``.id``). Behavioural classes only — observed weaknesses, not
        signature/CVE matching. ``title`` is a human-readable name; when omitted it is derived
        from ``vuln_class`` (presentation only — see state/naming.py).
        """
        if not self._g.has_node(subject_id):
            raise KnowledgeGraphError(f"finding subject not in graph: {subject_id!r}")
        title = title or humanize_label(vuln_class)
        fid = _finding_id(subject_id, vuln_class, detail)
        delta = int(self._g.upsert_node(fid, NodeKind.FINDING.value,
                                        {"subject_id": subject_id, "vuln_class": vuln_class,
                                         "title": title, "detail": detail, "severity": severity}))
        delta += int(self._g.upsert_edge(Rel.HAS_FINDING.value, subject_id, fid))
        return delta

    def observe_reachability(self, from_ip: str, to_ip: str) -> int:
        delta = self.observe_host(from_ip) + self.observe_host(to_ip)
        delta += int(self._g.upsert_edge(Rel.REACHABLE_FROM.value,
                                         _host_id(from_ip), _host_id(to_ip)))
        return delta

    def observe_authentication(self, identity_name: str, target_id: str, *,
                               realm: Optional[str] = None) -> int:
        """Record that an identity can authenticate to a target node — a host or
        service node id (use ``host_node_id(ip)`` or ``service_node_id(...)``).

        Creates the identity (if new) and an AUTHENTICATES_TO edge
        identity -> target. This is the writer that makes the "identities that
        authenticate to it" term in ``impact_score`` meaningful.
        """
        if not self._g.has_node(target_id):
            raise KnowledgeGraphError(f"authentication target not in graph: {target_id!r}")
        delta = self.observe_identity(identity_name, realm=realm)
        delta += int(self._g.upsert_edge(Rel.AUTHENTICATES_TO.value,
                                         _identity_id(identity_name, realm), target_id))
        return delta

    # id helpers parsers use to reference nodes (e.g. for findings)
    @staticmethod
    def host_node_id(ip: str) -> str:
        return _host_id(ip)

    @staticmethod
    def service_node_id(ip: str, port: int, protocol: str = "tcp") -> str:
        return _service_id(ip, port, protocol)

    # ================= QUERIES (planner / coverage / context / reporting) ===

    def hosts(self) -> list[Host]:
        return [Host(ip=n["attrs"]["ip"], hostname=n["attrs"].get("hostname"),
                     os=n["attrs"].get("os"), up=n["attrs"].get("up", True))
                for n in self._g.nodes(NodeKind.HOST.value)]

    def services(self, ip: Optional[str] = None) -> list[Service]:
        out = []
        for n in self._g.nodes(NodeKind.SERVICE.value):
            a = n["attrs"]
            if ip is not None and a["host_ip"] != ip:
                continue
            out.append(Service(host_ip=a["host_ip"], port=a["port"],
                               protocol=a.get("protocol", "tcp"),
                               product=a.get("product"), banner=a.get("banner")))
        return out

    def identities(self) -> list[Identity]:
        return [Identity(name=n["attrs"]["name"], realm=n["attrs"].get("realm"))
                for n in self._g.nodes(NodeKind.IDENTITY.value)]

    def credentials(self) -> list[Credential]:
        out = []
        for n in self._g.nodes(NodeKind.CREDENTIAL.value):
            a = n["attrs"]
            ident = self._g.neighbors(n["id"], Rel.CREDENTIAL_FOR.value, outgoing=True)
            out.append(Credential(ref=a["ref"], kind=a.get("kind"), source=a.get("source"),
                                   identity=ident[0] if ident else None))
        return out

    def accesses(self) -> list[Access]:
        return [Access(host_ip=n["attrs"]["host_ip"], level=n["attrs"]["level"],
                       via_identity=n["attrs"].get("via_identity"))
                for n in self._g.nodes(NodeKind.ACCESS.value)]

    def findings(self, subject_id: Optional[str] = None) -> list[Finding]:
        out = []
        for n in self._g.nodes(NodeKind.FINDING.value):
            a = n["attrs"]
            if subject_id is not None and a["subject_id"] != subject_id:
                continue
            out.append(Finding(subject_id=a["subject_id"], vuln_class=a["vuln_class"],
                               detail=a.get("detail"), severity=a.get("severity"),
                               title=a.get("title")))
        return out

    # ---- relationship / reachability queries ----
    def services_on(self, ip: str) -> list[Service]:
        return self.services(ip)

    def reachable_from(self, ip: str) -> set[str]:
        """Transitive set of host IPs reachable from ``ip`` (excludes itself)."""
        seen: set[str] = set()
        stack = [_host_id(ip)]
        while stack:
            cur = stack.pop()
            for nxt in self._g.neighbors(cur, Rel.REACHABLE_FROM.value, outgoing=True):
                if nxt not in seen:
                    seen.add(nxt)
                    stack.append(nxt)
        return {nid.split("host:", 1)[1] for nid in seen}

    def impact_score(self, ip: str) -> int:
        """Structural estimate of what access to ``ip`` unlocks.

        Deliberately NOT a learned reward: it is a count over current graph
        structure — the host's own services, the hosts reachable from it (and
        their services), and identities that authenticate to it. This is the
        number the opportunity queue weights by when it ranks footholds.
        """
        score = len(self.services(ip))
        reachable = self.reachable_from(ip)
        score += len(reachable)
        for r in reachable:
            score += len(self.services(r))
        # identities that authenticate to the host OR to any service on it
        score += len(self._g.neighbors(_host_id(ip), Rel.AUTHENTICATES_TO.value, outgoing=False))
        for s in self.services(ip):
            score += len(self._g.neighbors(s.id, Rel.AUTHENTICATES_TO.value, outgoing=False))
        return score

    # ---- coverage helpers (coverage validator reads these) ----
    def hosts_without_services(self) -> list[str]:
        """Hosts that are up but have no service recorded — unexplored surface."""
        out = []
        for h in self.hosts():
            if h.up and not self.services(h.ip):
                out.append(h.ip)
        return out

    # ================= REPORTING / ORCHESTRATOR =======================

    def snapshot(self) -> dict:
        """Compact progress view — satisfies the orchestrator's KnowledgeGraph
        seam and feeds the report header."""
        c = self._g.counts()
        return {
            "hosts": len(self._g.nodes(NodeKind.HOST.value)),
            "services": len(self._g.nodes(NodeKind.SERVICE.value)),
            "identities": len(self._g.nodes(NodeKind.IDENTITY.value)),
            "credentials": len(self._g.nodes(NodeKind.CREDENTIAL.value)),
            "accesses": len(self._g.nodes(NodeKind.ACCESS.value)),
            "findings": len(self._g.nodes(NodeKind.FINDING.value)),
            "nodes": c["nodes"],
            "edges": c["edges"],
        }

    def export(self) -> dict:
        """Full structured dump for the reporting engine."""
        return {
            "hosts": [h.__dict__ for h in self.hosts()],
            "services": [s.__dict__ for s in self.services()],
            "identities": [i.__dict__ for i in self.identities()],
            "credentials": [c.__dict__ for c in self.credentials()],
            "accesses": [a.__dict__ for a in self.accesses()],
            "findings": [f.__dict__ for f in self.findings()],
            "counts": self._g.counts(),
        }

    def export_graph(self) -> dict:
        """The ENTIRE graph as raw nodes + edges — every node (with all its attributes) and every
        relationship, regardless of kind. This is the whole knowledge graph in a form that can be
        fed to any LLM or reloaded into Neo4j, and it works on any GraphBackend (in-memory or
        Neo4j) because it only uses the backend's own ``nodes()`` / ``edges()`` readers."""
        nodes = [{"id": n["id"], "kind": n["kind"], **(n.get("attrs") or {})}
                 for n in self._g.nodes()]
        edges = []
        for e in self._g.edges():
            edge = {"rel": e.rel, "src": e.src, "dst": e.dst}
            if getattr(e, "attrs", None):
                edge["attrs"] = dict(e.attrs)
            edges.append(edge)
        return {"nodes": nodes, "edges": edges, "counts": self._g.counts()}