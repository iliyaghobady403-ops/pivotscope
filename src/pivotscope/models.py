"""Core data model: entities, edges and findings collected during an investigation."""

from __future__ import annotations

import time
from dataclasses import asdict, dataclass, field
from typing import Any

SEVERITIES = ("info", "low", "medium", "high")


def entity_id(etype: str, value: str) -> str:
    return f"{etype}:{value.strip().lower()}"


@dataclass
class Entity:
    id: str
    type: str
    value: str
    data: dict[str, Any] = field(default_factory=dict)
    sources: list[str] = field(default_factory=list)
    depth: int = 0


@dataclass
class Edge:
    source: str
    target: str
    relation: str
    module: str = ""
    score: float = 0.0  # 0..1, strength of the evidence for this link (set by correlation)
    evidence: list[str] = field(default_factory=list)


@dataclass
class Finding:
    module: str
    entity: str
    title: str
    severity: str = "info"
    detail: str = ""
    data: dict[str, Any] = field(default_factory=dict)


@dataclass
class Investigation:
    """A container that every module writes into; it is also the report model."""

    seeds: list[str] = field(default_factory=list)
    entities: dict[str, Entity] = field(default_factory=dict)
    edges: list[Edge] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    results: dict[str, dict[str, Any]] = field(default_factory=dict)
    errors: list[dict[str, str]] = field(default_factory=list)
    started: float = field(default_factory=time.time)
    finished: float | None = None

    # -- mutation helpers -------------------------------------------------
    def add_entity(self, etype: str, value: str, *, source: str = "", depth: int = 0, **data: Any) -> str:
        eid = entity_id(etype, value)
        ent = self.entities.get(eid)
        if ent is None:
            ent = Entity(id=eid, type=etype, value=value.strip(), depth=depth)
            self.entities[eid] = ent
        else:
            ent.depth = min(ent.depth, depth)
        for k, v in data.items():
            if v not in (None, "", [], {}):
                ent.data[k] = v
        if source and source not in ent.sources:
            ent.sources.append(source)
        return eid

    def link(self, source: str, target: str, relation: str, module: str = "") -> None:
        if source == target:
            return
        for e in self.edges:
            if e.source == source and e.target == target and e.relation == relation:
                return
        self.edges.append(Edge(source, target, relation, module))

    def add_finding(self, module: str, entity: str, title: str, severity: str = "info", detail: str = "", **data: Any) -> None:
        if severity not in SEVERITIES:
            severity = "info"
        self.findings.append(Finding(module, entity, title, severity, detail, data))

    def add_result(self, module: str, key: str, payload: Any) -> None:
        self.results.setdefault(module, {})[key] = payload

    def add_error(self, module: str, target: str, message: str) -> None:
        self.errors.append({"module": module, "target": target, "error": message[:500]})

    # -- serialisation -----------------------------------------------------
    def to_dict(self) -> dict[str, Any]:
        from pivotscope import __creator__, __creator_url__, __version__

        return {
            "tool": {"name": "PivotScope", "version": __version__, "creator": __creator__, "creator_url": __creator_url__},
            "seeds": self.seeds,
            "started": self.started,
            "finished": self.finished,
            "entities": [asdict(e) for e in self.entities.values()],
            "edges": [asdict(e) for e in self.edges],
            "findings": [asdict(f) for f in self.findings],
            "results": self.results,
            "errors": self.errors,
            "stats": self.stats(),
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Investigation:
        inv = cls(seeds=list(d.get("seeds", [])), started=d.get("started", time.time()), finished=d.get("finished"))
        for e in d.get("entities", []):
            inv.entities[e["id"]] = Entity(**e)
        inv.edges = [Edge(**e) for e in d.get("edges", [])]
        inv.findings = [Finding(**f) for f in d.get("findings", [])]
        inv.results = d.get("results", {})
        inv.errors = d.get("errors", [])
        return inv

    def stats(self) -> dict[str, Any]:
        by_type: dict[str, int] = {}
        for e in self.entities.values():
            by_type[e.type] = by_type.get(e.type, 0) + 1
        by_sev: dict[str, int] = {}
        for f in self.findings:
            by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
        dur = (self.finished or time.time()) - self.started
        return {
            "entities": len(self.entities),
            "edges": len(self.edges),
            "findings": len(self.findings),
            "entity_types": by_type,
            "severities": by_sev,
            "errors": len(self.errors),
            "duration_s": round(dur, 2),
        }
