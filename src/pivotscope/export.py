"""Exporters: JSON, CSV (findings + entities), GraphML (Gephi / yEd / Maltego import)."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path
from xml.sax.saxutils import escape

from pivotscope.models import Investigation


def to_json(inv: Investigation) -> str:
    return json.dumps(inv.to_dict(), indent=2, ensure_ascii=False, default=str)


def to_csv(inv: Investigation) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["kind", "type_or_module", "entity", "value_or_title", "severity", "detail", "sources"])
    for e in inv.entities.values():
        w.writerow(["entity", e.type, e.id, e.value, "", json.dumps(e.data, ensure_ascii=False, default=str), ";".join(e.sources)])
    for f in inv.findings:
        w.writerow(["finding", f.module, f.entity, f.title, f.severity, f.detail, ""])
    for ed in inv.edges:
        w.writerow(["edge", ed.module, ed.source, ed.target, "", ed.relation, (f"score={ed.score}; " + "; ".join(ed.evidence)) if ed.evidence else ""])
    return buf.getvalue()


def to_graphml(inv: Investigation) -> str:
    out = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<graphml xmlns="http://graphml.graphdrawing.org/xmlns">',
        '<key id="type" for="node" attr.name="type" attr.type="string"/>',
        '<key id="label" for="node" attr.name="label" attr.type="string"/>',
        '<key id="relation" for="edge" attr.name="relation" attr.type="string"/>',
        '<key id="score" for="edge" attr.name="score" attr.type="double"/>',
        '<key id="evidence" for="edge" attr.name="evidence" attr.type="string"/>',
        '<graph id="pivotscope" edgedefault="directed">',
    ]
    for e in inv.entities.values():
        out.append(f'<node id="{escape(e.id, {chr(34): "&quot;"})}"><data key="type">{escape(e.type)}</data><data key="label">{escape(e.value)}</data></node>')
    for i, ed in enumerate(inv.edges):
        out.append(
            f'<edge id="e{i}" source="{escape(ed.source, {chr(34): "&quot;"})}" target="{escape(ed.target, {chr(34): "&quot;"})}"><data key="relation">{escape(ed.relation)}</data><data key="score">{ed.score}</data><data key="evidence">{escape("; ".join(ed.evidence))}</data></edge>'
        )
    out += ["</graph>", "</graphml>"]
    return "\n".join(out)


def write(inv: Investigation, path: str | Path) -> Path:
    from pivotscope.report import render_html

    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    ext = p.suffix.lower()
    content = {".json": to_json, ".csv": to_csv, ".graphml": to_graphml, ".html": render_html, ".htm": render_html}.get(ext)
    if not content:
        raise ValueError(f"unsupported output format '{ext}' (use .html, .json, .csv or .graphml)")
    p.write_text(content(inv), encoding="utf-8")
    return p
