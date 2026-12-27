"""Export a built graph to JSON (for the dashboard) or Cypher (for Neo4j)."""
from __future__ import annotations

import json


def to_json(graph: dict) -> str:
    return json.dumps(graph, indent=2)


def _props(d: dict) -> str:
    # Cypher map literal; json.dumps gives valid literals (true/false/null/"str"/num).
    return "{" + ", ".join(f"{k}: {json.dumps(v)}" for k, v in d.items()) + "}"


def to_cypher(graph: dict) -> str:
    lines = []
    for n in graph["nodes"]:
        props = {k: v for k, v in n.items() if k not in ("id", "label")}
        lines.append(f"MERGE (n:{n['label']} {{id: {json.dumps(n['id'])}}}) SET n += {_props(props)};")
    for e in graph["edges"]:
        props = {k: v for k, v in e.items() if k not in ("source", "target", "type")}
        set_clause = f" SET r += {_props(props)}" if props else ""
        lines.append(
            f"MATCH (a {{id: {json.dumps(e['source'])}}}), (b {{id: {json.dumps(e['target'])}}}) "
            f"MERGE (a)-[r:{e['type']}]->(b){set_clause};"
        )
    return "\n".join(lines)
