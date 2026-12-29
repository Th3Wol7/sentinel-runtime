"""Publish a verified bundle to a dedicated Neo4j database."""
import argparse
import json
import os
from pathlib import Path

from . import replay


def publish(tx, key, graph):
    # Serialize concurrent writers of the same bundle.
    tx.run("MERGE (r:SentinelReport {digest:$key}) SET r.size=$size", key=key, size=len(graph["nodes"])).consume()
    result = tx.run("""
        UNWIND $nodes AS n
        MERGE (v:SentinelNode {report:$key,id:n.id})
        SET v += n
        RETURN count(v) AS total
    """, key=key, nodes=graph["nodes"]).single()
    if result["total"] != len(graph["nodes"]):
        raise ValueError("Graph node count mismatch")
    result = tx.run("""
        UNWIND $edges AS e
        MATCH (a:SentinelNode {report:$key,id:e.source}), (b:SentinelNode {report:$key,id:e.target})
        MERGE (a)-[r:SENTINEL_LINK {position:e.position}]->(b)
        SET r += e
        RETURN count(r) AS total
    """, key=key, edges=[dict(edge, position=i) for i, edge in enumerate(graph["edges"])]).single()
    if result["total"] != len(graph["edges"]):
        raise ValueError("Graph relationship count mismatch")


def main():
    import neo4j

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    args = parser.parse_args()
    root = args.bundle
    report = json.loads((root / "report.json").read_bytes())
    if report["metadata"]["engine_version"] != "2.4":
        parser.error("Expected a runtime graph")
    key = replay.verify(report, (root / "capture.json").read_bytes(),
                        feed=json.loads((root / "feed.json").read_bytes()) if (root / "feed.json").exists() else None,
                        build=(root / "build.cdx.json").read_bytes() if (root / "build.cdx.json").exists() else None,
                        allow_partial=True)
    with neo4j.GraphDatabase.driver(os.environ["SENTINEL_GRAPH_URI"],
                                    auth=(os.environ["SENTINEL_GRAPH_USER"], os.environ["SENTINEL_GRAPH_PASSWORD"])) as driver:
        with driver.session(database=os.environ.get("SENTINEL_GRAPH_DATABASE", "neo4j")) as session:
            session.execute_write(publish, key, report["graph"])
    print(key)


if __name__ == "__main__":
    main()
