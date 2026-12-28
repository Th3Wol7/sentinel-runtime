from sentinel_graph import build, export

ROWS = [
    {"distribution": "pyyaml", "version": "5.3", "cve": "CVE-2020-14343", "loaded": True,
     "functions": ["yaml.load"], "reachable": True, "evidence": ["app:<module>", "yaml.load"], "risk": 100.0},
    {"distribution": "jinja2", "version": "3.0.0", "cve": "CVE-2024-22195", "loaded": True,
     "functions": ["jinja2.Template"], "reachable": False, "evidence": None, "risk": 40.0},
]


def test_graph_has_core_nodes_and_edges():
    g = build.build_graph(ROWS, app="svc")
    ids = {n["id"] for n in g["nodes"]}
    assert {"app:svc", "pkg:pyyaml", "cve:CVE-2020-14343", "fn:yaml.load"} <= ids
    types = {(e["source"], e["target"], e["type"]) for e in g["edges"]}
    assert ("app:svc", "pkg:pyyaml", "DEPENDS_ON") in types
    assert ("pkg:pyyaml", "cve:CVE-2020-14343", "HAS_VULNERABILITY") in types


def test_reaches_edge_only_for_reachable_vuln():
    g = build.build_graph(ROWS, app="svc")
    reaches = {(e["source"], e["target"]) for e in g["edges"] if e["type"] == "REACHES"}
    assert ("app:svc", "fn:yaml.load") in reaches  # reachable
    assert ("app:svc", "fn:jinja2.Template") not in reaches  # not reachable -> no exploit path


def test_events_build_process_tree_and_network():
    events = [
        {"kind": "process_created", "subject": "20:bash", "detail": "ppid=10"},
        {"kind": "network_connection", "subject": "20:bash", "detail": "tcp 203.0.113.9:443"},
        {"kind": "privilege_escalation", "subject": "20:bash", "detail": "euid 1000 -> 0"},
    ]
    g = build.build_graph(ROWS, app="svc", events=events)
    types = {(e["source"], e["target"], e["type"]) for e in g["edges"]}
    assert ("proc:10", "proc:20", "PARENT_OF") in types          # process tree
    assert any(e["type"] == "CONNECTS_TO" for e in g["edges"])    # network graph
    assert ("proc:20", "app:svc", "ESCALATED_ON") in types
    labels = {n["label"] for n in g["nodes"]}
    assert {"Process", "Connection"} <= labels


def test_context_adds_process_port_cloud():
    g = build.build_graph(ROWS, context={"process": "gunicorn", "ports": [443], "cloud_instance": "i-abc"})
    labels = {n["label"] for n in g["nodes"]}
    assert {"Process", "Port", "CloudInstance"} <= labels


def test_context_adds_container_graph():
    g = build.build_graph(
        ROWS, context={"process": "gunicorn", "container": "c0ffee", "pod": "web-7", "cloud_instance": "i-abc"}
    )
    labels = {n["label"] for n in g["nodes"]}
    assert "Container" in labels
    types = {(e["source"], e["target"], e["type"]) for e in g["edges"]}
    assert ("proc:gunicorn", "container:c0ffee", "RUNS_IN") in types
    assert ("container:c0ffee", "cloud:i-abc", "HOSTED_ON") in types  # container nests on the instance


def test_cypher_export_is_mergeable():
    g = build.build_graph(ROWS, app="svc")
    cy = export.to_cypher(g)
    assert "MERGE (n:Application {id: \"app:svc\"})" in cy
    assert "MERGE (a)-[r:REACHES]->(b)" in cy
    assert cy.count(";") == len(g["nodes"]) + len(g["edges"])  # one statement each


def test_only_supported_function_gets_an_edge():
    row = dict(ROWS[0], functions=["yaml.load", "yaml.full_load"], finding_id="record-1")
    edges = build.build_graph([row])["edges"]
    assert all(e["evidence_source"] and "confidence" in e and "observed" in e for e in edges)
    paths = [e for e in edges if e["type"] == "REACHES"]
    assert len(paths) == 1 and paths[0]["target"] == "fn:yaml.load" and not paths[0]["observed"]
    assert build.build_graph([dict(row, executed=True)])["edges"][-2]["observed"]
