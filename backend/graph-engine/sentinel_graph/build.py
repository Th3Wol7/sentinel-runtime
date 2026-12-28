"""Build a runtime attack graph from orchestrator findings.

Spec chain: Application -> Dependency -> Loaded Module -> Vulnerable Function
-> Exploit Path -> Affected Process -> Open Port -> Cloud Instance.

We build the part grounded in data the pipeline actually produces today:

    (Application) -DEPENDS_ON-> (Package) -HAS_VULNERABILITY-> (CVE)
                                                       -IN_FUNCTION-> (Function)
    (Application) -REACHES {risk}-> (Function)     # only when reachable

REACHES links an observed call or a static path. Exploitability remains unknown. Process / port / cloud nodes are added when that host
context is supplied (`context=`), otherwise omitted rather than faked.
"""
from __future__ import annotations


_PROCESS_EVENTS = {"process_created", "process_terminated", "privilege_escalation", "file_opened", "user_login"}


def build_graph(
    rows: list[dict], app: str = "application", context: dict | None = None, events: list[dict] | None = None
) -> dict:
    nodes: dict[str, dict] = {}
    edges: list[dict] = []
    seen_edges: set[tuple] = set()

    def node(nid: str, label: str, **props) -> str:
        nodes.setdefault(nid, {"id": nid, "label": label, **props})
        return nid

    reference = "supplied context"
    observed = False

    def edge(src: str, dst: str, etype: str, **props) -> None:
        key = (src, dst, etype, reference)
        if key not in seen_edges:
            seen_edges.add(key)
            edges.append({"source": src, "target": dst, "type": etype, "observed": observed,
                          "confidence": 90 if observed else 50, "evidence_source": reference, **props})

    app_id = node(f"app:{app}", "Application", name=app)

    # Optional host context: Application -RUNS_ON-> Process -LISTENS_ON-> Port ...
    proc_id = None
    if context:
        if "process" in context:
            proc_id = node(f"proc:{context['process']}", "Process", name=str(context["process"]))
            edge(app_id, proc_id, "RUNS_AS")
        for port in context.get("ports", []):
            pid = node(f"port:{port}", "Port", number=port)
            edge(proc_id or app_id, pid, "LISTENS_ON")
        # Container graph: Application/Process -RUNS_IN-> Container -ON-> CloudInstance.
        cont_id = None
        if "container" in context:
            c = context["container"]
            props = {"pod": str(context["pod"])} if "pod" in context else {}
            cont_id = node(f"container:{c}", "Container", name=str(c), **props)
            edge(proc_id or app_id, cont_id, "RUNS_IN")
        if "cloud_instance" in context:
            cid = node(f"cloud:{context['cloud_instance']}", "CloudInstance", id=str(context["cloud_instance"]))
            edge(cont_id or proc_id or app_id, cid, "HOSTED_ON")

    # Process tree + network graph from timeline events.
    for i, e in enumerate(events or []):
        reference = f"event:{i}"
        observed = e.get("observed") is True
        kind, subject = e.get("kind"), e.get("subject", "")
        pid = subject.split(":", 1)[0]
        if kind in _PROCESS_EVENTS:
            proc = node(f"proc:{pid}", "Process", name=subject)
            detail = e.get("detail", "") or ""
            if detail.startswith("ppid="):
                ppid = detail[5:].split()[0]
                edge(node(f"proc:{ppid}", "Process", name=ppid), proc, "PARENT_OF")
            if kind == "privilege_escalation":
                edge(proc, app_id, "ESCALATED_ON")
        elif kind == "network_connection":
            proc = node(f"proc:{pid}", "Process", name=subject)
            conn = node(f"net:{e.get('detail', '')}", "Connection", endpoint=e.get("detail", ""))
            edge(proc, conn, "CONNECTS_TO")

    versions = {}
    for row in rows:
        versions.setdefault(row["distribution"], set()).add((row.get("ecosystem", "PyPI"), row["version"]))
    for i, r in enumerate(rows):
        reference = r.get("finding_id") or f"finding:{i}"
        observed = False
        package = "pkg:" + r["distribution"]
        if len(versions[r["distribution"]]) > 1:
            package += ":" + r.get("ecosystem", "PyPI") + "@" + r["version"]
        pkg = node(package, "Package", version=r["version"], loaded=r["loaded"])
        edge(app_id, pkg, "DEPENDS_ON")
        cve = node(f"cve:{r['cve']}", "CVE", risk=r["risk"], reachable=r["reachable"])
        edge(pkg, cve, "HAS_VULNERABILITY")
        for fn in r.get("functions") or []:
            fid = node(f"fn:{fn}", "Function", name=fn)
            edge(cve, fid, "IN_FUNCTION")
            path = r.get("evidence") or []
            if r["reachable"] and path and path[-1] in (fn, "observed executing " + fn):
                observed = r.get("executed") is True
                edge(app_id, fid, "REACHES", risk=r["risk"])
                observed = False
    return {"nodes": list(nodes.values()), "edges": edges}
