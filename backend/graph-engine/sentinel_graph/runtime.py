"""Project one capture into a graph. Evidence paths are JSON pointers into its report."""


def runtime_graph(inventory, findings, metadata, context):
    artifact = metadata["evidence_hash"]
    target = metadata["target"]
    nodes, edges = {}, []

    def node(key, label, name, **fields):
        identity = artifact + ":" + key
        nodes[identity] = dict(id=identity, label=label, name=name, **fields)
        return identity

    def link(src, dst, kind, pointer, observed=True, **props):
        edges.append(dict(source=src, target=dst, type=kind, observed=observed,
                          confidence=90 if observed else 50, evidence_source=pointer,
                          artifact=artifact, **props))

    app = node("app", "Application", target.get("process") or "Unattributed capture")
    subject = app
    if target.get("pid"):
        subject = node("process", "Process", f"{target['process']} ({target['pid']})",
                       pid=target["pid"], instance_id=target.get("instance_id"))
        link(app, subject, "RUNS_AS", "/metadata/target")
        if "collector_receipt" in metadata:
            receipt = metadata["collector_receipt"]
            link(node("agent", "Collector", receipt["agent"]), subject, "RELAYED_CAPTURE",
                 "/metadata/collector_receipt", binding=receipt["binding"])
        host = node("host", "Host", target["system"])
        link(subject, host, "ON_HOST", "/metadata/target/system")
        parent = context.get("ppid")
        if parent is not None and (type(parent) is not int or parent < 0 or parent == target["pid"]):
            raise ValueError("Invalid parent process")
        if parent:
            link(node("parent", "Process", f"PID {parent}", pid=parent), subject,
                 "PARENT_OF", "/recovered/context/ppid")

    container = target.get("container_id") or context.get("container")
    if target.get("container_id") and context.get("container") and container != context["container"]:
        raise ValueError("Conflicting container identity")
    owner = subject
    for key, value, label, relation in (
        ("container", container, "Container", "RUNS_IN"),
        ("pod", context.get("pod"), "Pod", "IN_POD"),
        ("namespace", context.get("namespace"), "Namespace", "IN_NAMESPACE"),
        ("node", context.get("node"), "Node", "ON_NODE"),
        ("cloud_instance", context.get("cloud_instance"), "CloudInstance", "HOSTED_ON"),
    ):
        if value is None:
            continue
        if not isinstance(value, str) or not value.strip():
            raise ValueError("Invalid workload identity")
        destination = node(key, label, value)
        pointer = "/metadata/target/container_id" if key == "container" and target.get("container_id") else "/recovered/context/" + key
        link(owner, destination, relation, pointer, observed=False)
        if key != "namespace":
            owner = destination
    for key, label in (("cloud_provider", "Provider"), ("cloud_region", "Region"),
                       ("cloud_account", "Account"), ("cluster", "Cluster"), ("deployment", "Deployment")):
        value = context.get(key)
        if value is not None:
            if not isinstance(value, str) or not value.strip() or len(value) > 256:
                raise ValueError("Invalid deployment context")
            link(subject, node(key, label, value), "IN_" + label.upper(),
                 "/recovered/context/" + key, observed=False)
    ports = context.get("ports", [])
    if not isinstance(ports, list) or any(type(p) is not int or not 1 <= p <= 65535 for p in ports):
        raise ValueError("Invalid listener port")
    for port in sorted(set(ports)):
        link(subject, node(f"port:{port}", "Port", str(port)), "LISTENS_ON", "/recovered/context/ports",
             observed=context.get("port_source") == "process_socket_inode")
    for key, relation, label in (("root", "RUNS_AS_ROOT", "Root"), ("privileged", "HAS_PRIVILEGE", "Privileged"),
                                 ("internet_exposed", "INTERNET_EXPOSED", "Internet exposure")):
        if context.get(key) is True:
            link(subject, node(key, "Context", label), relation, "/recovered/context/" + key, observed=False)

    components = {}
    for i, row in enumerate(inventory):
        ref = row["ref"]
        if ref in components:
            raise ValueError("Duplicate inventory identity")
        label = {"distribution": "Package", "module": "Module", "shared_object": "Library"}[row["kind"]]
        component = node("component:" + ref, label, row["name"], version=row["version"], component_ref=ref,
                         ecosystem=row.get("ecosystem"), correlation=row["correlation"])
        components[ref] = component
        pointer = f"/inventory/{i}"
        matched = False
        for field, relation in (("installed", "INSTALLED"), ("loaded", "LOADED"),
                                ("executed", "EXECUTED"), ("dynamic_imports", "DYNAMIC_IMPORT")):
            if row.get(field):
                direct = field == "installed" or row["attribution"] not in ("name_inference", "supplied_alias")
                link(subject, component, relation, pointer + "/" + field, direct)
                matched = True
        if not matched:
            link(app, component, "INVENTORIED", pointer, observed=False)

    for i, finding in enumerate(findings):
        component = components[finding["component_ref"]]
        fid = finding["finding_id"]
        pointer = f"/findings/{i}"
        advisory = node("finding:" + fid, "CVE", finding["cve"], risk=finding["risk"], finding_id=fid)
        link(component, advisory, "HAS_VULNERABILITY", pointer, False, finding_id=fid)
        calls = set(finding.get("observed_calls", []))
        path = finding.get("evidence") or []
        for j, symbol in enumerate(finding["functions"]):
            fn = node(f"function:{fid}:{j}", "Function", symbol)
            link(advisory, fn, "IN_FUNCTION", pointer + f"/functions/{j}", False, finding_id=fid)
            if symbol in calls:
                link(subject, fn, "CALLED", pointer + "/observed_calls", finding_id=fid)
            elif path and not calls and path[-1] == symbol:
                link(subject, fn, "REACHES", pointer + "/evidence", False, finding_id=fid)
    return {"nodes": list(nodes.values()), "edges": edges}
