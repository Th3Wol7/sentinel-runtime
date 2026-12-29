"""Deterministic CycloneDX 1.6 JSON export with offline schema validation."""
import json
import re

from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator
from packageurl import PackageURL

from .inventory import normalized


def properties(values):
    return [{"name": "sentinel:" + key, "value": str(value)}
            for key, value in values.items() if value is not None]


def export(report):
    inventory = report.get("inventory")
    if not inventory:
        raise ValueError("No inventory available. Analyze the original capture.")
    meta = report["metadata"]
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
           "metadata": {"properties": properties({
               "evidence_hash": meta["evidence_hash"], "configuration_hash": meta["configuration_hash"],
               "engine_version": meta["engine_version"], "acquired_at": meta["timestamp"],
               "advisory_coverage": meta.get("advisory_coverage"),
               "feed_scope": meta.get("feed_scope"), "feed_hash": meta["configuration"]["feed_hash"],
               **{key: meta["target"].get(key) for key in ("system", "process", "pid", "started_at", "instance_id", "container_id")}})},
           "components": []}
    changes = {}
    if report.get("comparison"):
        comparison = report["comparison"]
        bom["metadata"]["properties"].extend(properties({"build_hash": comparison["build_hash"]}))
        changes = {c["component_ref"]: c["status"] for c in comparison["components"]}
    refs = set()
    for row in inventory:
        ref = row["ref"]
        if ref in refs:
            raise ValueError("Duplicate component reference")
        refs.add(ref)
        name = row["name"]
        item = {"type": "library", "bom-ref": ref, "name": name,
                "properties": properties({k: row[k] for k in ("kind", "correlation", "installed", "loaded", "executed")})}
        item["properties"].extend(properties({
            "unchecked_reason": row.get("unchecked_reason"), "attribution": row.get("attribution"),
            "comparison": changes.get(ref),
        }))
        for module in row.get("dynamic_imports", []):
            item["properties"].extend(properties({"dynamic_import": module}))
        for module in row["load_evidence"]:
            item["properties"].extend(properties({"module": module}))
        for module in row["trace_evidence"]:
            item["properties"].extend(properties({"traced_module": module}))
        if row["version"]:
            item["version"] = row["version"]
        if row.get("ecosystem") == "npm" and row["kind"] == "distribution":
            scope, _, package = name.rpartition("/")
            item["purl"] = PackageURL(type="npm", namespace=scope or None, name=package, version=row["version"]).to_string()
        elif row.get("attribution") == "jvm_maven_metadata":
            group, artifact = name.split(":")
            item["purl"] = PackageURL(type="maven", namespace=group, name=artifact, version=row["version"]).to_string()
        elif row.get("ecosystem") in ("RubyGems", "Packagist") and row["kind"] == "distribution":
            namespace, _, package = name.rpartition("/")
            kind = "gem" if row["ecosystem"] == "RubyGems" else "composer"
            item["purl"] = PackageURL(type=kind, namespace=namespace or None, name=package, version=row["version"]).to_string()
        elif row.get("ecosystem") != "Java" and row["kind"] == "distribution" and re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", normalized(name)):
            item["purl"] = PackageURL(type="pypi", name=normalized(name), version=row["version"]).to_string()
        bom["components"].append(item)
    affected = {}
    for finding in report["findings"]:
        ref = finding["component_ref"]
        if ref not in refs:
            raise ValueError("Unknown affected component")
        affected.setdefault(finding["cve"], set()).add(ref)
    if affected:
        bom["vulnerabilities"] = [{"id": cve, "affects": [{"ref": ref} for ref in sorted(items)]}
                                  for cve, items in sorted(affected.items())]
    data = json.dumps(bom, sort_keys=True, allow_nan=False)
    if JsonStrictValidator(SchemaVersion.V1_6).validate_str(data) is not None:
        raise ValueError("CycloneDX schema validation failed")
    return data
