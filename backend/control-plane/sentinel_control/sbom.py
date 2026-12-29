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
               "engine_version": meta["engine_version"], "acquired_at": meta["timestamp"], **{key: meta["target"][key] for key in ("system", "process", "pid")}})},
           "components": []}
    refs = set()
    for row in inventory:
        ref = row["ref"]
        if ref in refs:
            raise ValueError("Duplicate component reference")
        refs.add(ref)
        name = row["name"]
        item = {"type": "library", "bom-ref": ref, "name": name,
                "properties": properties({k: row[k] for k in ("kind", "correlation", "installed", "loaded", "executed")})}
        for module in row["load_evidence"]:
            item["properties"].extend(properties({"module": module}))
        for module in row["trace_evidence"]:
            item["properties"].extend(properties({"traced_module": module}))
        if row["version"]:
            item["version"] = row["version"]
        if row["kind"] == "distribution" and re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", normalized(name)):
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
