"""Compare a CycloneDX or SPDX build inventory with captured Python distributions."""
import json
from collections import defaultdict

from packageurl import PackageURL

from sentinel_agent.evidence import digest
from .inventory import normalized


def compare(raw, inventory):
    doc = json.loads(raw)
    if isinstance(doc, dict) and doc.get("spdxVersion") == "SPDX-2.3":
        items = []
        if not isinstance(doc.get("packages"), list):
            raise ValueError("Missing SPDX packages")
        for package in doc["packages"]:
            if (not isinstance(package, dict) or not package.get("name")
                    or not isinstance(package.get("externalRefs", []), list)
                    or not all(isinstance(r, dict) and isinstance(r.get("referenceLocator"), str)
                               for r in package.get("externalRefs", []))):
                raise ValueError("Invalid SPDX package")
            refs = [ref["referenceLocator"] for ref in package.get("externalRefs", [])
                    if ref.get("referenceType") == "purl"]
            if len(set(refs)) > 1:
                raise ValueError("Ambiguous SPDX package URL")
            items.append(dict(type="library", name=package["name"], purl=refs[0] if refs else "",
                              version=package.get("versionInfo", "")))
        doc = dict(bomFormat="CycloneDX", specVersion="1.6", components=items)
    schemas = ("1.4", "1.5", "1.6", "1.7")
    if not isinstance(doc, dict) or doc.get("bomFormat") != "CycloneDX" or doc.get("specVersion") not in schemas:
        raise ValueError("Expected a CycloneDX 1.4 to 1.7 JSON build SBOM")
    if not isinstance(doc.get("components"), list):
        raise ValueError("Expected a CycloneDX component list")
    versions = defaultdict(set)
    skipped = []
    files = 0
    pending = list(doc.get("components", []))
    while pending:
        item = pending.pop()
        if not isinstance(item, dict) or not isinstance(item.get("name"), str) or not item["name"].strip() or not (
            isinstance(item.get("components", []), list) and isinstance(item.get("type"), str)
            and isinstance(item.get("purl", ""), str) and isinstance(item.get("version", ""), str)
        ):
            raise ValueError("Invalid CycloneDX component")
        pending.extend(item.get("components", []))
        if item["type"] == "file":
            files += 1
            continue
        purl = PackageURL.from_string(item["purl"]) if item.get("purl") else None
        if not purl or purl.type != "pypi" or purl.namespace:
            skipped.append(item.get("purl") or item["name"])
            continue
        if purl.version and item.get("version") and purl.version != item["version"]:
            raise ValueError("Conflicting build component versions")
        versions[normalized(purl.name)].add(purl.version or item.get("version") or "")
    if not versions:
        raise ValueError("Build SBOM has no components with PyPI package URLs")
    runtime = {normalized(c["name"]): c for c in inventory if c["kind"] == "distribution"}
    changes = []
    for name in sorted(versions.keys() | runtime.keys()):
        item = runtime.get(name)
        expected = sorted(versions.get(name, ()))
        actual = item and item["version"]
        if not expected:
            status = "runtime_only"
        elif not item:
            status = "build_only"
        elif not actual or len(expected) != 1 or expected[0].lower() in ("", "unknown"):
            status = "uncertain"
        elif actual != expected[0]:
            status = "version_changed"
        else:
            status = "matched"
        changes.append({"name": name, "build_versions": expected, "runtime_version": actual,
                        "component_ref": item and item["ref"], "status": status})
    return {"files_skipped": files, "build_hash": digest(raw), "ecosystem": "PyPI", "skipped": sorted(skipped), "components": changes}
