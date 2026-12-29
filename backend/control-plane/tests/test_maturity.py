import io
import json
from types import SimpleNamespace

import pytest

from sentinel_control import analyze, drift, integrations, lifecycle, oidc, operations, replay, sbom, sync
from sentinel_control.server import create_app
from sentinel_control.store import Store


def capture(second, name):
    return json.dumps(dict(target=dict(pid=7, system="host", process="app", instance_id="a"*64),
                           acquired_at=f"2026-01-01T00:00:0{second}Z", distributions=[name], versions={name: "1"},
                           python_top_level=[name]))


def test_delta_retry_retention_and_monitoring(tmp_path, monkeypatch):
    db = Store(tmp_path / "jobs.db")
    agent, _ = db.enroll("collector", "1")
    first, last = [db.add_result(agent, dict(capture_json=capture(i, n))) for i, n in enumerate(["a", "b"])]
    assert db.add_result(agent, dict(capture_json=capture(1, "b"))) == last
    client = create_app(db, "secret", "enroll").test_client()
    headers = {"Authorization": "Bearer secret"}
    assert client.get("/v1/queue").status_code == 401
    path = f"/v1/agents/{agent}/captures/{last}/inventory?from={first}"
    patch = client.get(path, headers=headers).get_json()
    assert [r["name"] for r in patch["upsert"]] == ["b"]
    assert patch["removed"] == [operations.inventory_delta(db, agent, first)["upsert"][0]["ref"]]
    with pytest.raises(ValueError):
        operations.inventory_delta(db, agent, first, last)
    job = operations.enqueue(db, "root", agent, last)
    db._db.execute("UPDATE results SET ts=0")
    db._db.commit()
    assert lifecycle.expire(db, 1)["captures"] == 1
    assert db.get_capture(agent, last)
    with monkeypatch.context() as m:
        m.setattr(analyze, "analyze_bytes", lambda *a, **kw: (_ for _ in ()).throw(ValueError()))
        assert operations.work(db)
    lifecycle.pulse(db, "worker")
    data = client.get("/v1/queue", headers=headers).get_json()
    assert data["counts"]["failed"] == 1 and not data["workers"][0]["stale"]
    assert not lifecycle.retry(db, "other", job)
    assert client.post(f"/v1/jobs/{job}/retry", headers=headers).status_code == 202
    assert not lifecycle.retry(db, "root", job)
    assert operations.work(db)
    assert operations.job_status(db, "root", job)["status"] == "complete"
    assert lifecycle.expire(db, 1)["captures"] == 0


@pytest.mark.parametrize("key,source,name,coordinate,ecosystem", [
    ("node_packages", "commonjs_cache", "pkg", None, "npm"),
    ("java_packages", "jvm_loaded_classes", "pkg.jar", "org.test:pkg", "Java"),
    ("runtime_packages", "ruby_loaded_features", "pkg", None, "RubyGems"),
    ("runtime_packages", "php_included_files", "org/pkg", None, "Packagist"),
])
def test_runtime_evidence(monkeypatch, key, source, name, coordinate, ecosystem):
    target = json.loads(capture(1, "pkg"))["target"]
    files = [dict(file="mod", sha256="d"*64, hash_checked=False, loader="esm")]
    data = dict(target=target, observation=source, acquired_at="2026-01-01T00:00:01Z")
    data[key] = [dict(name=name, version="1", maven=coordinate, files=files)]
    feed = analyze.default_feed()
    if ecosystem in ("Java", "npm"):
        def query(package, version, eco):
            assert (package, version, eco) == (coordinate or name, "1", ecosystem)
            return [{"id": "TEST-101", "severity": "HIGH"}]
        monkeypatch.setattr(sync.osv, "query", query)
        feed = sync.refresh(Store(), [data])
    raw = json.dumps(data).encode()
    report = analyze.analyze_bytes(raw, feed)
    item, = report["inventory"]
    assert item["ecosystem"] == ecosystem and item["loaded"] and not item["executed"]
    if ecosystem == "npm":
        assert item["attribution"] == "esm_load"
    if ecosystem in ("Java", "npm"):
        finding, = report["findings"]
        assert finding["cve"] == "TEST-101" and finding["ecosystem"] == ecosystem
    else:
        assert not report["findings"]
    assert "pkg:pypi" not in sbom.export(report)
    replay.verify(report, raw, feed=feed, allow_partial=True)


def test_enterprise_boundary():
    config = dict(oidc_tenant="tenant", oidc_issuer="idp", oidc_required_group="team", oidc_admin_group="admins")
    claims = dict(tid="tenant", iss="idp", sub="123", groups=["team", "admins"])
    assert oidc.identity(claims, config)["role"] == "admin"
    for invalid in (dict(groups=["admins"]), dict(iss="other"), dict(tid="other"), dict(sub=None)):
        assert oidc.identity({**claims, **invalid}, config) is None


def test_external_integrations(monkeypatch):
    package = {"name": "demo", "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:pypi/demo@1"}]}
    raw = json.dumps(dict(spdxVersion="SPDX-2.3", packages=[package])).encode()
    assert drift.compare(raw, [])["components"][0]["status"] == "build_only"
    project = "00000000-0000-4000-8000-000000000001"

    def send(req, timeout):
        assert req.method == "PUT" and req.full_url == "https://catalog.example/api/v1/bom"
        assert json.loads(req.data)["project"] == project
        return io.BytesIO(json.dumps(dict(token=project)).encode())

    monkeypatch.setenv("DTRACK_API_KEY", "fixture")
    monkeypatch.setattr(integrations, "build_opener", lambda *args: SimpleNamespace(open=send))
    assert integrations.publish("https://catalog.example", project, b"{}")["processing_token"] == project
    with pytest.raises(ValueError):
        integrations.publish("http://catalog.example", project, b"{}")
    ctx = dict(cloud_provider="aws", cloud_region="us-east-1", cloud_instance="i-12345678", cloud_account="123456789012")
    machine = dict(InstanceId=ctx["cloud_instance"], Placement=dict(AvailabilityZone="us-east-1a"), State=dict(Name="running"))
    result = dict(Reservations=[dict(OwnerId=ctx["cloud_account"], Instances=[machine])])
    monkeypatch.setattr(integrations.subprocess, "check_output", lambda *a, **k: json.dumps(result).encode())
    args = (ctx, ctx["cloud_account"], ctx["cloud_region"], ctx["cloud_instance"])
    assert integrations.verify_ec2(*args)["state"] == "running"
    machine["InstanceId"] = "i-87654321"
    with pytest.raises(ValueError):
        integrations.verify_ec2(*args)
