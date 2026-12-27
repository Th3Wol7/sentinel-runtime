import gzip
import json

from sentinel_agent import cli


def test_read_snapshot_plain(tmp_path):
    p = tmp_path / "s.json"
    p.write_text(json.dumps(["os", "sys", "yaml"]), encoding="utf-8")
    assert cli.read_snapshot(str(p)) == ["os", "sys", "yaml"]


def test_read_snapshot_gzip_roundtrip(tmp_path):
    p = tmp_path / "s.json.gz"
    p.write_bytes(gzip.compress(json.dumps(["os", "sys"]).encode("utf-8")))
    assert cli.read_snapshot(str(p)) == ["os", "sys"]


def test_snapshot_cmd_writes_gzip(tmp_path):
    out = tmp_path / "snap.json.gz"
    cli.main(["snapshot", "--out", str(out)])
    assert out.read_bytes()[:2] == b"\x1f\x8b"  # gzip magic
    assert isinstance(cli.read_snapshot(str(out)), list)  # round-trips back to a module list
