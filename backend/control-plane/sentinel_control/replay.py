"""Produce a replayable report or compare an export to a fresh analysis."""
import argparse
import json
from pathlib import Path

from sentinel_agent.evidence import digest
from .analyze import analyze_bytes, default_feed


def verify(report, raw, source=None, feed=None, build=None, *, allow_partial=False):
    expected = dict(report)
    expected.pop("id", None)
    meta = expected["metadata"]
    if expected["mode"] == "report" or digest(raw) != meta["evidence_hash"]:
        raise ValueError("Expected an original analysis and matching artifact")
    if not meta["timestamp"] or not all(meta["target"].get(k) for k in ("pid", "system", "process")):
        raise ValueError("Missing acquisition time or target identity")
    if not allow_partial and meta["coverage"] == "partial":
        raise ValueError("Missing component or version evidence")
    online = meta["configuration"]["online"]
    if online and not isinstance(meta.get("matched_rules"), dict):
        raise ValueError("Online replay requires frozen matches")
    replay = analyze_bytes(raw, default_feed() if feed is None else feed, source=source, online=online, build=build,
                           snapshot=meta["matched_rules"] if online else None,
                           receipt=meta.get("collector_receipt"), legacy=meta["engine_version"] == "2.3")
    if digest(expected) != digest(replay):
        raise ValueError("Report differs from replay")
    return digest(expected)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifact", type=Path)
    parser.add_argument("--build", type=Path, help="CycloneDX build SBOM")
    parser.add_argument("--source", type=Path)
    parser.add_argument("--verify", type=Path)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--cyclonedx", type=Path, help="write validated CycloneDX 1.6 JSON")
    parser.add_argument("--feed", type=Path)
    args = parser.parse_args()
    raw = args.artifact.read_bytes()
    build = args.build.read_bytes() if args.build else None
    source = args.source.read_bytes() if args.source else None
    feed = json.loads(args.feed.read_bytes()) if args.feed else default_feed()
    try:
        if args.verify:
            report = json.loads(args.verify.read_bytes())
            print("Replay matched", verify(report, raw, source, feed, build))
        else:
            report = analyze_bytes(raw, feed, source=source, build=build)
            if report["mode"] == "report":
                parser.error("Supply original evidence")
            if args.out:
                with args.out.open("x", encoding="utf-8") as stream:
                    json.dump(report, stream, sort_keys=True, indent=2)
            elif not args.cyclonedx:
                print(json.dumps(report, sort_keys=True, indent=2))
        if args.cyclonedx:
            from .sbom import export
            data = export(report)
            with args.cyclonedx.open("x", encoding="utf-8") as stream:
                stream.write(data)
    except (KeyError, ValueError, RuntimeError, FileExistsError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
