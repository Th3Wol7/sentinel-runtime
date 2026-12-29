"""Explicit, operator-initiated actions on replayed bundles."""
import argparse
import base64
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess
from urllib.parse import urlsplit
from urllib.request import build_opener, HTTPRedirectHandler, Request
from uuid import UUID

from . import replay, sbom


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def publish(url, project, bom):
    parsed = urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.query or parsed.fragment:
        raise ValueError("Expected an HTTPS Dependency-Track API base")
    body = dict(project=str(UUID(project)), bom=base64.b64encode(bom).decode("ascii"))
    request = Request(url.rstrip("/") + "/api/v1/bom", json.dumps(body).encode(),
                      {"Content-Type": "application/json", "X-Api-Key": os.environ["DTRACK_API_KEY"]}, method="PUT")
    with build_opener(NoRedirect).open(request, timeout=30) as response:
        token = json.load(response)["token"]
    return {"processing_token": str(UUID(token))}


def verify_ec2(context, account, region, instance):
    if (not re.fullmatch(r"[0-9]{12}", account) or not re.fullmatch(r"[a-z]{2}(-[a-z]+)+-[0-9]+", region)
            or not re.fullmatch(r"i-(?:[a-f0-9]{8}|[a-f0-9]{17})", instance)):
        raise ValueError("Invalid EC2 identity")
    expected = dict(cloud_provider="aws", cloud_region=region, cloud_account=account, cloud_instance=instance)
    if any(context.get(k) != v for k, v in expected.items()):
        raise ValueError("Capture does not match the operator's EC2 identity")
    raw = subprocess.check_output(["aws", "ec2", "describe-instances", "--region", region,
                                   "--instance-ids", instance, "--output", "json", "--no-cli-pager"], timeout=30)
    reservation, = json.loads(raw)["Reservations"]
    machine, = reservation["Instances"]
    if reservation["OwnerId"] != account or machine["InstanceId"] != instance:
        raise ValueError("EC2 returned a different resource")
    return dict(expected, source="EC2 DescribeInstances", checked_at=datetime.now(timezone.utc).isoformat(),
                availability_zone=machine["Placement"]["AvailabilityZone"], state=machine["State"]["Name"],
                scope="resource identity only")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    sub = parser.add_subparsers(dest="command", required=True)
    upload = sub.add_parser("dependency-track")
    upload.add_argument("--url", required=True)
    upload.add_argument("--project", required=True)
    cloud = sub.add_parser("ec2")
    for option in ("account", "region", "instance"):
        cloud.add_argument("--" + option, required=True)
    args = parser.parse_args()
    root = args.bundle
    try:
        report = json.loads((root / "report.json").read_bytes())
        feed, build = root / "feed.json", root / "build.cdx.json"
        sha = replay.verify(report, (root / "capture.json").read_bytes(),
                            feed=json.loads(feed.read_bytes()) if feed.exists() else None,
                            build=build.read_bytes() if build.exists() else None, allow_partial=True)
        bom = sbom.export(report).encode()
        if bom != (root / "runtime.cdx.json").read_bytes():
            raise ValueError("CycloneDX differs from replay")
        if args.command == "ec2":
            result = verify_ec2(report["recovered"]["context"], args.account, args.region, args.instance)
        else:
            result = publish(args.url, args.project, bom)
        print(json.dumps(dict(result, report_sha256=sha)))
    except (KeyError, TypeError, ValueError, OSError, subprocess.SubprocessError) as exc:
        parser.error(f"Integration failed ({type(exc).__name__}). Check the bundle, endpoint and credentials.")
