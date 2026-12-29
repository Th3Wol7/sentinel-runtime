"""Evaluate independently adjudicated, replayable cases. No network or model fitting."""
import argparse
from collections import Counter
import json
from pathlib import Path

from sentinel_agent.evidence import digest
from sentinel_control import replay


def evaluate(rows):
    results = {"runtime": Counter(), "severity_only": Counter()}
    bins = {}
    seen = set()
    for finding, urgent, supported in rows:
        if type(urgent) is not bool or type(supported) is not bool or finding["finding_id"] in seen:
            raise ValueError("Expected unique findings and boolean review labels")
        seen.add(finding["finding_id"])
        predictions = {"runtime": finding["priority"] in ("Fix before deployment", "Review before deployment"),
                       "severity_only": finding["severity"] in ("HIGH", "CRITICAL")}
        for name, predicted in predictions.items():
            results[name][("true" if predicted == urgent else "false") + ("_positive" if predicted else "_negative")] += 1
        bucket = bins.setdefault(finding["confidence"], Counter())
        bucket["count"] += 1
        bucket["supported"] += int(supported)
    metrics = {}
    for name, counts in results.items():
        tp, fp = counts["true_positive"], counts["false_positive"]
        tn, fn = counts["true_negative"], counts["false_negative"]
        if not (tp + fn and tn + fp):
            raise ValueError("Review set needs urgent and non-urgent cases")
        metrics[name] = dict(tp=tp, fp=fp, tn=tn, fn=fn, missed_rate=fn / (tp + fn),
                             false_escalation_rate=fp / (tn + fp),
                             precision=tp / (tp + fp) if tp + fp else None, recall=tp / (tp + fn))
    metrics["confidence_support"] = {score: dict(count=b["count"], observed=b["supported"] / b["count"])
                                     for score, b in sorted(bins.items())}
    return metrics


def reviewed(manifest):
    for case in json.loads(manifest.read_bytes()):
        root = manifest.parent / case["bundle"]
        report = json.loads((root / "report.json").read_bytes())

        def optional(name):
            path = root / name
            return path.read_bytes() if path.is_file() else None

        rules = optional("feed.json")
        replay.verify(report, (root / "capture.json").read_bytes(), feed=json.loads(rules) if rules else None,
                      build=optional("build.cdx.json"), allow_partial=True)
        indexed = {row["finding_id"]: row for row in report["findings"]}
        if not case["reviewer"].strip() or set(case["labels"]) != set(indexed):
            raise ValueError("Name the reviewer and adjudicate every finding")
        for key, finding in indexed.items():
            label = case["labels"][key]
            if not label["reason"].strip():
                raise ValueError("Missing reviewer rationale")
            yield finding, label["urgent"], label["supported"]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    args = parser.parse_args()
    print(json.dumps(dict(manifest_sha256=digest(args.manifest.read_bytes()),
                          metrics=evaluate(reviewed(args.manifest))), indent=2))
