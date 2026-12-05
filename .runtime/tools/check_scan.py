"""Fail release on any unassessed finding; exceptions bind one exact engine ELF."""
import argparse
from datetime import date
import json
from pathlib import Path


def assess(report, assessment, image_id, engine_sha, today=None):
    today = today or date.today()
    if (report.get("SchemaVersion") != 2 or assessment.get("schema") != 1
            or report.get("Metadata", {}).get("ImageID") != image_id
            or not image_id.startswith("sha256:") or len(image_id) != 71
            or assessment.get("engine_sha256") != engine_sha
            or today > date.fromisoformat(assessment["expires"])):
        raise ValueError("Scan identity, schema or advisory assessment is invalid")
    results = report.get("Results")
    engine = ("gobinary", "usr/local/bin/syncthing")
    if (not isinstance(results, list)
            or not {"alpine", "python-pkg"}.issubset({item.get("Type") for item in results})
            or engine not in {(item.get("Type"), item.get("Target")) for item in results}):
        raise ValueError("Required operating-system, Python or engine scan missing")
    allowed = {(v["id"], v["package"], v["version"]) for v in assessment["findings"]}
    denied, reviewed = [], 0
    for item in results:
        if item.get("Secrets"):
            denied.append("secret finding (details suppressed)")
        for vuln in item.get("Vulnerabilities", []):
            key = (vuln.get("VulnerabilityID"), vuln.get("PkgName"), vuln.get("InstalledVersion"))
            if (item.get("Type"), item.get("Target")) == engine and key in allowed:
                reviewed += 1
            else:
                denied.append("/".join(str(v) for v in key))
    if denied:
        raise ValueError("Unassessed image findings: " + ", ".join(denied))
    return {"unassessed_findings": 0, "secrets": 0, "exact_binary_assessments": reviewed}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("report", type=Path)
    parser.add_argument("--assessment", type=Path, default=Path("security/assessed-advisories.json"))
    parser.add_argument("--image-id", required=True)
    parser.add_argument("--engine-sha", required=True)
    args = parser.parse_args()
    print(json.dumps(assess(json.loads(args.report.read_text()),
                           json.loads(args.assessment.read_text()), args.image_id, args.engine_sha)))
