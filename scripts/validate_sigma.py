"""Validate the Sigma rules with pySigma and convert them back to SPL.

- Parses every detections/sigma/*.yml (fails on any parse error).
- Runs all installed pySigma validators except the D3FEND tag validator
  (no rule carries a d3fend tag, and d3fend.mitre.org is not reachable from every build host).
- ATT&CK tags are checked against Enterprise ATT&CK 20.1 STIX, pinned by URL.
- Converts each rule with the Splunk backend and writes detections/converted/<rule>.spl.
- Writes results/sigma_validation.json. Exit code 1 if any rule fails to parse,
  has a validation issue, or fails to convert.
"""

import json
import sys
from pathlib import Path

from sigma.backends.splunk import SplunkBackend
from sigma.collection import SigmaCollection
from sigma.data import mitre_attack
from sigma.pipelines.sysmon import sysmon_pipeline
from sigma.plugins import InstalledSigmaPlugins
from sigma.validation import SigmaValidator

ROOT = Path(__file__).resolve().parent.parent
ATTACK_URL = ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
              "enterprise-attack/enterprise-attack-20.1.json")
SKIP = {"d3_fendtag"}


def main():
    mitre_attack.set_url(ATTACK_URL)
    plugins = InstalledSigmaPlugins.autodiscover()
    validators = {k: v for k, v in plugins.validators.items() if k not in SKIP}
    validator = SigmaValidator(validators.values())
    out_dir = ROOT / "detections" / "converted"
    out_dir.mkdir(exist_ok=True)
    report, failed = [], False
    for path in sorted((ROOT / "detections" / "sigma").glob("*.yml")):
        entry = {"file": path.name}
        try:
            coll = SigmaCollection.from_yaml(path.read_text(), collect_errors=False)
        except Exception as e:  # parse errors are a hard failure
            entry.update(parsed=False, error=str(e))
            report.append(entry)
            failed = True
            continue
        entry["parsed"] = True
        entry["documents"] = len(coll.rules)
        issues = validator.validate_rules(coll.rules)
        entry["issues"] = [f"{type(i).__name__}: {i.description}" for i in issues]
        windows = any(getattr(r, "logsource", None) and r.logsource.product == "windows" for r in coll.rules)
        backend = SplunkBackend(sysmon_pipeline()) if windows else SplunkBackend()
        try:
            spl = backend.convert(coll)
            entry["splunk"] = spl
            (out_dir / path.with_suffix(".spl").name).write_text("\n".join(spl) + "\n")
        except Exception as e:
            entry["splunk_error"] = str(e)
            failed = True
        entry["valid"] = entry["parsed"] and not entry["issues"] and "splunk" in entry
        failed |= not entry["valid"]
        report.append(entry)
    summary = {
        "pysigma_validators_run": sorted(validators),
        "validators_skipped": sorted(SKIP),
        "attack_data": ATTACK_URL,
        "rules": report,
        "files": len(report),
        "files_valid": sum(r.get("valid", False) for r in report),
    }
    (ROOT / "results" / "sigma_validation.json").write_text(json.dumps(summary, indent=2) + "\n")
    for r in report:
        print(("OK  " if r.get("valid") else "FAIL"), r["file"], r.get("issues") or r.get("error") or r.get("splunk_error") or "")
    print(f"{summary['files_valid']}/{summary['files']} rule files valid")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
