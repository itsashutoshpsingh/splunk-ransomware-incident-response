"""Assemble docs/case.json (read by the site) and results/summary.json.

Inputs: scripts/case_data.py (report content), detections/ (Sigma, KQL, converted SPL),
results/recheck.json, results/sigma_validation.json, tests/attack_pinned.json.
"""

import json
from pathlib import Path

import case_data as c

ROOT = Path(__file__).resolve().parent.parent
DET = ROOT / "detections"


def load(p):
    return json.loads((ROOT / p).read_text())


def main():
    pinned = load("tests/attack_pinned.json")
    recheck = load("results/recheck.json")
    sigma = load("results/sigma_validation.json")
    valid = {r["file"]: r.get("valid", False) for r in sigma["rules"]}

    rules = []
    for r in c.RULES:
        f = r["file"]
        rules.append({**r,
                      "sigma": (DET / "sigma" / f"{f}.yml").read_text(),
                      "kql": (DET / "kql" / f"{f}.kql").read_text(),
                      "spl_from_sigma": (DET / "converted" / f"{f}.spl").read_text(),
                      "sigma_valid": valid.get(f"{f}.yml", False)})

    attack = [{**t, "current_name": pinned["techniques"][t["id"]]["name"],
               "current_tactics": pinned["techniques"][t["id"]]["tactics"]} for t in c.ATTACK]

    h, s, d = recheck["http"], recheck["sysmon"], recheck["dns"]
    smb = s["finding4_smb_445_by_destination"]
    checks = [
        {"finding": "f1", "report": "3791.exe uploaded, 75.83 KB",
         "dataset": f"{', '.join(h['finding1_uploads'][0]['part_filename'])}; {h['finding1_uploads'][0]['bytes_in']} bytes in",
         "match": h["finding1_uploads"][0]["part_filename"][0] == "3791.exe"
         and round(int(h["finding1_uploads"][0]["bytes_in"]) / 1024, 2) == 75.83},
        {"finding": "f2", "report": "batman seen twice",
         "dataset": f"{h['finding2_passwords_seen_more_than_once']}",
         "match": h["finding2_passwords_seen_more_than_once"] == {"batman": 2}},
        {"finding": "f3", "report": "412 unique of 413 attempts",
         "dataset": f"{h['finding3_unique_passwords']} unique of {h['finding3_total_passwd_posts']}",
         "match": (h["finding3_unique_passwords"], h["finding3_total_passwd_posts"]) == (412, 413)},
        {"finding": "f4", "report": "192.168.250.20, 25 + 5 connections",
         "dataset": "; ".join(f"{x['DestinationIp']} {x['DestinationHostname']} {x['connections']}" for x in smb),
         "match": sorted(x["connections"] for x in smb) == [5, 25] and {x["DestinationIp"] for x in smb} == {"192.168.250.20"}},
        {"finding": "f5", "report": "257 PDFs", "dataset": "Not re-checked (4 GB Windows Security export)", "match": None},
        {"finding": "f6", "report": "410 unique .txt files",
         "dataset": f"{s['finding6_unique_txt_files']} unique, {s['finding6_events']} events",
         "match": s["finding6_unique_txt_files"] == 410},
        {"finding": "f7", "report": "PID 3884, 20429.vbs",
         "dataset": next((f"PID {x['ParentProcessId']}: {x['CommandLine']}" for x in s["finding7_script_host_processes"]
                          if "20429.vbs" in (x["CommandLine"] or "")), "not found"),
         "match": any(x["ParentProcessId"] == "3884" and "20429.vbs" in (x["CommandLine"] or "")
                      for x in s["finding7_script_host_processes"])},
    ]

    case = {
        "meta": c.META, "exec_summary": c.EXEC_SUMMARY, "data_sources": c.DATA_SOURCES,
        "assets": c.ASSETS, "attack": attack, "attack_notes": c.ATTACK_NOTES,
        "attack_version": pinned["attack_version"], "attack_pinned": pinned["techniques"],
        "iocs": c.IOCS, "findings": c.FINDINGS, "key_findings": c.KEY_FINDINGS,
        "timeline": c.TIMELINE, "recommendations": c.RECOMMENDATIONS, "gaps": c.GAPS,
        "d3fend": c.D3FEND, "rules": rules, "rule_changes": c.RULE_CHANGES,
        "updates": c.UPDATES_2026, "recheck": checks,
        "recheck_added": {
            "scanner_events": sum(h["added_scanner_events_by_src"].values()),
            "scanner_sources": list(h["added_scanner_events_by_src"]),
            "cerber_domains": d["added_cerber_domains"],
        },
        "sigma_validators": len(sigma["pysigma_validators_run"]),
    }
    (ROOT / "docs" / "case.json").write_text(json.dumps(case, indent=1, ensure_ascii=False) + "\n")

    report_iocs = [i for i in c.IOCS if not i.get("added")]
    matched = sum(1 for x in checks if x["match"])
    techniques = sorted({t["id"] for t in c.ATTACK})
    summary = {
        "project": "splunk-ransomware-incident-response",
        "headline": (f"A brute force of {h['finding3_unique_passwords']} unique passwords opened the Joomla admin "
                     f"panel and ransomware later hit {s['finding6_unique_txt_files']} text files on one workstation "
                     "and 257 PDFs on the file server; five detections are translated to Sigma and KQL."),
        "metrics": [
            {"label": "Unique passwords attempted", "value": str(h["finding3_unique_passwords"])},
            {"label": "Files encrypted (410 local + 257 server)", "value": "667"},
            {"label": "Findings with SPL and results", "value": str(len(c.FINDINGS))},
            {"label": "ATT&CK techniques in the report", "value": str(len(techniques))},
            {"label": "IOCs from the report", "value": str(len(report_iocs))},
            {"label": "IOCs added from the dataset", "value": str(len(c.IOCS) - len(report_iocs))},
            {"label": "Sigma rule files that validate", "value": f"{sigma['files_valid']}/{sigma['files']}"},
            {"label": "Findings re-checked against BOTS v1 that match", "value": f"{matched}/{sum(1 for x in checks if x['match'] is not None)}"},
            {"label": "Sourced 2026 updates", "value": str(len(c.UPDATES_2026))},
        ],
        "charts": [],
    }
    (ROOT / "results" / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
