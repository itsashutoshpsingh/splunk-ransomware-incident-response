"""Pin the ATT&CK techniques this project uses, from Enterprise ATT&CK 20.1 STIX.

Usage: python scripts/pin_attack.py [path-to-enterprise-attack-20.1.json]
Without a path the file is downloaded from the mitre-attack/attack-stix-data repository.
Writes tests/attack_pinned.json, which the tests and the site read.
"""

import json
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
URL = ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
       "enterprise-attack/enterprise-attack-20.1.json")
IDS = ["T1110.001", "T1105", "T1566.001", "T1059.005", "T1036", "T1036.005", "T1070.006",
       "T1021.002", "T1486", "T1595.002", "T1491.002", "T1091"]

if len(sys.argv) > 1:
    stix = json.loads(Path(sys.argv[1]).read_text())
else:
    with urllib.request.urlopen(URL, timeout=120) as r:
        stix = json.load(r)

tactics = {o["x_mitre_shortname"]: (o["name"], next(e["external_id"] for e in o["external_references"]
           if e.get("source_name") == "mitre-attack"))
           for o in stix["objects"] if o.get("type") == "x-mitre-tactic"}
version = next(o["x_mitre_version"] for o in stix["objects"] if o.get("type") == "x-mitre-collection")
pinned = {}
for o in stix["objects"]:
    if o.get("type") != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
        continue
    ext = next((e["external_id"] for e in o["external_references"] if e.get("source_name") == "mitre-attack"), None)
    if ext in IDS:
        pinned[ext] = {"name": o["name"],
                       "tactics": [{"id": tactics[p["phase_name"]][1], "name": tactics[p["phase_name"]][0]}
                                   for p in o["kill_chain_phases"]]}
missing = set(IDS) - set(pinned)
assert not missing, f"not in ATT&CK {version}: {missing}"
out = {"attack_version": version, "source": URL, "techniques": dict(sorted(pinned.items()))}
(ROOT / "tests" / "attack_pinned.json").write_text(json.dumps(out, indent=2) + "\n")
print(json.dumps(out, indent=2))
