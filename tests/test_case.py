import ipaddress
import json
import re
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import case_data as c  # noqa: E402

PINNED = json.loads((ROOT / "tests" / "attack_pinned.json").read_text())
CASE = json.loads((ROOT / "docs" / "case.json").read_text())
RECHECK = json.loads((ROOT / "results" / "recheck.json").read_text())
TECH_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
SIGMA = sorted((ROOT / "detections" / "sigma").glob("*.yml"))


def all_technique_ids():
    ids = {t["id"] for t in c.ATTACK}
    ids |= {s["technique"] for s in c.TIMELINE}
    ids |= {r["technique"] for r in c.RULES}
    ids |= {t for f in c.FINDINGS for t in f["techniques"]}
    ids |= {row[0] for row in c.D3FEND}
    for path in SIGMA:
        for doc in yaml.safe_load_all(path.read_text()):
            ids |= {t.split(".", 1)[1].upper() for t in doc.get("tags", []) if re.match(r"attack\.t\d", t)}
    return ids


@pytest.mark.parametrize("tid", sorted(all_technique_ids()))
def test_attack_id_format_and_pinned(tid):
    assert TECH_RE.match(tid), tid
    assert tid in PINNED["techniques"], f"{tid} not in pinned ATT&CK {PINNED['attack_version']} list"


def test_attack_names_on_site_match_pinned():
    assert PINNED["attack_version"] == CASE["attack_version"] == "20.1"
    for t in CASE["attack"]:
        assert t["current_name"] == PINNED["techniques"][t["id"]]["name"]
        assert t["current_tactics"] == PINNED["techniques"][t["id"]]["tactics"]


HEX = {"md5": 32, "sha1": 40, "sha256": 64}
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


@pytest.mark.parametrize("ioc", c.IOCS, ids=lambda i: f"{i['type']}:{i['value'][:30]}")
def test_ioc_format(ioc):
    t, v = ioc["type"], ioc["value"]
    assert v == v.strip() and v
    assert ioc["context"]
    if t == "ipv4":
        assert isinstance(ipaddress.ip_address(v), ipaddress.IPv4Address)
    elif t in HEX:
        assert re.fullmatch(rf"[0-9A-Fa-f]{{{HEX[t]}}}", v), f"{t} must be {HEX[t]} hex chars"
    elif t == "domain":
        assert DOMAIN_RE.match(v), v
    elif t == "url":
        assert re.match(r"^https?://", v)


def test_ioc_values_unique():
    vals = [i["value"] for i in c.IOCS]
    assert len(vals) == len(set(vals))


@pytest.mark.parametrize("f", c.FINDINGS, ids=lambda f: f["id"])
def test_finding_has_query_and_result(f):
    assert f["spl"].startswith("index=botsv1")
    assert f["answer"]
    assert f["results"] and all(k and v for k, v in f["results"])
    assert f["components"] and f["evidence"]


def test_timeline_links_resolve():
    ids = {f["id"] for f in c.FINDINGS}
    for s in c.TIMELINE:
        assert s["finding"] in ids or (s["finding"] is None and s.get("added"))
        if s.get("added"):
            assert s.get("source")


def test_site_data_in_sync_with_source():
    assert CASE["findings"] == json.loads(json.dumps(c.FINDINGS))
    assert CASE["iocs"] == json.loads(json.dumps(c.IOCS))
    assert len(CASE["rules"]) == len(SIGMA) == 5


def test_recheck_agrees_with_report():
    h, s = RECHECK["http"], RECHECK["sysmon"]
    assert h["finding3_unique_passwords"] == 412 and h["finding3_total_passwd_posts"] == 413
    assert h["finding2_passwords_seen_more_than_once"] == {"batman": 2}
    assert h["finding1_uploads"][0]["part_filename"][0] == "3791.exe"
    assert s["finding6_unique_txt_files"] == 410
    assert sorted(x["connections"] for x in s["finding4_smb_445_by_destination"]) == [5, 25]
    assert any(x["ParentProcessId"] == "3884" and "20429.vbs" in x["CommandLine"]
               for x in s["finding7_script_host_processes"])
    # Added hashes in the IOC table must equal the dataset values.
    hashes = " ".join(v["Hashes"] for v in s["added_process_hashes"].values())
    for i in c.IOCS:
        if i["type"] in HEX:
            assert i["value"] in hashes


def test_every_update_is_sourced():
    for u in c.UPDATES_2026:
        assert u["sources"] and all(s["url"].startswith("https://") for s in u["sources"])
        assert u["report_link"] and u["checked"]


@pytest.mark.parametrize("path", SIGMA, ids=lambda p: p.name)
def test_sigma_parses(path):
    from sigma.collection import SigmaCollection
    coll = SigmaCollection.from_yaml(path.read_text(), collect_errors=False)
    assert coll.rules


def test_sigma_validation_result_committed():
    v = json.loads((ROOT / "results" / "sigma_validation.json").read_text())
    assert v["files"] == v["files_valid"] == len(SIGMA)


def test_summary_json_shape():
    s = json.loads((ROOT / "results" / "summary.json").read_text())
    assert s["project"] == "splunk-ransomware-incident-response" and s["headline"] and s["charts"] == []
    assert all(m["label"] and m["value"] for m in s["metrics"])
