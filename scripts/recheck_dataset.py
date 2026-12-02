"""Re-check the report's findings against the public BOTS v1 JSON export.

Streams three files from the Splunk BOTS v1 S3 bucket (see data/SHA256SUMS):
  botsv1.stream-http.json.gz
  botsv1.XmlWinEventLog-Microsoft-Windows-Sysmon-Operational.json.gz
  botsv1.stream-dns.json.gz
and recomputes, in plain Python, what each SPL query in the report counted.
Finding 5 (Windows Security EventCode 5145) is not re-checked: that export is 4 GB.

Usage: python scripts/recheck_dataset.py [data_dir]  -> writes results/recheck.json
"""

import gzip
import json
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "data"
WEB = "192.168.250.70"
MDT = timezone(timedelta(hours=-6))  # the JSON export writes _time in MDT


def events(name):
    with gzip.open(DATA / name, "rt", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            row = json.loads(line) if line else {}
            if "result" in row:  # the export ends with a {"lastrow": true} marker
                yield row["result"]


def utc(t):
    # "2016-08-28 17:54:58.348 MDT" -> ISO UTC string
    dt = datetime.strptime(t.rsplit(" ", 1)[0], "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=MDT)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def as_list(v):
    return v if isinstance(v, list) else ([] if v is None else [v])


def http():
    uploads, pw = [], []
    scan_ua = Counter()
    scan_times = []
    jpeg = []
    for r in events("botsv1.stream-http.json.gz"):
        dest, src, method = r.get("dest_ip"), r.get("src_ip"), r.get("http_method")
        if dest == WEB and method == "POST":
            files = as_list(r.get("part_filename{}"))
            if any(f.lower().endswith((".exe", ".dll", ".php", ".jsp")) for f in files):
                uploads.append({"time_utc": utc(r["_time"]), "src_ip": src or r.get("c_ip") or r.get("src"),
                                "part_filename": files, "uri_path": r.get("uri_path"), "bytes_in": r.get("bytes_in"), "status": r.get("status")})
            fd = r.get("form_data") or ""
            m = re.search(r"passwd=([^&]+)", fd)
            if m:
                pw.append((utc(r["_time"]), src, m.group(1), r.get("http_user_agent")))
        # Added check, not in the report: vulnerability scanner traffic to the web server.
        if dest == WEB:
            ua = r.get("http_user_agent") or ""
            hdr = r.get("src_headers") or ""
            if "acunetix" in (ua + hdr).lower():
                scan_ua[src] += 1
                scan_times.append(utc(r["_time"]))
        # Added check, not in the report: image fetched by the web server itself (defacement).
        if src == WEB and (r.get("uri") or "").lower().endswith((".jpeg", ".jpg")):
            jpeg.append({"time_utc": utc(r["_time"]), "site": r.get("site"), "uri": r.get("uri"),
                         "dest_ip": dest})
    counts = Counter(p for _, _, p, _ in pw)
    times = sorted(t for t, *_ in pw)
    return {
        "finding1_uploads": uploads,
        "finding2_passwords_seen_more_than_once": {p: c for p, c in counts.items() if c > 1},
        "finding2_batman_sources": sorted({s for _, s, p, _ in pw if p == "batman"}),
        "finding3_total_passwd_posts": len(pw),
        "finding3_unique_passwords": len(counts),
        "finding3_source_ips": dict(Counter(s for _, s, _, _ in pw)),
        "finding3_user_agents": dict(Counter(u for *_, u in pw)),
        "finding3_first_utc": times[0] if times else None,
        "finding3_last_utc": times[-1] if times else None,
        "added_scanner_events_by_src": dict(scan_ua),
        "added_scanner_first_utc": min(scan_times) if scan_times else None,
        "added_scanner_last_utc": max(scan_times) if scan_times else None,
        "added_webserver_image_fetches": jpeg,
    }


def sysmon():
    smb = defaultdict(int)
    stomp_files, stomp_events, stomp_times, stomp_images = set(), 0, [], set()
    chain, hashes = [], {}
    for r in events("botsv1.XmlWinEventLog-Microsoft-Windows-Sysmon-Operational.json.gz"):
        # Added check, not in the report: the report lists no file hashes.
        if r.get("EventCode") == "1" and (r.get("Image") or "").lower().endswith(("\\3791.exe", "\\osk.exe")):
            if "System32" not in r["Image"]:
                hashes[r["Image"]] = {"host": r.get("host"), "Hashes": r.get("Hashes")}
        if r.get("host") != "we8105desk":
            continue
        code = r.get("EventCode")
        img = r.get("Image") or ""
        if code == "3" and r.get("DestinationPort") == "445":
            smb[(r.get("DestinationIp"), r.get("DestinationHostname"))] += 1
        elif code == "2":
            tf = r.get("TargetFilename") or ""
            if tf.lower().endswith(".txt") and re.search(r"\\AppData\\Roaming\\.*\\osk\.exe$", img, re.I):
                stomp_files.add(tf)
                stomp_events += 1
                stomp_times.append(utc(r["_time"]))
                stomp_images.add(img)
        elif code == "1" and img.lower().endswith(("\\wscript.exe", "\\cscript.exe")):
            chain.append({"time_utc": utc(r["_time"]), "ParentProcessId": r.get("ParentProcessId"),
                          "ParentImage": r.get("ParentImage"), "Image": img,
                          "CommandLine": r.get("CommandLine"), "User": r.get("User")})
    chain.sort(key=lambda c: c["time_utc"])
    return {
        "finding4_smb_445_by_destination": [
            {"DestinationIp": k[0], "DestinationHostname": k[1], "connections": v}
            for k, v in sorted(smb.items(), key=lambda kv: -kv[1])],
        "finding6_unique_txt_files": len(stomp_files),
        "finding6_events": stomp_events,
        "finding6_images": sorted(stomp_images),
        "finding6_first_utc": min(stomp_times) if stomp_times else None,
        "finding6_last_utc": max(stomp_times) if stomp_times else None,
        "finding7_script_host_processes": chain,
        "added_process_hashes": hashes,
    }


def dns():
    # Added check, not in the report: the report never names the ransomware family.
    hits = []
    for r in events("botsv1.stream-dns.json.gz"):
        q = [x for x in as_list(r.get("query{}") or r.get("query")) if "cerber" in x.lower()]
        if q:
            hits.append((utc(r["_time"]), r.get("src_ip"), q[0]))
    hits.sort()
    return {"added_cerber_queries": len(hits),
            "added_cerber_domains": sorted({h[2] for h in hits}),
            "added_cerber_query_sources": sorted({h[1] for h in hits if h[1]}),
            "added_cerber_first_utc": hits[0][0] if hits else None}


if __name__ == "__main__":
    out = {"source": "Splunk BOTS v1 JSON export (CC0)", "http": http(), "sysmon": sysmon(), "dns": dns()}
    dest = ROOT / "results" / "recheck.json"
    dest.write_text(json.dumps(out, indent=2) + "\n")
    print(json.dumps(out, indent=2)[:6000])
