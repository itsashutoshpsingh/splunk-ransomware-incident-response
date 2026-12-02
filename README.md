# Splunk Incident Response: Web Compromise and Ransomware

An attacker guessed the Joomla admin password after 412 unique tries, uploaded `3791.exe`, and two weeks later a USB macro document started ransomware that changed 410 text files on one workstation and touched 257 PDFs on the file server.

This is an interactive incident explorer and detection translation for my incident analysis of case 51489, built on Splunk's public Boss of the SOC v1 (BOTS v1) dataset. It turns the written report into a case console: the kill chain, each SPL finding with its result, the ATT&CK mapping, the IOCs, and the report's five detection rules rewritten as Sigma rules and Microsoft Sentinel KQL.

**Live page:** https://itsashutoshpsingh.github.io/portfolio/live/splunk-ransomware-incident-response/

![Animated walkthrough of the live page](media/demo.webp)

## How it works

```mermaid
flowchart TB
  subgraph A["Attack 1: web server"]
    A1["Vulnerability scan"] --> A2["Brute force<br/>412 unique passwords"] --> A3["Admin login"] --> A4["Upload 3791.exe"] --> A5["Defacement"]
  end
  subgraph B["Attack 2: ransomware"]
    B1["USB macro document"] --> B2["cmd.exe, wscript 20429.vbs"] --> B3["osk.exe encrypts<br/>410 local files"] --> B4["SMB to file server<br/>257 PDFs encrypted"]
  end
  A5 --> I["Splunk SPL investigation<br/>7 findings"]
  B4 --> I
  I --> S["Sigma rules"] --> K["Sentinel KQL"]
```

## Screenshots

<p><img src="media/desktop.png" alt="Desktop view" width="70%"> <img src="media/phone.png" alt="Phone view" width="24%"></p>


![Case overview at 1440 px](docs/img/site-1440.png)

## What is in the site

| Section | What it shows |
|---|---|
| Kill chain | Ten stages across the two attacks, in time order. Each stage opens its finding. Two stages the report does not cover (the vulnerability scan and the defacement) are marked **Added** and come from the dataset. |
| Findings explorer | All seven findings: the SPL query with light syntax highlighting and a copy button, what each part of the query does, the result values from the report's screenshots, the evidence, and review notes where the report's text disagrees with its own results. |
| ATT&CK mapping | The nine technique IDs the report lists, placed under their tactic in Enterprise ATT&CK 20.1, linked to attack.mitre.org. |
| IOCs | 27 indicators (20 from the report, 7 added from the dataset), searchable and copyable, with a defang toggle (`hxxp`, `[.]`). |
| Detection translator | For each rule: the original investigation SPL, the Sigma rule, a Sentinel KQL query, and the SPL that pySigma's Splunk backend generates from the Sigma rule. |
| Recommendations | The report's immediate, short-term and strategic actions, control gaps and D3FEND table. |
| 2026 update | Ten sourced changes since 2016 and which recommendation each strengthens or replaces. |

No build step, no CDN, no libraries: `docs/` is plain HTML, CSS and JavaScript (about 196 KB including the self-hosted Carlito font).

## Key findings (from the report)

| # | Finding | Result | Re-checked against BOTS v1 |
|---|---|---|---|
| 1 | Uploaded executable | `3791.exe` (with `agent.php`) posted to 192.168.250.70 at 2016-08-10 21:52:47, 75.83 KB | Match: 77,648 bytes in |
| 2 | Guessed password | `batman`, the only password seen twice (from 23.22.63.114, then 40.80.148.42) | Match |
| 3 | Unique passwords | 412 unique in 413 attempts over 164.6 s (2.51 per second), user agent `Python-urllib/2.7` | Match |
| 4 | File server IP | 192.168.250.20 (we9041srv): 25 + 5 SMB connections from we8105desk | Match |
| 5 | PDFs on the file server | 257 unique PDFs, 525 share operations, from 192.168.250.100 as bob.smith | Not re-checked (4 GB export) |
| 6 | Text files on the workstation | 410 unique `.txt` files, creation time changed by `osk.exe` in `AppData\Roaming\{35ACA89F-933F-6A5D-2776-A3589FB99832}\` in 330 s | Match |
| 7 | VBScript chain | `cmd.exe` (PID 3884) started `wscript.exe` with `20429.vbs` at 2016-08-24 16:43:21 | Match |

Total files encrypted, as the report counts them: 667 (410 local + 257 server). No existing control raised an alert during either attack.

**Re-check.** `scripts/recheck_dataset.py` streams three public BOTS v1 JSON exports (stream:http, Sysmon, stream:dns) and recomputes what each query counted, in Python. Six of the six findings it could check match the report exactly (`results/recheck.json`). This is not a re-run of the SPL in Splunk.

**Review notes.** Reading the report against its own screenshots turned up a few places where the text says more than the results show. They are listed on the site under each finding. The main ones: finding 4's text calls the SMB volume "CRITICAL" at hundreds of connections a minute, but the table shows 25 and 5 connections at about 0.2 a minute; section 1.2 says "6 TXT" where finding 6 proves 410; the cover dates the incident 24 August 2016 while the web server events are from 10 August 2016.

## Detection translations

| Rule | ATT&CK | Sigma | KQL table | Against this case |
|---|---|---|---|---|
| 1 Executable upload via HTTP POST | T1105 | [01](detections/sigma/01_exe_upload_http_post.yml) | placeholder `WebUploads_CL` (needs multipart file names) | matches the `3791.exe` upload |
| 2 Web brute force, > 5 distinct passwords per source in 10 min | T1110.001 | [02](detections/sigma/02_web_bruteforce_unique_passwords.yml) (base + `value_count` correlation) | `ASimWebSessionLogs` | 412 distinct passwords in about 165 s |
| 3 System binary name outside System32/SysWOW64 | T1036.005 | [03](detections/sigma/03_system_binary_wrong_path.yml) | `DeviceProcessEvents` | matches `osk.exe` in AppData |
| 4 > 50 creation-time changes per host in 5 min | T1070.006, T1486 | [04](detections/sigma/04_mass_timestomp.yml) (base + `event_count` correlation) | Sysmon in `Event` | 410 changes in 330 s |
| 5 Office starting a shell or script host | T1059.005, T1566.001 | [05](detections/sigma/05_office_spawns_script_interpreter.yml) | `DeviceProcessEvents` | WINWORD > cmd.exe, before any encryption |

**Sigma validation:** all 5 rule files (7 Sigma documents) parse, pass every installed pySigma 2.2.0 validator, and convert to SPL with pysigma-backend-splunk 3.0.1 (`results/sigma_validation.json`, generated SPL in `detections/converted/`). ATT&CK tags are validated against Enterprise ATT&CK 20.1. The D3FEND tag validator is skipped: no rule has a D3FEND tag and d3fend.mitre.org was not reachable from the build host.

Changes from the report's rules: rules 2 and 4 used the retired Sigma v1 `| count() by ... > N` syntax and are rewritten as Sigma v2 correlation rules; the placeholder rule IDs became random UUIDs; status is `experimental`, not `stable`; rule 3's tag moved from `attack.defense-evasion` to `attack.stealth` because the old tag fails validation against ATT&CK 20.1.

**KQL** in `detections/kql/` is written for Microsoft Sentinel and has **not been run against data**.

## ATT&CK check

Every technique ID used anywhere in the project is checked against a pinned list built from the Enterprise ATT&CK 20.1 STIX file (`tests/attack_pinned.json`, made by `scripts/pin_attack.py`). All nine of the report's IDs exist. Two things changed since the report: ATT&CK v19 split Defense Evasion into Stealth (TA0005) and Defense Impairment (TA0112), so T1036, T1036.005 and T1070.006 now sit under Stealth; and T1036.005 is now "Match Legitimate Resource Name or Location".

## 2026 update

Accessed 1 December 2026. Items marked *data* were read from the machine-readable source (ATT&CK STIX, the CISA KEV JSON); the others come from search summaries of the cited pages, because the primary pages could not be fetched from the build host.

| Change | What happened | Report recommendation | Source |
|---|---|---|---|
| ATT&CK tactic split (data) | v19, 28 April 2026: Defense Evasion split into Stealth and Defense Impairment | Updates the TTP table | [MITRE update](https://attack.mitre.org/resources/updates/updates-april-2026/), [ATT&CK 20.1 STIX](https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-20.1.json) |
| Cerber now exploits servers | C3RB3R deployed through Confluence CVE-2023-22518; in KEV since 7 Nov 2023 with known ransomware use | Strengthens: patch internet-facing apps beside the macro/USB controls | [KEV](https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json), [Trend Micro](https://www.trendmicro.com/en/research/23/k/cerber-ransomware-exploits-cve-2023-22518.html), [SentinelOne](https://www.sentinelone.com/de/blog/c3rb3r-ransomware-ongoing-exploitation-of-cve-2023-22518-targets-unpatched-confluence-servers/) |
| Unauthenticated Joomla bugs | CVE-2023-23752 (KEV 8 Jan 2024); JCE CVE-2026-48907 (KEV 16 Jun 2026) and Joomlack Page Builder CVE-2026-56290 (KEV 7 Jul 2026) allow unauthenticated upload and code execution | Strengthens upload validation; adds CMS and extension patching (lockout and MFA do not help here) | [KEV](https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json), [Joomla advisory](https://developer.joomla.org/security-centre/894-20230201-core-improper-access-check-in-webservice-endpoints.html), [SANS ISC](https://isc.sans.edu/diary/Increase%20in%20exploits%20agains%20Joomla%20%28CVE-2023-23752%29/29614) |
| Double extortion | Data theft alongside, or instead of, encryption | Strengthens offline backups; adds egress and data-loss monitoring | [CISA #StopRansomware Guide](https://www.cisa.gov/stopransomware/ransomware-guide) |
| Hypervisor encryption | Akira advisory update 13 Nov 2025 (ESXi, Nutanix AHV); Scattered Spider ESXi encryption; ESXi CVE-2024-37085 in KEV with ransomware use | Extends segmentation to management planes | [The Register](https://www.theregister.com/2025/11/14/cisa_akira_ransomware/), [BleepingComputer](https://bleepingcomputer.com/news/security/scattered-spider-is-running-a-vmware-esxi-hacking-spree), [KEV](https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json) |
| RMM abuse | AA23-025A (25 Jan 2023); ScreenConnect CVE-2024-1709 in KEV with ransomware use | Strengthens application allow-listing | [CISA AA23-025A](https://www.cisa.gov/ncas/alerts/aa23-025a) |
| Edge devices | Joint edge device guidance, 4 to 5 Feb 2025 (NCSC UK, ASD, CISA, CCCS, FBI, NCSC NZ) | Adds patching and logging of every internet-facing device | [CISA alert](https://www.cisa.gov/news-events/alerts/2025/02/04/cisa-partners-asds-acsc-cccs-ncsc-uk-and-other-international-and-us-organizations-release-guidance) |
| Logging baseline | Best Practices for Event Logging and Threat Detection, August 2024 | Answers "zero alerts" and "deploy rules to the SIEM" | [CISA](https://www.cisa.gov/resources-tools/resources/best-practices-event-logging-and-threat-detection) |
| Passkeys | NCSC, April 2026: passkeys first; passwords with one-time codes are phishable (consumer focus) | Replaces TOTP as first choice for admin MFA where supported (my reading for business systems) | [NCSC](https://www.ncsc.gov.uk/news/ncsc-leave-passwords-in-the-past-passkeys-are-the-future) |
| Offline backups | NCSC: keep a recent offline copy, connect only to clean devices, scan before restoring | Confirms backups; adds scan-before-restore | [NCSC](https://ncsc.gov.uk/guidance/mitigating-malware-and-ransomware-attacks) |

## Dataset credit

[Splunk Boss of the SOC v1](https://github.com/splunk/botsv1), written in 2016 by Ryan Kovar, David Herrald and James Brodsky, dedicated to the public domain under the **CC0 1.0** Public Domain Dedication (as stated in the dataset's README). Wayne Enterprises, imreallynotbatman.com and the people in it are the dataset's fictional scenario. The raw exports are not committed; `data/SHA256SUMS` records the hashes of the three files used.

## Limits

- The report's SPL was not re-run in Splunk. Six findings were recomputed in Python from the public JSON exports; finding 5 (Windows Security 5145, a 4 GB export) was not.
- Result values on the site are transcribed from the report's screenshots; the original screenshots and PDF are not included.
- The KQL has not been run against any data. Rule 1's KQL uses a placeholder table because standard web logs do not record multipart file names, and rule 2's KQL counts login POSTs rather than distinct passwords because ASIM web sessions do not keep POST bodies.
- The Sigma rules validate and convert, but have not been tested for false positives on live data.
- Added material (the scan and defacement stages, the hashes, the Cerber DNS name, the T1091 note) comes from the dataset and is labelled; it is not in the report.
- Most 2026 items were verified from search summaries, not by reading the primary page in full. The ATT&CK and KEV facts were read from the source data.

## How to run

```sh
# site
python3 -m http.server -d docs 8000        # then open http://localhost:8000

# checks (Python 3.13)
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
make sigma        # validate and convert the Sigma rules (needs raw.githubusercontent.com for ATT&CK data)
make test         # pytest: ATT&CK IDs, IOC formats, findings, re-check values, Sigma parsing
make reproduce    # downloads about 410 MB of BOTS v1 exports, re-checks, rebuilds site data, tests
make browser      # Playwright check at 1440, 390, 320 and 1920 px (needs Node and Playwright)
```

`scripts/case_data.py` holds the report content; `scripts/build_site_data.py` assembles `docs/case.json` and `results/summary.json` from it, the detections and the result files. CI (`.github/workflows/ci.yml`) runs the Sigma validation, a sync check on the generated files, pytest and the browser check.

## Licence

MIT, Copyright (c) 2026 Ashutosh Pal Singh. Carlito font: SIL Open Font License, see `docs/fonts/LICENSE-carlito.txt`.
