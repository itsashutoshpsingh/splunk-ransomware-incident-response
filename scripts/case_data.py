"""Case 51489 content, transcribed from the incident analysis report.

Every value below comes from the report's text, tables or result screenshots unless the
entry carries "added": True, in which case it comes from the public BOTS v1 data
(results/recheck.json) or from a cited public source.
"""

META = {
    "case": "51489",
    "organisation": "Wayne Enterprises (fictional, from the Splunk BOTS v1 scenario)",
    "dataset": "Splunk Boss of the SOC v1 (BOTS v1)",
    "report_type": "Post-incident review",
    "severity": "Critical",
    "incident_date_cover": "24 August 2016",
    "incidents": ["Web server compromise", "Ransomware"],
    "tooling": "Splunk Enterprise, SPL",
    "date_note": ("The report's cover gives 24 August 2016. The web server events in the report's own "
                  "result tables are dated 10 August 2016; the ransomware events are dated 24 August 2016."),
}

EXEC_SUMMARY = {
    "stakeholders": [
        "Two coordinated attacks hit Wayne Enterprises and were only found later by SOC Tier 3 threat hunting.",
        "Web server: an automated password-guessing tool tried 412 different passwords against the public "
        "Joomla site imreallynotbatman.com, guessed \"batman\", and then uploaded the executable 3791.exe.",
        "Ransomware: Bob Smith connected a USB device holding a macro-enabled Word template. Opening it ran "
        "hidden code that encrypted files on his workstation and 257 PDF files on the corporate file server.",
        "Business impact listed in the report: 667+ files encrypted across local and network storage, web server "
        "integrity lost, possible data theft through the planted backdoor, response costs and reputational risk.",
    ],
    "soc": [
        "The web application had no account lockout, so 412 unique passwords could be tried; \"batman\" appears "
        "twice in the logs, once in the brute force and once in the follow-up login.",
        "The ransomware followed the macro pattern: USB delivery of Miranda Tate unveiled.dotm, VBA macro, "
        "cmd.exe (PID 3884), wscript.exe running 20429.vbs, local and network encryption, and high-volume SMB "
        "to the file server.",
        "None of the existing controls (EDR, IDS, SIEM) raised an alert during either attack.",
    ],
}

DATA_SOURCES = [
    ["stream:http", "HTTP traffic with POST bodies: uploaded files and form submissions including passwords"],
    ["Sysmon EventCode 1", "Process creation with parent-child relationships"],
    ["Sysmon EventCode 2", "File creation time changed: ransomware timestamp changes"],
    ["Sysmon EventCode 3", "Network connections with process context"],
    ["Windows EventCode 5145", "Network share object access"],
]

ASSETS = [
    {"type": "Web server", "id": "192.168.250.70", "role": "Public website", "impact": "Malware uploaded (3791.exe)"},
    {"type": "Workstation", "id": "we8105desk", "role": "Bob Smith's endpoint (192.168.250.100)", "impact": "410 text files encrypted"},
    {"type": "File server", "id": "we9041srv", "role": "Corporate storage (192.168.250.20)", "impact": "257 PDF files encrypted"},
    {"type": "User account", "id": "bob.smith.WAYNECORPINC", "role": "Employee", "impact": "Account context the ransomware ran under"},
    {"type": "Web application", "id": "imreallynotbatman.com", "role": "Customer portal (Joomla)", "impact": "Administrator authentication bypassed by guessing"},
    {"type": "Web account", "id": "admin", "role": "Joomla administrator", "impact": "Password guessed (\"batman\")"},
]

# Technique IDs as the report lists them, with the name the report used.
ATTACK = [
    {"id": "T1110.001", "report_name": "Brute Force: Password Guessing", "report_tactic": "Credential Access",
     "attack": "A", "evidence": "412 unique passwords attempted; no lockout; \"batman\" succeeded", "finding": "f3"},
    {"id": "T1105", "report_name": "Ingress Tool Transfer", "report_tactic": "Command and Control",
     "attack": "A", "evidence": "3791.exe uploaded via HTTP POST; no file validation on the upload endpoint", "finding": "f1"},
    {"id": "T1566.001", "report_name": "Spearphishing Attachment", "report_tactic": "Initial Access",
     "attack": "B", "evidence": "Miranda Tate unveiled.dotm delivered on USB, bypassing email security", "finding": "f7"},
    {"id": "T1059.005", "report_name": "Visual Basic", "report_tactic": "Execution",
     "attack": "B", "evidence": ".dotm VBA spawned cmd.exe, then wscript.exe ran 20429.vbs", "finding": "f7"},
    {"id": "T1036", "report_name": "Masquerading", "report_tactic": "Defense Evasion",
     "attack": "B", "evidence": "osk.exe in AppData, not System32 (TTP table)", "finding": "f6"},
    {"id": "T1036.005", "report_name": "Masquerading: Match Legitimate Name", "report_tactic": "Defense Evasion",
     "attack": "B", "evidence": "Ransomware named osk.exe, run from an AppData GUID folder (section 4 table)", "finding": "f6"},
    {"id": "T1070.006", "report_name": "Timestomp", "report_tactic": "Defense Evasion",
     "attack": "B", "evidence": "File creation times modified during encryption", "finding": "f6"},
    {"id": "T1021.002", "report_name": "SMB/Windows Admin Shares", "report_tactic": "Lateral Movement",
     "attack": "B", "evidence": "SMB from we8105desk to we9041srv; no segmentation", "finding": "f4"},
    {"id": "T1486", "report_name": "Data Encrypted for Impact", "report_tactic": "Impact",
     "attack": "B", "evidence": "667 files encrypted (410 local + 257 server)", "finding": "f5"},
]

# Verified against Enterprise ATT&CK STIX 20.1 (2026-11-05), see tests/attack_pinned.json.
ATTACK_NOTES = [
    "ATT&CK v19 (April 2026) split Defense Evasion into Stealth (TA0005) and Defense Impairment (TA0112). "
    "In ATT&CK 20.1, T1036, T1036.005 and T1070.006 sit under Stealth. The matrix shows the current tactic.",
    "T1036.005 is now named \"Match Legitimate Resource Name or Location\"; the report used \"Match Legitimate Name\".",
    "Added observation: the report maps USB delivery to T1566.001 (Spearphishing Attachment). ATT&CK also has "
    "T1091 Replication Through Removable Media (Initial Access, Lateral Movement), which describes USB delivery "
    "more literally. The matrix keeps the report's mapping.",
]

IOCS = [
    {"type": "ipv4", "value": "192.168.250.70", "context": "Web server hosting imreallynotbatman.com (victim)"},
    {"type": "ipv4", "value": "192.168.250.100", "context": "we8105desk, Bob Smith's workstation (victim, SMB source)"},
    {"type": "ipv4", "value": "192.168.250.20", "context": "we9041srv file server (victim, SMB destination)"},
    {"type": "ipv4", "value": "23.22.63.114", "context": "Source of 412 brute-force login POSTs"},
    {"type": "ipv4", "value": "40.80.148.42", "context": "Source of the second \"batman\" login"},
    {"type": "domain", "value": "imreallynotbatman.com", "context": "Targeted public website"},
    {"type": "url", "value": "http://imreallynotbatman.com/joomla/administrator/index.php?option=com_extplorer&tmpl=component",
     "context": "Referrer on the 3791.exe upload (Joomla eXtplorer file manager)"},
    {"type": "url", "value": "http://imreallynotbatman.com/joomla/administrator/index.php", "context": "Login endpoint hit by the brute force"},
    {"type": "filename", "value": "3791.exe", "context": "Executable uploaded to the web server (75.83 KB)"},
    {"type": "filename", "value": "agent.php", "context": "Second file in the same multipart upload"},
    {"type": "filename", "value": "Miranda Tate unveiled.dotm", "context": "Macro-enabled Word template on USB"},
    {"type": "filename", "value": "20429.vbs", "context": "VBScript payload run by wscript.exe"},
    {"type": "filename", "value": "# DECRYPT MY FILES #.vbs", "context": "Script on Bob Smith's desktop launched by osk.exe"},
    {"type": "path", "value": "C:\\Users\\bob.smith.WAYNECORPINC\\AppData\\Roaming\\{35ACA89F-933F-6A5D-2776-A3589FB99832}\\osk.exe",
     "context": "Ransomware executable masquerading as the On-Screen Keyboard"},
    {"type": "path", "value": "C:\\Users\\bob.smith.WAYNECORPINC\\AppData\\Roaming\\20429.vbs", "context": "VBScript location in the command line"},
    {"type": "account", "value": "admin", "context": "Joomla account targeted by the brute force"},
    {"type": "credential", "value": "batman", "context": "Guessed Joomla administrator password"},
    {"type": "account", "value": "WAYNECORPINC\\bob.smith", "context": "User context of the macro and ransomware processes"},
    {"type": "user-agent", "value": "Python-urllib/2.7", "context": "Brute-force tool user agent"},
    {"type": "process", "value": "WINWORD.EXE > cmd.exe (PID 3884) > wscript.exe", "context": "Macro execution chain"},
    # Added from the public dataset: the report lists no hashes and does not cover these stages.
    {"type": "md5", "value": "AAE3F5A29935E6ABCC2C2754D12A9AF0", "context": "3791.exe as executed on we1149srv (Sysmon EventCode 1)", "added": True},
    {"type": "sha256", "value": "EC78C938D8453739CA2A370B9C275971EC46CAF6E479DE2B2D04E97CC47FA45D", "context": "3791.exe as executed on we1149srv", "added": True},
    {"type": "md5", "value": "EE0828A4E4C195D97313BFC7D4B531F1", "context": "Masquerading osk.exe on we8105desk", "added": True},
    {"type": "sha256", "value": "37397F8D8E4B3731749094D7B7CD2CF56CACB12DD69E0131F07DD78DFF6F262B", "context": "Masquerading osk.exe on we8105desk", "added": True},
    {"type": "domain", "value": "prankglassinebracket.jumpingcrab.com", "context": "Host the web server fetched the defacement image from (port 1337, 23.22.63.114)", "added": True},
    {"type": "filename", "value": "poisonivy-is-coming-for-you-batman.jpeg", "context": "Image fetched by the web server during the defacement", "added": True},
    {"type": "domain", "value": "cerberhhyed5frqa.xmfir0.win", "context": "Queried in DNS at 17:15:12 UTC on 24 Aug 2016, the second the ransom-note script ran", "added": True},
]

FINDINGS = [
    {
        "id": "f1", "n": 1, "title": "Uploaded malicious executable", "attack": "A",
        "answer": "3791.exe was uploaded to the web server 192.168.250.70",
        "techniques": ["T1105"],
        "spl": """index=botsv1 sourcetype=stream:http
http_method=POST
dest_ip="192.168.250.70"
part_filename{}=*
| search part_filename{}=*.exe OR part_filename{}=*.dll OR part_filename{}=*.php OR part_filename{}=*.jsp
| eval Upload_Size_KB = round(bytes_in/1024, 2)
| eval Response_Code = status
| table _time, src_ip, src_port, dest_ip, dest_port, http_method, uri_path,
    part_filename{}, http_content_type, Upload_Size_KB, Response_Code,
    http_user_agent, cookie, http_referrer, site
| sort _time""",
        "components": [
            ["index=botsv1", "Searches the BOTS v1 dataset"],
            ["sourcetype=stream:http", "Splunk Stream keeps full HTTP requests including POST bodies"],
            ["http_method=POST", "File uploads must use POST; GET cannot carry file data"],
            ["dest_ip=\"192.168.250.70\"", "The web server under attack"],
            ["part_filename{}=*.exe", "Stream parses multipart uploads; this field holds the uploaded file names"],
            ["Upload_Size_KB", "A non-zero size shows a real executable, not an empty probe"],
            ["Response_Code", "200/201 would confirm the upload was accepted"],
            ["http_user_agent", "May reveal the attack tool"],
            ["uri_path", "Shows which endpoint accepted the upload"],
        ],
        "results": [
            ["_time", "2016-08-10 21:52:47.035"],
            ["dest_ip : dest_port", "192.168.250.70 : 80"],
            ["http_method", "POST"],
            ["part_filename{}", "3791.exe, agent.php"],
            ["http_content_type", "text/html"],
            ["Upload_Size_KB", "75.83"],
            ["http_user_agent", "Mozilla/5.0 (Windows NT 6.1; WOW64; Trident/7.0; rv:11.0) like Gecko"],
            ["http_referrer", "http://imreallynotbatman.com/joomla/administrator/index.php?option=com_extplorer&tmpl=component"],
            ["site", "imreallynotbatman.com"],
        ],
        "evidence": [
            "part_filename{} shows 3791.exe, the uploaded executable.",
            "The upload happened after the successful login, which fixes the order of events.",
            "Upload_Size_KB is non-zero (75.83 KB), so this was a real file, not a probe.",
            "The referrer is the Joomla eXtplorer component inside the administrator panel.",
        ],
        "notes": [
            "The src_ip and Response_Code columns are empty in the report's result table, so the report's statement "
            "that \"HTTP 200 confirms the upload\" is not shown by its own screenshot.",
            "Added from the dataset: the JSON export carries the client address in c_ip, which is 40.80.148.42.",
        ],
        "recheck": {"key": "finding1", "match": "3791.exe and agent.php at 2016-08-10T21:52:47.035Z, 77,648 bytes in (75.83 KB)"},
    },
    {
        "id": "f2", "n": 2, "title": "Successfully guessed password", "attack": "A",
        "answer": "\"batman\" was the guessed password; it is the only value seen twice",
        "techniques": ["T1110.001"],
        "spl": """index=botsv1 sourcetype=stream:http
dest_ip="192.168.250.70"
http_method=POST
form_data=*passwd*
| rex field=form_data "passwd=(?<password>[^&]+)"
| rex field=form_data "username=(?<username>[^&]+)"
| rex field=form_data "user=(?<user>[^&]+)"
| eval extracted_user = coalesce(username, user, "unknown")
| stats count as Attempt_Count,
    values(src_ip) as Source_IPs,
    values(extracted_user) as Target_Usernames,
    values(uri_path) as Login_Endpoints,
    values(status) as HTTP_Response_Codes,
    earliest(_time) as First_Attempt,
    latest(_time) as Last_Attempt
    by password
| eval Time_Span_Seconds = Last_Attempt - First_Attempt
| eval Password_Status = case(
    Attempt_Count > 1, "SUCCESS - Used multiple times (authenticated then reused)",
    Attempt_Count == 1, "FAILED - Single attempt only"
)
| sort - Attempt_Count
| head 20""",
        "components": [
            ["form_data=*passwd*", "Keeps form submissions that carry a password field"],
            ["rex ... passwd=(?<password>...)", "Pulls the password out of the URL-encoded form body"],
            ["rex ... username=", "Pulls out the targeted account"],
            ["stats count ... by password", "Counts how often each password appears"],
            ["values(status)", "HTTP response codes"],
            ["Password_Status", "Labels why a count above 1 means success"],
            ["sort - Attempt_Count", "Puts the most-used password first"],
        ],
        "results": [
            ["Search", "413 events, 20 rows shown"],
            ["password", "batman"],
            ["Attempt_Count", "2"],
            ["Source_IPs", "23.22.63.114, 40.80.148.42"],
            ["Target_Usernames", "admin"],
            ["Login_Endpoints", "/joomla/administrator/index.php"],
            ["HTTP_Response_Codes", "303"],
            ["First_Attempt", "1470865593.689288 (2016-08-10 21:46:33 UTC)"],
            ["Last_Attempt", "1470865685.858372 (2016-08-10 21:48:05 UTC)"],
            ["Time_Span_Seconds", "92.169084"],
            ["Next rows", "2222, 2112, 1212, 222222, 112233: each Attempt_Count 1, FAILED"],
        ],
        "evidence": [
            "In a brute force each wrong password is tried once and the tool moves on.",
            "A working password appears again when the attacker logs in with it.",
            "\"batman\" has Attempt_Count 2 and is the only password above 1.",
            "The second use came from a different address (40.80.148.42) 92 seconds after the first.",
            "The word fits the target: Wayne Enterprises is the Batman company, which points to a tailored wordlist.",
        ],
        "notes": [
            "Every attempt, including both \"batman\" requests, returned HTTP 303, so the status code alone does not "
            "separate success from failure here. The repeat-use logic is what carries the finding.",
        ],
        "recheck": {"key": "finding2", "match": "batman is the only password seen twice, from 23.22.63.114 and 40.80.148.42"},
    },
    {
        "id": "f3", "n": 3, "title": "Number of unique passwords attempted", "attack": "A",
        "answer": "412 unique passwords in 413 login attempts",
        "techniques": ["T1110.001"],
        "spl": """index=botsv1 sourcetype=stream:http
dest_ip="192.168.250.70"
http_method=POST
form_data=*passwd*
| rex field=form_data "passwd=(?<password>[^&]+)"
| rex field=form_data "username=(?<username>[^&]+)"
| eventstats dc(password) as Total_Unique_Passwords
| eventstats count as Total_Attempts
| stats dc(password) as Unique_Passwords_Attempted,
    count as Total_Login_Attempts,
    values(username) as Target_Accounts,
    dc(src_ip) as Unique_Source_IPs,
    values(src_ip) as Attacker_IPs,
    values(http_user_agent) as Tools_Used,
    earliest(_time) as Attack_Start,
    latest(_time) as Attack_End
| eval Attack_Duration_Seconds = Attack_End - Attack_Start
| eval Attack_Duration_Minutes = round(Attack_Duration_Seconds / 60, 2)
| eval Attempts_Per_Second = round(Total_Login_Attempts / Attack_Duration_Seconds, 2)
| eval Attack_Type = case(
    Unique_Passwords_Attempted > 100, "Dictionary Attack - Large wordlist",
    Unique_Passwords_Attempted > 50, "Dictionary Attack - Medium wordlist",
    Unique_Passwords_Attempted > 10, "Automated Brute Force",
    Unique_Passwords_Attempted > 5, "Possible Automation",
    true(), "Manual Attempts"
)
| eval Would_Lockout_Prevent = if(Unique_Passwords_Attempted > 5, "YES - Account lockout after 5 attempts would have blocked this attack", "NO")""",
        "components": [
            ["dc(password)", "Distinct count: unique passwords only"],
            ["values(http_user_agent)", "May reveal the attack tool"],
            ["Attempts_Per_Second", "Speed: a high rate shows automation"],
            ["Attack_Duration_Minutes", "Total attack time"],
            ["Attack_Type", "Classifies the attack by volume"],
            ["Would_Lockout_Prevent", "Shows a lockout policy would have stopped it"],
            ["dc(src_ip)", "Number of source addresses"],
        ],
        "results": [
            ["Unique_Passwords_Attempted", "412"],
            ["Total_Login_Attempts", "413"],
            ["Target_Accounts", "admin"],
            ["Unique_Source_IPs", "2"],
            ["Attacker_IPs", "23.22.63.114, 40.80.148.42"],
            ["Tools_Used", "Python-urllib/2.7; Mozilla/5.0 (Windows NT 6.1; WOW64; Trident/7.0; rv:11.0) like Gecko"],
            ["Attack_Start", "1470865521.226439 (2016-08-10 21:45:21 UTC)"],
            ["Attack_End", "1470865685.858372 (2016-08-10 21:48:05 UTC)"],
            ["Attack_Duration_Seconds", "164.631933"],
            ["Attack_Duration_Minutes", "2.74"],
            ["Attempts_Per_Second", "2.51"],
            ["Attack_Type", "Dictionary Attack - Large wordlist"],
            ["Would_Lockout_Prevent", "YES - Account lockout after 5 attempts would have blocked this attack"],
        ],
        "evidence": [
            "dc() gives 412 unique passwords.",
            "412 passwords means a substantial dictionary.",
            "2.51 attempts per second is machine speed, and the tool identifies itself as Python-urllib/2.7.",
            "A lockout after 5 failures would have stopped the attack long before \"batman\".",
        ],
        "notes": [
            "The report's text says the result confirms a single source address; its own table shows "
            "Unique_Source_IPs = 2. The brute force came from 23.22.63.114 and the one browser login from 40.80.148.42.",
        ],
        "recheck": {"key": "finding3", "match": "412 unique of 413 POSTs; 412 from 23.22.63.114 with Python-urllib/2.7"},
    },
    {
        "id": "f4", "n": 4, "title": "File server IP address", "attack": "B",
        "answer": "192.168.250.20 (we9041srv)",
        "techniques": ["T1021.002"],
        "spl": """index=botsv1 sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
host="we8105desk"
EventCode=3
DestinationPort=445
| eval Connection_Time = strftime(_time, "%Y-%m-%d %H:%M:%S")
| eval Process_Name = mvindex(split(Image, "\\\\"), -1)
| stats count as Total_SMB_Connections,
    dc(DestinationPort) as Unique_Ports,
    values(Image) as Initiating_Processes,
    values(Process_Name) as Process_Names,
    values(User) as User_Accounts,
    values(SourceIp) as Source_IPs,
    values(SourcePort) as Source_Ports,
    values(Protocol) as Protocols,
    earliest(_time) as First_Connection,
    latest(_time) as Last_Connection
    by DestinationIp, DestinationHostname
| eval Connection_Duration_Seconds = Last_Connection - First_Connection
| eval Connection_Duration_Minutes = round(Connection_Duration_Seconds / 60, 2)
| eval Connections_Per_Minute = round(Total_SMB_Connections / (Connection_Duration_Minutes + 0.1), 2)
| eval Behavior_Analysis = case(
    Total_SMB_Connections > 500, "CRITICAL - Mass file server access (ransomware encryption)",
    Total_SMB_Connections > 100, "HIGH - Abnormal SMB volume",
    Total_SMB_Connections > 50, "MEDIUM - Elevated SMB activity",
    Total_SMB_Connections > 20, "LOW - Above normal",
    true(), "NORMAL - Typical user activity"
)
| sort - Total_SMB_Connections
| head 10""",
        "components": [
            ["EventCode=3", "Sysmon network connection events with process context"],
            ["DestinationPort=445", "SMB, used for Windows file sharing"],
            ["host=\"we8105desk\"", "Connections from the infected workstation"],
            ["values(Image)", "Which process made the connections"],
            ["Connections_Per_Minute", "Speed of the activity"],
            ["Behavior_Analysis", "Classifies the volume against a baseline"],
            ["sort - Total_SMB_Connections", "Highest count first"],
        ],
        "results": [
            ["Row 1", "192.168.250.20 / we9041srv: 25 connections, 1 port, Image System, NT AUTHORITY\\SYSTEM, from 192.168.250.100, tcp"],
            ["Row 1 window", "First 1472054780, last 1472062882 (8102 s, 135.03 min), 0.19 per minute, \"LOW - Above normal\""],
            ["Row 2", "192.168.250.20 / WE9041SRV: 5 connections, 1 port, Image System, from 192.168.250.100, tcp"],
            ["Row 2 window", "First 1470866068, last 1470867867 (1799 s, 29.98 min), 0.17 per minute, \"NORMAL - Typical user activity\""],
        ],
        "evidence": [
            "The only SMB destination from we8105desk is 192.168.250.20, named we9041srv.",
            "The source address 192.168.250.100 is the infected workstation.",
            "Row 1's window (24 Aug 2016 16:06 to 18:21 UTC) covers the encryption period.",
        ],
        "notes": [
            "The report's text describes this result as \"CRITICAL\" mass access at hundreds of connections per minute. "
            "Its own result table shows 25 and 5 connections at 0.19 and 0.17 per minute, labelled LOW and NORMAL by "
            "the query's thresholds. The IP answer stands; the volume claim does not.",
            "The initiating image is System (kernel SMB client), so this query cannot tie the connections to osk.exe.",
        ],
        "recheck": {"key": "finding4", "match": "192.168.250.20: 25 (we9041srv) + 5 (WE9041SRV) connections on 445"},
    },
    {
        "id": "f5", "n": 5, "title": "PDF files encrypted on the file server", "attack": "B",
        "answer": "257 unique PDF files",
        "techniques": ["T1486"],
        "spl": """index=botsv1 EventCode=5145 Relative_Target_Name="*.pdf" host="we9041srv"
| stats dc(Relative_Target_Name) as Unique_PDFs_Encrypted,
    count as Total_Access_Operations, values(Share_Name) as Share_Accessed,
    values(Account_Name) as User_Account, values(Source_Address) as Source_IP
| eval Evidence = "Network share file access during ransomware encryption\"""",
        "components": [
            ["EventCode=5145", "Windows Security event for network share object access"],
            ["Relative_Target_Name=\"*.pdf\"", "PDF files touched on the share"],
            ["host=\"we9041srv\"", "The file server"],
            ["dc(Relative_Target_Name)", "Distinct PDF files"],
            ["values(Source_Address)", "Which machine touched them"],
        ],
        "results": [
            ["Unique_PDFs_Encrypted", "257"],
            ["Total_Access_Operations", "525"],
            ["Share_Accessed", "\\\\*\\fileshare"],
            ["User_Account", "bob.smith"],
            ["Source_IP", "192.168.250.100"],
        ],
        "evidence": [
            "257 distinct PDF files were accessed on the share.",
            "The access came from 192.168.250.100 (we8105desk) as bob.smith.",
            "525 operations for 257 files fits a read-encrypt-write pattern of several operations per file.",
        ],
        "notes": [
            "5145 records share access, not encryption itself; \"257 encrypted\" is an inference from access during "
            "the ransomware window. Not re-checked: the Windows Security export is 4 GB.",
        ],
        "recheck": None,
    },
    {
        "id": "f6", "n": 6, "title": "Text files encrypted on Bob's workstation", "attack": "B",
        "answer": "410 unique .txt files, changed by osk.exe running from AppData",
        "techniques": ["T1036", "T1036.005", "T1070.006", "T1486"],
        "spl": """index=botsv1 sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
host="we8105desk"
EventCode=2
TargetFilename="*.txt"
Image="*\\\\AppData\\\\Roaming\\\\*\\\\osk.exe"
| eval Process_Name = mvindex(split(Image, "\\\\"), -1)
| eval File_Name = mvindex(split(TargetFilename, "\\\\"), -1)
| eval Full_Process_Path = Image
| eval Legitimate_OSK_Path = "C:\\\\Windows\\\\System32\\\\osk.exe"
| eval Is_Masquerading = if(Image != Legitimate_OSK_Path, "YES - Running from wrong location", "NO")
| rex field=Image "\\\\\\\\(?<GUID_Folder>\\{[A-F0-9\\-]+\\})\\\\\\\\"
| stats dc(TargetFilename) as Unique_Text_Files_Encrypted,
    count as Total_Timestamp_Modifications,
    values(Image) as Ransomware_Full_Path,
    values(Process_Name) as Process_Name_Used,
    values(User) as User_Context,
    values(Computer) as Affected_Host,
    values(GUID_Folder) as Malware_GUID_Folder,
    values(Is_Masquerading) as Masquerading_Detected,
    earliest(_time) as Encryption_Start,
    latest(_time) as Encryption_End
| eval Encryption_Duration_Seconds = Encryption_End - Encryption_Start
| eval Encryption_Duration_Minutes = round(Encryption_Duration_Seconds / 60, 2)
| eval Files_Per_Second = round(Unique_Text_Files_Encrypted / Encryption_Duration_Seconds, 2)
| eval MITRE_Techniques = "T1036 (Masquerading) + T1070.006 (Timestomp) + T1486 (Data Encrypted)"
| eval Evidence_Summary = "Process osk.exe running from AppData\\\\Roaming\\\\{GUID}\\\\ instead of System32 = MALWARE. EventCode 2 = Timestamp modification during encryption."
| eval Why_Not_EventCode_5145 = "EventCode 5145 returned only 6 Nessus temp files (nessus_*.txt), not user documents. EventCode 2 directly shows file modification by ransomware process.\"""",
        "components": [
            ["EventCode=2", "File creation time changed (timestomping)"],
            ["host=\"we8105desk\"", "Bob Smith's workstation"],
            ["Image=\"*\\\\osk.exe\"", "The ransomware executable"],
            ["Legitimate_OSK_Path", "Where the real osk.exe lives"],
            ["Is_Masquerading", "Flags the evasion technique"],
            ["rex ... GUID_Folder", "Extracts the random GUID folder name"],
            ["dc(TargetFilename)", "Distinct files with changed timestamps"],
            ["Why_Not_EventCode_5145", "Records why the first approach was wrong"],
        ],
        "results": [
            ["Unique_Text_Files_Encrypted", "410"],
            ["Total_Timestamp_Modifications", "410"],
            ["Ransomware_Full_Path", "C:\\Users\\bob.smith.WAYNECORPINC\\AppData\\Roaming\\{35ACA89F-933F-6A5D-2776-A3589FB99832}\\osk.exe"],
            ["Process_Name_Used", "osk.exe"],
            ["Affected_Host", "we8105desk.waynecorpinc.local"],
            ["Malware_GUID_Folder", "{35ACA89F-933F-6A5D-2776-A3589FB99832}"],
            ["Masquerading_Detected", "YES - Running from wrong location"],
            ["Encryption_Start", "1472058271 (2016-08-24 17:04:31 UTC)"],
            ["Encryption_End", "1472058601 (2016-08-24 17:10:01 UTC)"],
            ["Encryption_Duration", "330 seconds (5.50 minutes)"],
            ["Files_Per_Second", "1.24"],
        ],
        "evidence": [
            "EventCode 2 records a change to a file's creation time, which this ransomware does as it encrypts.",
            "osk.exe runs from AppData\\Roaming\\{GUID}\\ instead of C:\\Windows\\System32.",
            "The GUID-named folder is random, a common way to hide malware.",
            "Using the On-Screen Keyboard's name is masquerading (T1036).",
            "410 unique text files had their timestamps changed by that process.",
        ],
        "notes": [
            "An earlier EventCode 5145 query returned only 6 files: Nessus scanner temporary files "
            "(nessus_4UC962OK.TXT, nessus_IQK9FYH1.TXT, nessus_OCREA4YZ.TXT, nessus_VPG2T4UF.TXT, "
            "nessus_task_listY42QJDIQ.TXT, nessus_SFBBT7QA.txt), not user documents.",
            "The report's section 1.2 still says \"6 TXT via ADMIN$\"; its assets table and this finding say 410. "
            "410 is the figure backed by a query.",
            "A changed creation time is strong evidence of the ransomware touching a file, but it is not proof that "
            "each file was encrypted.",
        ],
        "recheck": {"key": "finding6", "match": "410 unique .txt files, 410 events, 17:04:31 to 17:10:01 UTC"},
    },
    {
        "id": "f7", "n": 7, "title": "VBScript execution chain", "attack": "B",
        "answer": "Parent process ID 3884 (cmd.exe); script 20429.vbs",
        "techniques": ["T1059.005", "T1566.001"],
        "spl": """index=botsv1 sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
host="we8105desk" EventCode=1
(Image="*\\\\wscript.exe" OR Image="*\\\\cscript.exe")
| rex field=CommandLine "(?<Script_Filename>[^\\\\\\\\\\"]+\\.vbs)"
| eval Parent_Process = mvindex(split(ParentImage, "\\\\"), -1)
| table _time, User, ParentProcessId, Parent_Process, ParentImage,
    Image, Script_Filename, CommandLine
| sort _time""",
        "components": [
            ["EventCode=1", "Sysmon process creation"],
            ["Image=*\\\\wscript.exe OR *\\\\cscript.exe", "Windows Script Host processes"],
            ["rex ... Script_Filename", "Pulls the .vbs name from the command line"],
            ["Parent_Process", "Short name of the parent"],
        ],
        "results": [
            ["Rows", "8 script host processes"],
            ["Rows 1-6", "cscript.exe /nologo C:\\Windows\\TEMP\\<GUID>.vbs, parent mms_mini.exe (Acronis), NT AUTHORITY\\SYSTEM (10 and 24 Aug)"],
            ["2016-08-24 16:43:21", "WAYNECORPINC\\bob.smith; ParentProcessId 3884; parent C:\\Windows\\SysWOW64\\cmd.exe; image C:\\Windows\\SysWOW64\\wscript.exe; script 20429.vbs"],
            ["CommandLine", "\"C:\\Windows\\System32\\WScript.exe\" \"C:\\Users\\bob.smith.WAYNECORPINC\\AppData\\Roaming\\20429.vbs\""],
            ["2016-08-24 17:15:12", "WAYNECORPINC\\bob.smith; ParentProcessId 3588; parent osk.exe (AppData GUID folder); wscript.exe; script # DECRYPT MY FILES #.vbs on the desktop"],
        ],
        "evidence": [
            "WINWORD.EXE opened Miranda Tate unveiled.dotm and its VBA macro started cmd.exe.",
            "cmd.exe (process ID 3884) started wscript.exe.",
            "wscript.exe ran 20429.vbs from the user's AppData\\Roaming folder.",
            "The six SYSTEM cscript rows belong to Acronis backup software and are not part of the attack.",
            "This is the macro pattern described by ATT&CK T1059.005.",
        ],
        "notes": [
            "The report's text says 20429.vbs ran from the Temp directory; the command line in its own table shows "
            "AppData\\Roaming.",
            "The table shows cmd.exe as the parent; the WINWORD.EXE step comes from the report's narrative, not from "
            "a row in this result.",
        ],
        "recheck": {"key": "finding7", "match": "PID 3884 cmd.exe > wscript.exe 20429.vbs at 2016-08-24T16:43:21Z"},
    },
]

KEY_FINDINGS = [
    "3791.exe uploaded to 192.168.250.70 by HTTP POST",
    "\"batman\" guessed; it appears twice in the authentication logs",
    "412 unique passwords attempted",
    "File server 192.168.250.20 found from SMB connections from the infected workstation",
    "257 PDF documents encrypted on we9041srv",
    "410 text files encrypted on we8105desk by osk.exe",
    "20429.vbs run by wscript.exe with parent cmd.exe (PID 3884)",
    "Ransomware masqueraded as osk.exe running from AppData",
    "Zero alerts from existing controls during either attack",
]

# Kill chain. "finding" links a stage to a finding; "added" stages are not in the report.
TIMELINE = [
    {"id": "recon", "stage": "Reconnaissance", "title": "Vulnerability scan of the web server", "attack": "A",
     "when": "2016-08-10 21:36 to 22:22 UTC", "technique": "T1595.002", "finding": None, "added": True,
     "summary": "15,894 HTTP events from 40.80.148.42 to 192.168.250.70 carry the Acunetix scanner signature in the user agent or headers.",
     "source": "results/recheck.json (BOTS v1 stream:http)"},
    {"id": "brute", "stage": "Credential access", "title": "Brute force against the Joomla admin login", "attack": "A",
     "when": "2016-08-10 21:45:21 to 21:48:05 UTC", "technique": "T1110.001", "finding": "f3",
     "summary": "412 unique passwords in 413 POSTs over 164.6 seconds (2.51 per second) from 23.22.63.114, user agent Python-urllib/2.7."},
    {"id": "login", "stage": "Credential access", "title": "Successful login with \"batman\"", "attack": "A",
     "when": "2016-08-10 21:48:05 UTC", "technique": "T1110.001", "finding": "f2",
     "summary": "\"batman\" was tried at 21:46:33 by the tool, then used again from 40.80.148.42 with a browser user agent."},
    {"id": "upload", "stage": "Command and control", "title": "Executable uploaded through the CMS", "attack": "A",
     "when": "2016-08-10 21:52:47 UTC", "technique": "T1105", "finding": "f1",
     "summary": "3791.exe (75.83 KB) and agent.php posted to 192.168.250.70 through the eXtplorer component."},
    {"id": "deface", "stage": "Impact", "title": "Website defacement", "attack": "A",
     "when": "2016-08-10 22:06 and 22:13 UTC", "technique": "T1491.002", "finding": None, "added": True,
     "summary": "The web server fetched poisonivy-is-coming-for-you-batman.jpeg from prankglassinebracket.jumpingcrab.com:1337 (23.22.63.114). The report does not cover the defacement.",
     "source": "results/recheck.json (BOTS v1 stream:http)"},
    {"id": "macro", "stage": "Initial access and execution", "title": "USB macro document runs a VBScript", "attack": "B",
     "when": "2016-08-24 16:43:21 UTC", "technique": "T1059.005", "finding": "f7",
     "summary": "Miranda Tate unveiled.dotm from USB; macro started cmd.exe (PID 3884), which ran wscript.exe with 20429.vbs."},
    {"id": "local", "stage": "Stealth and impact", "title": "Masquerading osk.exe encrypts local files", "attack": "B",
     "when": "2016-08-24 17:04:31 to 17:10:01 UTC", "technique": "T1036.005", "finding": "f6",
     "summary": "osk.exe from AppData\\Roaming\\{35ACA89F-...}\\ changed the creation time of 410 .txt files in 330 seconds."},
    {"id": "smb", "stage": "Lateral movement", "title": "SMB to the file server", "attack": "B",
     "when": "2016-08-24 16:06 to 18:21 UTC", "technique": "T1021.002", "finding": "f4",
     "summary": "we8105desk (192.168.250.100) made 25 SMB connections to 192.168.250.20 (we9041srv) in that window."},
    {"id": "server", "stage": "Impact", "title": "PDFs on the file server encrypted", "attack": "B",
     "when": "24 Aug 2016 (time not shown in the report)", "technique": "T1486", "finding": "f5",
     "summary": "257 unique PDF files on \\\\*\\fileshare accessed 525 times by bob.smith from 192.168.250.100."},
    {"id": "note", "stage": "Impact", "title": "Ransom note script and Cerber DNS lookup", "attack": "B",
     "when": "2016-08-24 17:15:12 UTC", "technique": "T1486", "finding": "f7", "added": True,
     "summary": "osk.exe started wscript.exe with \"# DECRYPT MY FILES #.vbs\" (in the report's table). In the same second the network asked DNS for cerberhhyed5frqa.xmfir0.win (added from the dataset; the report never names the family).",
     "source": "Report finding 7 table; results/recheck.json (BOTS v1 stream:dns)"},
]

RECOMMENDATIONS = {
    "Immediate (0 to 48 hours)": [
        "Isolate the affected systems: we8105desk, we9041srv, 192.168.250.70",
        "Deploy the detection rules from the report to the SIEM",
        "Force a password reset for all accounts, privileged accounts first",
        "Start backup restoration after checking backup integrity",
    ],
    "Short term (1 to 4 weeks)": [
        "Account lockout: 15 minutes after 5 failed attempts",
        "MFA for all web applications",
        "Disable macros from external or untrusted sources by Group Policy",
        "USB device control with an allow-list",
        "File upload validation that blocks executable types",
    ],
    "Strategic (1 to 6 months)": [
        "EDR with behavioural analysis and process-chain monitoring",
        "Network segmentation between workstations and servers",
        "Offline, air-gapped backups with weekly restoration testing",
        "Security awareness training on phishing and removable media",
        "Application allow-listing to stop unauthorised executables",
        "Process monitoring to catch masquerading (executables in the wrong path)",
    ],
}

GAPS = [
    ["No account lockout", "412 brute-force attempts", "5-failure lockout for 15 minutes"],
    ["No upload validation", "Malware staging", "Magic byte, extension and AV scanning"],
    ["Macros enabled", "Initial execution", "Disable external or unsigned macros"],
    ["No USB control", "Delivery bypass", "Block or audit removable media"],
    ["No application allow-listing", "Masquerading success", "Path-based executable restrictions"],
    ["No network segmentation", "Lateral movement", "VLAN separation of workstations and servers"],
    ["No offline backups", "Recovery impossible", "Air-gapped 3-2-1 backup strategy"],
]

D3FEND = [
    ["T1110.001", "D3-AL", "Account Locking", "5 failures = 15-minute lockout"],
    ["T1110.001", "D3-MFA", "Multi-Factor Auth", "TOTP or hardware tokens; a password alone is not enough"],
    ["T1105", "D3-FCR", "File Content Rules", "WAF magic-byte inspection; detect executables by content"],
    ["T1566.001", "D3-ACH", "App Hardening", "GPO: block macros from external sources"],
    ["T1566.001", "D3-RMC", "Removable Media Control", "Block or audit USB storage"],
    ["T1059.005", "D3-MAC", "Mandatory Access Control", "ASR: block Office from creating child processes"],
    ["T1036.005", "D3-EAL", "Executable Allow Listing", "Allow system binaries by path; block user directories"],
    ["T1021.002", "D3-NI", "Network Isolation", "VLAN segmentation; workstations cannot reach servers directly"],
    ["T1486", "D3-BA", "Backup", "Air-gapped 3-2-1 backups with weekly restore tests"],
]

# Detection translator: report rule -> Sigma file, KQL file, the finding that motivated it.
RULES = [
    {"n": 1, "title": "Executable upload via HTTP POST", "technique": "T1105", "level": "High",
     "trigger": "Executable or script extension in a POSTed file name", "finding": "f1", "file": "01_exe_upload_http_post",
     "case_value": "Would match the 3791.exe upload at 21:52:47 UTC (part_filename ends in .exe)."},
    {"n": 2, "title": "Web application brute force", "technique": "T1110.001", "level": "High",
     "trigger": "More than 5 distinct passwords from one source in 10 minutes", "finding": "f3", "file": "02_web_bruteforce_unique_passwords",
     "case_value": "23.22.63.114 sent 412 distinct passwords in about 165 seconds, so the threshold is crossed within the first few seconds."},
    {"n": 3, "title": "System binary name from the wrong path", "technique": "T1036.005", "level": "High",
     "trigger": "osk.exe, cmd.exe and similar names outside System32/SysWOW64", "finding": "f6", "file": "03_system_binary_wrong_path",
     "case_value": "Would match osk.exe in AppData\\Roaming\\{35ACA89F-933F-6A5D-2776-A3589FB99832}\\."},
    {"n": 4, "title": "Mass timestamp modification", "technique": "T1070.006", "level": "Critical",
     "trigger": "More than 50 Sysmon EventID 2 events per host in 5 minutes from a user-writable folder", "finding": "f6", "file": "04_mass_timestomp",
     "case_value": "410 events in 330 seconds is about 62 per 5 minutes on average. The report's claim of 12 minutes to respond does not fit: the local files were done in 5.5 minutes."},
    {"n": 5, "title": "Office spawning a script interpreter", "technique": "T1059.005", "level": "High",
     "trigger": "WINWORD/EXCEL/POWERPNT/OUTLOOK starting cmd, PowerShell, wscript, cscript or mshta", "finding": "f7", "file": "05_office_spawns_script_interpreter",
     "case_value": "Would match WINWORD.EXE starting cmd.exe, the earliest point in the chain, before any encryption."},
]

RULE_CHANGES = [
    "Rules 2 and 4 used the retired Sigma v1 aggregation syntax (\"| count(...) by ... > N\"), which current pySigma "
    "rejects. They are rewritten as Sigma v2 correlation rules (value_count and event_count).",
    "The report's rule IDs were placeholder patterns (a1b2c3d4-...); each rule now has a random UUID.",
    "Status changed from stable to experimental: none of the rules has been tested against live data.",
    "Rule 3 tag changed from attack.defense-evasion to attack.stealth: pySigma's ATT&CK validator rejects "
    "attack.defense-evasion against ATT&CK 20.1.",
    "Rules 3 and 5 use the standard process_creation category and rule 4 uses file_change, so pipelines can map them; "
    "rule 1's non-standard \"proxy / splunk_stream\" logsource became \"webserver / splunk_stream\".",
    "Rule 5 level lowered from critical to high to leave critical for the impact-stage rule.",
]

# 2026 update. Accessed 1 December 2026. "checked" says how each claim was verified:
# "data" = read from the machine-readable source in this session;
# "search" = taken from search-engine summaries of the cited pages (primary pages could not be fetched here).
UPDATES_2026 = [
    {
        "id": "attack-v19", "topic": "ATT&CK changed under the report's mapping",
        "what": "ATT&CK v19 (28 April 2026) split Defense Evasion into two tactics, Stealth (TA0005) and Defense "
                "Impairment (TA0112). In the current Enterprise ATT&CK 20.1 (5 November 2026) the report's "
                "T1036, T1036.005 and T1070.006 all sit under Stealth, and pySigma rejects the old "
                "attack.defense-evasion tag when validated against 20.1.",
        "report_link": "Updates the report's TTP table and Navigator layer (section 4).",
        "effect": "strengthens",
        "checked": "data",
        "sources": [
            {"label": "MITRE ATT&CK, Updates - April 2026", "url": "https://attack.mitre.org/resources/updates/updates-april-2026/"},
            {"label": "Enterprise ATT&CK 20.1 STIX", "url": "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-20.1.json"},
        ],
    },
    {
        "id": "cerber", "topic": "Cerber moved from macros to server exploits",
        "what": "In November 2023 a Cerber variant (C3RB3R) was deployed through CVE-2023-22518, an improper "
                "authorisation flaw in on-premises Atlassian Confluence. CISA added the CVE to the Known Exploited "
                "Vulnerabilities catalogue on 7 November 2023 with known ransomware use. Researchers reported "
                "Windows and Linux variants.",
        "report_link": "The report's macro and USB controls stay valid, but the same family now arrives through "
                       "unpatched internet-facing applications, so patching exposed servers belongs beside them.",
        "effect": "strengthens",
        "checked": "data (KEV entry); search (variant details)",
        "sources": [
            {"label": "CISA KEV entry CVE-2023-22518 (cisagov/kev-data, catalogue 2026.11.30)", "url": "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"},
            {"label": "Trend Micro, Cerber ransomware exploits CVE-2023-22518", "url": "https://www.trendmicro.com/en/research/23/k/cerber-ransomware-exploits-cve-2023-22518.html"},
            {"label": "SentinelOne, C3RB3R ransomware: ongoing exploitation of CVE-2023-22518", "url": "https://www.sentinelone.com/de/blog/c3rb3r-ransomware-ongoing-exploitation-of-cve-2023-22518-targets-unpatched-confluence-servers/"},
        ],
    },
    {
        "id": "joomla", "topic": "Joomla now falls to unauthenticated bugs, not only weak passwords",
        "what": "CVE-2023-23752 (Joomla 4.0.0 to 4.2.7, fixed in 4.2.8) let unauthenticated users read web-service "
                "endpoints; SANS ISC saw it exploited in honeypots in March 2023 and CISA added it to KEV on "
                "8 January 2024. In 2026 CISA added two Joomla extension flaws that allow unauthenticated file "
                "upload and code execution: JCE (CVE-2026-48907, added 16 June 2026) and Joomlack Page Builder "
                "(CVE-2026-56290, added 7 July 2026).",
        "report_link": "Lockout and MFA would not stop an unauthenticated upload. Keeps the report's upload "
                       "validation recommendation and adds prompt patching of the CMS and its extensions.",
        "effect": "strengthens",
        "checked": "data (KEV entries); search (SANS ISC)",
        "sources": [
            {"label": "CISA KEV entries CVE-2023-23752, CVE-2026-48907, CVE-2026-56290", "url": "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"},
            {"label": "Joomla security announcement 20230201", "url": "https://developer.joomla.org/security-centre/894-20230201-core-improper-access-check-in-webservice-endpoints.html"},
            {"label": "SANS ISC, Increase in exploits against Joomla (CVE-2023-23752)", "url": "https://isc.sans.edu/diary/Increase%20in%20exploits%20agains%20Joomla%20%28CVE-2023-23752%29/29614"},
        ],
    },
    {
        "id": "double-extortion", "topic": "Data theft is now part of the ransom",
        "what": "The joint #StopRansomware Guide describes \"double extortion\" (stealing data as well as encrypting "
                "it) and cases where actors only steal and threaten to publish. It keeps offline, encrypted, tested "
                "backups as a core control.",
        "report_link": "Backups answer encryption, not theft. Adds egress monitoring and data-loss detection to the "
                       "report's offline-backup recommendation and to its \"potential data exfiltration\" impact line.",
        "effect": "strengthens",
        "checked": "search",
        "sources": [
            {"label": "CISA, #StopRansomware Guide", "url": "https://www.cisa.gov/stopransomware/ransomware-guide"},
        ],
    },
    {
        "id": "hypervisor", "topic": "Ransomware goes after hypervisors",
        "what": "CISA and partners updated the Akira advisory on 13 November 2025: Akira has a Linux variant for "
                "VMware ESXi and in June 2025 encrypted Nutanix AHV virtual machine disks. A July 2025 joint advisory "
                "on Scattered Spider reported ESXi encryption. KEV lists the ESXi authentication bypass "
                "CVE-2024-37085 (added 30 July 2024) as used by ransomware.",
        "report_link": "Extends the report's network segmentation recommendation to management planes (vCenter, "
                       "ESXi, backup consoles), which one encryptor can wipe out in bulk.",
        "effect": "strengthens",
        "checked": "data (KEV entry); search (advisories)",
        "sources": [
            {"label": "The Register, CISA flags Akira hitting Nutanix AHV (14 Nov 2025)", "url": "https://www.theregister.com/2025/11/14/cisa_akira_ransomware/"},
            {"label": "BleepingComputer, Scattered Spider VMware ESXi hacking spree", "url": "https://bleepingcomputer.com/news/security/scattered-spider-is-running-a-vmware-esxi-hacking-spree"},
            {"label": "CISA KEV entry CVE-2024-37085", "url": "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"},
        ],
    },
    {
        "id": "rmm", "topic": "Legitimate remote tools used as backdoors",
        "what": "CISA, NSA and MS-ISAC advisory AA23-025A (25 January 2023) described attackers using portable "
                "remote monitoring and management (RMM) software to get access without admin rights. KEV lists the "
                "ScreenConnect authentication bypass CVE-2024-1709 (added 22 February 2024) as used by ransomware.",
        "report_link": "Strengthens the report's application allow-listing recommendation: allow-list approved "
                       "remote tools by name and path and alert on any other.",
        "effect": "strengthens",
        "checked": "data (KEV entry); search (advisory)",
        "sources": [
            {"label": "CISA AA23-025A", "url": "https://www.cisa.gov/ncas/alerts/aa23-025a"},
            {"label": "CISA KEV entry CVE-2024-1709", "url": "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"},
        ],
    },
    {
        "id": "edge", "topic": "Edge devices as the first foothold",
        "what": "On 4 to 5 February 2025 NCSC UK, ASD, CISA, the Canadian Centre for Cyber Security, the FBI and "
                "NCSC New Zealand published joint guidance on securing edge devices (firewalls, VPN gateways, "
                "internet-facing servers), citing a rise in targeted attacks on them.",
        "report_link": "The 2016 web server was an edge system. Adds patching and logging of every internet-facing "
                       "device to the report's isolation and hardening steps.",
        "effect": "strengthens",
        "checked": "search",
        "sources": [
            {"label": "CISA alert, 4 February 2025", "url": "https://www.cisa.gov/news-events/alerts/2025/02/04/cisa-partners-asds-acsc-cccs-ncsc-uk-and-other-international-and-us-organizations-release-guidance"},
            {"label": "NCSC NZ, Joint guidance: security for edge devices", "url": "https://www.ncsc.govt.nz/protect-your-organisation/joint-guidance-security-for-edge-devices/"},
        ],
    },
    {
        "id": "logging", "topic": "Logging baseline",
        "what": "\"Best Practices for Event Logging and Threat Detection\" (August 2024), led by ASD's ACSC with "
                "CISA, the FBI, NSA and international partners, sets four factors: an approved logging policy, "
                "centralised collection and correlation, secure storage with integrity, and a detection strategy.",
        "report_link": "Answers the report's finding 9 (zero alerts) and its \"deploy the rules to the SIEM\" step: "
                       "the detections here need Sysmon EventID 1, 2 and 3 and web POST data centrally collected first.",
        "effect": "strengthens",
        "checked": "search",
        "sources": [
            {"label": "CISA, Best Practices for Event Logging and Threat Detection", "url": "https://www.cisa.gov/resources-tools/resources/best-practices-event-logging-and-threat-detection"},
        ],
    },
    {
        "id": "passkeys", "topic": "Passkeys over passwords and one-time codes",
        "what": "In April 2026 NCSC UK said passkeys should be people's first choice for signing in and that "
                "passwords with one-time codes are phishable; its position is aimed at consumer services, with "
                "business applications to follow later.",
        "report_link": "The report recommends MFA with TOTP or hardware tokens. For an admin panel, a passkey or "
                       "FIDO2 key leaves nothing to guess or phish; preferring it where the CMS supports it is my "
                       "reading, not NCSC wording for business systems.",
        "effect": "replaces (TOTP as first choice)",
        "checked": "search",
        "sources": [
            {"label": "NCSC, Leave passwords in the past: passkeys are the future (23 April 2026)", "url": "https://www.ncsc.gov.uk/news/ncsc-leave-passwords-in-the-past-passkeys-are-the-future"},
            {"label": "NCSC, Passkeys: what you need to know", "url": "https://www.ncsc.gov.uk/information/passkeys-what-you-need-to-know"},
        ],
    },
    {
        "id": "ncsc-backups", "topic": "Offline backups, restated",
        "what": "NCSC's \"Mitigating malware and ransomware attacks\" guidance says to keep a recent offline backup, "
                "connect backups only to known clean devices, and scan them before restoring.",
        "report_link": "Confirms the report's offline backup recommendation and adds the scan-before-restore step "
                       "to its \"restore after verifying integrity\" action.",
        "effect": "strengthens",
        "checked": "search",
        "sources": [
            {"label": "NCSC, Mitigating malware and ransomware attacks", "url": "https://ncsc.gov.uk/guidance/mitigating-malware-and-ransomware-attacks"},
        ],
    },
]
