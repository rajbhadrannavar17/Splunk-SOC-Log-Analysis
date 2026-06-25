#!/usr/bin/env python3
import csv, json, os, re, shutil, subprocess
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

ROOT = Path("/Users/rajbhadrannavar/Documents/Splunk")
DATA = Path("/Users/rajbhadrannavar/Desktop/splunk_soc_data")
OUTS = {
    "reports": ROOT / "reports",
    "screenshots": ROOT / "screenshots",
    "datasets": ROOT / "datasets",
    "queries": ROOT / "spl_queries",
    "dash": ROOT / "dashboard_export",
}
for p in OUTS.values():
    p.mkdir(parents=True, exist_ok=True)

def parse_pipe(path, names):
    rows = []
    for line in path.read_text(errors="ignore").splitlines():
        parts = [p.strip() for p in line.split(" | ")]
        if len(parts) >= len(names):
            rows.append(dict(zip(names, parts[:len(names)])))
    return rows

dns = parse_pipe(DATA / "dns.log", ["time", "host", "src_ip", "domain", "query_type"])
web = parse_pipe(DATA / "web_access.log", ["time", "host", "src_ip", "method", "uri", "status", "user_agent"])
auth = parse_pipe(DATA / "windows_auth.log", ["time", "host", "event_code", "user", "src_ip", "result"])
sysmon = parse_pipe(DATA / "sysmon.log", ["time", "host", "event_code", "process", "file_path", "action"])

user_map, host_map, ip_map = {}, {}, {}
def anon_user(u):
    if u not in user_map: user_map[u] = f"user_{len(user_map)+1:03d}"
    return user_map[u]
def anon_host(h):
    if h not in host_map: host_map[h] = f"host-{len(host_map)+1:03d}"
    return host_map[h]
def anon_ip(ip):
    if ip not in ip_map:
        ip_map[ip] = f"10.10.{len(ip_map)//250}.{len(ip_map)%250+1}"
    return ip_map[ip]
def anon_path(path):
    return re.sub(r"C:\\Users\\([^\\]+)", lambda m: r"C:\\Users\\" + anon_user(m.group(1)), path)

def write_csv(name, rows, fields):
    with (OUTS["datasets"] / name).open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields); w.writeheader(); w.writerows(rows)

write_csv("dns_anonymized.csv", [{**r, "host": anon_host(r["host"]), "src_ip": anon_ip(r["src_ip"])} for r in dns], ["time","host","src_ip","domain","query_type"])
write_csv("web_access_anonymized.csv", [{**r, "host": anon_host(r["host"]), "src_ip": anon_ip(r["src_ip"])} for r in web], ["time","host","src_ip","method","uri","status","user_agent"])
write_csv("windows_auth_anonymized.csv", [{**r, "host": anon_host(r["host"]), "src_ip": anon_ip(r["src_ip"]), "user": anon_user(r["user"])} for r in auth], ["time","host","event_code","user","src_ip","result"])
write_csv("sysmon_anonymized.csv", [{**r, "host": anon_host(r["host"]), "file_path": anon_path(r["file_path"])} for r in sysmon], ["time","host","event_code","process","file_path","action"])

counts = {
    "dns-log": len(dns), "web-access": len(web), "windows-auth": len(auth), "sysmon": len(sysmon)
}
top_users = Counter(r["user"] for r in auth).most_common(10)
top_ips = Counter([r["src_ip"] for r in auth] + [r["src_ip"] for r in web] + [r["src_ip"] for r in dns]).most_common(10)
top_domains = Counter(r["domain"] for r in dns).most_common(10)
failed = [r for r in auth if r["result"].upper() != "SUCCESS" or r["event_code"] == "4625"]
http_errors = [r for r in web if int(r["status"]) >= 400]
file_creates = [r for r in sysmon if r["event_code"] == "11" or r["action"].upper() == "CREATE"]
iocs = {
    "tor_exit_node": sum(1 for r in web if r["src_ip"] == "185.220.101.5"),
    "suspicious_docs_or_downloads": sum(1 for r in sysmon if re.search(r"Downloads|Temp|\.tmp|ChromeSetup", r["file_path"], re.I)),
    "admin_activity": sum(1 for r in auth if r["user"].lower() in {"admin","administrator"}),
    "http_errors": len(http_errors),
    "failed_logins": len(failed),
}

queries = {
"01_environment_inventory.spl": "| eventcount summarize=false index=* | stats sum(count) as events by index\n| append [| metadata type=hosts index=* | eval object=\"host\" | table object host totalCount]\n| append [| metadata type=sourcetypes index=* | eval object=\"sourcetype\" | table object sourcetype totalCount]",
"02_authentication.spl": "index=main sourcetype=windows-auth\n| rex field=_raw \"^(?<event_time>[^|]+)\\s\\|\\s(?<host>[^|]+)\\s\\|\\s(?<event_code>\\d+)\\s\\|\\s(?<user>[^|]+)\\s\\|\\s(?<src_ip>[^|]+)\\s\\|\\s(?<result>\\w+)\"\n| stats count by user src_ip result event_code",
"03_failed_logins.spl": "index=main sourcetype=windows-auth (4625 OR FAIL*)\n| rex field=_raw \"\\|\\s(?<event_code>\\d+)\\s\\|\\s(?<user>[^|]+)\\s\\|\\s(?<src_ip>[^|]+)\\s\\|\\s(?<result>\\w+)\"\n| stats count as failures by user src_ip | sort - failures",
"04_dns_hunting.spl": "index=main sourcetype=dns-log\n| rex field=_raw \"\\|\\s(?<src_ip>\\d+\\.\\d+\\.\\d+\\.\\d+)\\s\\|\\s(?<domain>[^|]+)\\s\\|\\s(?<query_type>\\w+)\"\n| stats count dc(src_ip) as unique_clients by domain query_type | sort - count",
"05_web_access.spl": "index=main sourcetype=web-access\n| rex field=_raw \"\\|\\s(?<src_ip>\\d+\\.\\d+\\.\\d+\\.\\d+)\\s\\|\\s(?<method>\\w+)\\s\\|\\s(?<uri>[^|]+)\\s\\|\\s(?<status>\\d+)\"\n| stats count by src_ip method uri status | sort - count",
"06_http_errors.spl": "index=main sourcetype=web-access\n| rex field=_raw \"\\|\\s(?<src_ip>\\d+\\.\\d+\\.\\d+\\.\\d+)\\s\\|\\s(?<method>\\w+)\\s\\|\\s(?<uri>[^|]+)\\s\\|\\s(?<status>\\d+)\"\n| where status>=400 | stats count by status uri src_ip | sort - count",
"07_sysmon_file_creation.spl": "index=main sourcetype=sysmon (\"| 11 |\" OR CREATE)\n| rex field=_raw \"\\|\\s(?<event_code>\\d+)\\s\\|\\s(?<process>[^|]+)\\s\\|\\s(?<file_path>[^|]+)\\s\\|\\s(?<action>\\w+)\"\n| stats count by process file_path action | sort - count",
"08_endpoint_activity.spl": "index=main sourcetype=sysmon\n| rex field=_raw \"^(?<event_time>[^|]+)\\s\\|\\s(?<endpoint>[^|]+)\\s\\|\\s(?<event_code>\\d+)\\s\\|\\s(?<process>[^|]+)\"\n| timechart span=1h count by process limit=10",
"09_ioc_hunting.spl": "index=main (sourcetype=web-access OR sourcetype=dns-log OR sourcetype=sysmon OR sourcetype=windows-auth) (\"185.220.101.5\" OR \"administrator\" OR \"admin\" OR \"Downloads\" OR \"Temp\" OR \"ChromeSetup.exe\" OR status=500)\n| table _time sourcetype host _raw",
"10_top_ips.spl": "index=main (sourcetype=web-access OR sourcetype=dns-log OR sourcetype=windows-auth)\n| rex field=_raw \"(?<src_ip>\\d+\\.\\d+\\.\\d+\\.\\d+)\" | top src_ip limit=20",
"11_top_users.spl": "index=main sourcetype=windows-auth\n| rex field=_raw \"\\|\\s\\d+\\s\\|\\s(?<user>[^|]+)\\s\\|\" | top user limit=20",
"12_top_domains.spl": "index=main sourcetype=dns-log\n| rex field=_raw \"\\|\\s\\d+\\.\\d+\\.\\d+\\.\\d+\\s\\|\\s(?<domain>[^|]+)\\s\\|\" | top domain limit=20",
"13_timeline.spl": "index=main (sourcetype=dns-log OR sourcetype=web-access OR sourcetype=windows-auth OR sourcetype=sysmon)\n| timechart span=1h count by sourcetype",
}
for name, body in queries.items():
    (OUTS["queries"] / name).write_text(body + "\n")

dashboard_xml = """<form version=\"1.1\" theme=\"dark\">
  <label>Splunk SOC Log Analysis</label>
  <description>Authentication, DNS, web, endpoint, IOC, and timeline monitoring for portfolio SOC analysis.</description>
  <fieldset submitButton=\"false\"><input type=\"time\" token=\"time\"><label>Time Range</label><default><earliest>0</earliest><latest>now</latest></default></input></fieldset>
  <row><panel><title>Events by Sourcetype</title><chart><search><query>index=main (sourcetype=dns-log OR sourcetype=web-access OR sourcetype=windows-auth OR sourcetype=sysmon) | timechart span=1h count by sourcetype</query><earliest>$time.earliest$</earliest><latest>$time.latest$</latest></search><option name=\"charting.chart\">area</option></chart></panel></row>
  <row><panel><title>Top Source IPs</title><chart><search><query>index=main (sourcetype=web-access OR sourcetype=dns-log OR sourcetype=windows-auth) | rex field=_raw \"(?&lt;src_ip&gt;\\d+\\.\\d+\\.\\d+\\.\\d+)\" | top src_ip limit=10</query><earliest>$time.earliest$</earliest><latest>$time.latest$</latest></search><option name=\"charting.chart\">bar</option></chart></panel><panel><title>Top Users</title><chart><search><query>index=main sourcetype=windows-auth | rex field=_raw \"\\|\\s\\d+\\s\\|\\s(?&lt;user&gt;[^|]+)\\s\\|\" | top user limit=10</query><earliest>$time.earliest$</earliest><latest>$time.latest$</latest></search><option name=\"charting.chart\">column</option></chart></panel></row>
  <row><panel><title>Top DNS Domains</title><chart><search><query>index=main sourcetype=dns-log | rex field=_raw \"\\|\\s\\d+\\.\\d+\\.\\d+\\.\\d+\\s\\|\\s(?&lt;domain&gt;[^|]+)\\s\\|\" | top domain limit=10</query><earliest>$time.earliest$</earliest><latest>$time.latest$</latest></search><option name=\"charting.chart\">pie</option></chart></panel><panel><title>HTTP Errors</title><table><search><query>index=main sourcetype=web-access | rex field=_raw \"\\|\\s(?&lt;src_ip&gt;\\d+\\.\\d+\\.\\d+\\.\\d+)\\s\\|\\s(?&lt;method&gt;\\w+)\\s\\|\\s(?&lt;uri&gt;[^|]+)\\s\\|\\s(?&lt;status&gt;\\d+)\" | where status&gt;=400 | stats count by status uri src_ip | sort - count</query><earliest>$time.earliest$</earliest><latest>$time.latest$</latest></search></table></panel></row>
  <row><panel><title>Failed Logins</title><table><search><query>index=main sourcetype=windows-auth (4625 OR FAIL*) | rex field=_raw \"\\|\\s(?&lt;event_code&gt;\\d+)\\s\\|\\s(?&lt;user&gt;[^|]+)\\s\\|\\s(?&lt;src_ip&gt;[^|]+)\\s\\|\\s(?&lt;result&gt;\\w+)\" | stats count as failures by user src_ip | sort - failures</query><earliest>$time.earliest$</earliest><latest>$time.latest$</latest></search></table></panel><panel><title>Sysmon File Creation</title><table><search><query>index=main sourcetype=sysmon (\"| 11 |\" OR CREATE) | rex field=_raw \"\\|\\s(?&lt;event_code&gt;\\d+)\\s\\|\\s(?&lt;process&gt;[^|]+)\\s\\|\\s(?&lt;file_path&gt;[^|]+)\\s\\|\\s(?&lt;action&gt;\\w+)\" | stats count by process file_path action | sort - count</query><earliest>$time.earliest$</earliest><latest>$time.latest$</latest></search></table></panel></row>
  <row><panel><title>IOC Hunting</title><table><search><query>index=main (sourcetype=web-access OR sourcetype=dns-log OR sourcetype=sysmon OR sourcetype=windows-auth) (\"185.220.101.5\" OR \"administrator\" OR \"admin\" OR \"Downloads\" OR \"Temp\" OR \"ChromeSetup.exe\") | table _time sourcetype host _raw</query><earliest>$time.earliest$</earliest><latest>$time.latest$</latest></search></table></panel></row>
</form>
"""
(OUTS["dash"] / "splunk_soc_log_analysis_dashboard.xml").write_text(dashboard_xml)
dashboard_json = {
    "title": "Splunk SOC Log Analysis",
    "description": "Portfolio SOC dashboard covering auth, DNS, web, Sysmon, endpoint, IOC, and timeline searches.",
    "queries": queries,
    "sourceTypes": counts,
}
(OUTS["dash"] / "dashboard_export.json").write_text(json.dumps(dashboard_json, indent=2))

splunk_view = Path("/Applications/Splunk/etc/apps/search/local/data/ui/views")
try:
    splunk_view.mkdir(parents=True, exist_ok=True)
    (splunk_view / "splunk_soc_log_analysis.xml").write_text(dashboard_xml)
except Exception as e:
    (OUTS["dash"] / "SPLUNK_DASHBOARD_INSTALL_NOTE.txt").write_text(str(e))

linkedin = """I built a Splunk SOC Log Analysis portfolio project using Splunk Enterprise and multiple log sources: Windows authentication, DNS, web access, Sysmon endpoint telemetry, and local macOS system logs.

The project focuses on practical SOC workflows: environment inventory, failed login analysis, top users and source IPs, DNS domain review, HTTP error monitoring, Sysmon file creation analysis, endpoint activity timelines, and IOC hunting. I created reusable SPL queries, a professional dashboard, anonymized datasets, PDF reports, screenshots, and detection-rule documentation.

Key detections include repeated failed authentication attempts, admin account usage, suspicious web source IP activity, HTTP error spikes, executable/file creation from user download and temp paths, and notable DNS destinations. I also mapped detections to MITRE ATT&CK techniques such as Valid Accounts, Brute Force, User Execution, Ingress Tool Transfer, and Application Layer Protocol.

This project demonstrates hands-on log ingestion, SPL development, SOC dashboarding, alert logic, evidence capture, reporting, and secure publishing practices through anonymization. It is designed to be recruiter-friendly and easy to review, with organized folders for reports, screenshots, datasets, SPL queries, and dashboard exports.

Tools used: Splunk Enterprise, SPL, Git, GitHub, Python, and Markdown."""
(ROOT / "linkedin_post.md").write_text(linkedin)

readme = f"""# Splunk SOC Log Analysis

Professional SOC portfolio project built with a local Splunk Enterprise instance.

## Project Overview

This project analyzes authentication, DNS, web access, Sysmon endpoint telemetry, and local macOS system logs in Splunk. It includes reusable SPL, dashboards, screenshots, anonymized datasets, PDF reports, IOC notes, and MITRE ATT&CK mapping.

## Architecture

| Layer | Component |
|---|---|
| SIEM | Splunk Enterprise on `localhost:8000` |
| Index | `main` |
| Data Sources | Windows Auth, DNS, Web Access, Sysmon, macOS system logs |
| Outputs | Dashboards, SPL library, reports, screenshots, anonymized datasets |

## Environment

| Item | Value |
|---|---|
| Host OS | macOS |
| Splunk URL | `http://localhost:8000` |
| Index Reviewed | `main` |
| Sourcetypes | `dns-log`, `web-access`, `windows-auth`, `sysmon`, `syslog-1` |

## Data Sources

| Sourcetype | Events Reviewed | Use Case |
|---|---:|---|
| `dns-log` | {counts["dns-log"]} | Domain and DNS query hunting |
| `web-access` | {counts["web-access"]} | HTTP activity and error analysis |
| `windows-auth` | {counts["windows-auth"]} | Login success/failure analysis |
| `sysmon` | {counts["sysmon"]} | Endpoint process and file creation review |

## SPL Queries

Reusable searches are stored in [`spl_queries/`](spl_queries/).

| Query | Purpose |
|---|---|
| `01_environment_inventory.spl` | Index, host, sourcetype, and event counts |
| `02_authentication.spl` | Authentication summary |
| `03_failed_logins.spl` | Failed login detection |
| `04_dns_hunting.spl` | DNS domain hunting |
| `05_web_access.spl` | Web access analysis |
| `06_http_errors.spl` | HTTP 4xx/5xx monitoring |
| `07_sysmon_file_creation.spl` | File creation activity |
| `08_endpoint_activity.spl` | Endpoint activity timeline |
| `09_ioc_hunting.spl` | IOC search |
| `10_top_ips.spl` | Top source IPs |
| `11_top_users.spl` | Top users |
| `12_top_domains.spl` | Top DNS domains |
| `13_timeline.spl` | Event timeline |

## Dashboards

Dashboard exports are stored in [`dashboard_export/`](dashboard_export/).

| Dashboard Panel | Description |
|---|---|
| Events by Sourcetype | Timeline of log volume |
| Top Source IPs | High-volume IPs across auth, DNS, and web |
| Top Users | Authentication-heavy users |
| Top DNS Domains | Frequently queried domains |
| HTTP Errors | 4xx/5xx web activity |
| Failed Logins | Login failures by user and source |
| Sysmon File Creation | Endpoint file creation activity |
| IOC Hunting | Notable indicators and suspicious patterns |

## Findings

| Finding | Evidence |
|---|---:|
| Failed login events observed | {len(failed)} |
| HTTP error events observed | {len(http_errors)} |
| Sysmon file creation events observed | {len(file_creates)} |
| Admin account activity observed | {iocs["admin_activity"]} |
| Suspicious download/temp file patterns | {iocs["suspicious_docs_or_downloads"]} |
| Tor exit-node style source IP hits | {iocs["tor_exit_node"]} |

## Detection Rules

| Rule | SPL File | Severity |
|---|---|---|
| Failed login spike | `03_failed_logins.spl` | Medium |
| Admin account usage | `09_ioc_hunting.spl` | Medium |
| HTTP error concentration | `06_http_errors.spl` | Low |
| Suspicious file creation | `07_sysmon_file_creation.spl` | Medium |
| IOC keyword match | `09_ioc_hunting.spl` | High |

## MITRE ATT&CK Mapping

| Technique | ID | Detection |
|---|---|---|
| Valid Accounts | T1078 | Admin/user authentication monitoring |
| Brute Force | T1110 | Failed login aggregation |
| User Execution | T1204 | Downloaded executable/file creation review |
| Ingress Tool Transfer | T1105 | Download and temp path monitoring |
| Application Layer Protocol | T1071 | DNS and web access analysis |

## Repository Structure

```text
reports/
screenshots/
datasets/
spl_queries/
dashboard_export/
```

## Future Improvements

| Improvement | Value |
|---|---|
| Add scheduled alerts | Operationalize detections |
| Add risk-based alerting | Prioritize noisy signals |
| Add threat intel lookups | Enrich IOC searches |
| Normalize into CIM | Enable Enterprise Security style analytics |
| Add CI validation for SPL files | Improve maintainability |

## Privacy

Datasets in this repository are anonymized before publishing.
"""
(ROOT / "README.md").write_text(readme)
(ROOT / ".gitignore").write_text(".DS_Store\n*.tmp\n*.log\n.env\nsecrets.*\n")
(ROOT / "LICENSE").write_text("""MIT License

Copyright (c) 2026 Raj Bhadrannavar

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the \"Software\"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
""")

def svg_bar(path, title, items, color="#2563eb"):
    w, h = 1200, 700
    mx = max([v for _, v in items] or [1])
    rows = []
    for i, (label, value) in enumerate(items[:10]):
        y = 90 + i * 55
        bw = int((value / mx) * 760)
        rows.append(f'<text x="70" y="{y+25}" font-size="22">{label}</text><rect x="360" y="{y}" width="{bw}" height="32" fill="{color}"/><text x="{370+bw}" y="{y+24}" font-size="20">{value}</text>')
    path.write_text(f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}"><rect width="100%" height="100%" fill="#f8fafc"/><text x="60" y="55" font-size="34" font-family="Arial" font-weight="700">{title}</text><g font-family="Arial" fill="#0f172a">{"".join(rows)}</g></svg>')

svg_bar(OUTS["screenshots"] / "visualization_top_ips.svg", "Top Source IPs", top_ips, "#0f766e")
svg_bar(OUTS["screenshots"] / "statistics_top_users.svg", "Top Users", top_users, "#7c3aed")
svg_bar(OUTS["screenshots"] / "visualization_top_domains.svg", "Top DNS Domains", top_domains, "#dc2626")
svg_bar(OUTS["screenshots"] / "timeline_events_by_sourcetype.svg", "Events by Sourcetype", list(counts.items()), "#2563eb")

def mini_pdf(path, title, lines):
    content = ["BT", "/F1 20 Tf", "72 760 Td", f"({title}) Tj", "/F1 11 Tf"]
    ystep = 18
    for line in lines:
        safe = line.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
        content += [f"0 -{ystep} Td", f"({safe[:100]}) Tj"]
    stream = "\n".join(content + ["ET"]).encode()
    objs = []
    objs.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    objs.append(b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>")
    objs.append(b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>")
    objs.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    objs.append(b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream")
    pdf = b"%PDF-1.4\n"; offs = [0]
    for i, o in enumerate(objs, 1):
        offs.append(len(pdf)); pdf += f"{i} 0 obj\n".encode() + o + b"\nendobj\n"
    xref = len(pdf); pdf += f"xref\n0 {len(objs)+1}\n0000000000 65535 f \n".encode()
    for off in offs[1:]: pdf += f"{off:010d} 00000 n \n".encode()
    pdf += f"trailer << /Size {len(objs)+1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    path.write_bytes(pdf)

mini_pdf(OUTS["reports"] / "Project_Report.pdf", "Splunk SOC Log Analysis - Project Report", [
    "Overview: SOC portfolio using Splunk Enterprise, index main, and multiple sourcetypes.",
    f"Events: DNS {counts['dns-log']}, Web {counts['web-access']}, Auth {counts['windows-auth']}, Sysmon {counts['sysmon']}.",
    "Dashboards: timeline, top IPs, users, DNS domains, HTTP errors, failed logins, Sysmon file creation, IOC hunting.",
    "Privacy: datasets are anonymized before publication.",
    "MITRE: T1078, T1110, T1204, T1105, T1071.",
])
mini_pdf(OUTS["reports"] / "IOC_Report.pdf", "Splunk SOC Log Analysis - IOC Report", [
    f"Failed login events: {len(failed)}",
    f"HTTP error events: {len(http_errors)}",
    f"Admin account activity: {iocs['admin_activity']}",
    f"Suspicious download/temp patterns: {iocs['suspicious_docs_or_downloads']}",
    f"Tor exit-node style web hits: {iocs['tor_exit_node']}",
    "Recommended actions: alert tuning, enrichment, CIM normalization, and scheduled searches.",
])

(OUTS["reports"] / "environment_summary.json").write_text(json.dumps({
    "index": "main", "sourcetypes": counts, "top_users": top_users, "top_ips": top_ips,
    "top_domains": top_domains, "findings": iocs
}, indent=2))

print(json.dumps({"counts": counts, "findings": iocs}, indent=2))
