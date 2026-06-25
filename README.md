# Splunk SOC Log Analysis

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
| `dns-log` | 8735 | Domain and DNS query hunting |
| `web-access` | 8634 | HTTP activity and error analysis |
| `windows-auth` | 8704 | Login success/failure analysis |
| `sysmon` | 8908 | Endpoint process and file creation review |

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
| Failed login events observed | 510 |
| HTTP error events observed | 303 |
| Sysmon file creation events observed | 8808 |
| Admin account activity observed | 2255 |
| Suspicious download/temp file patterns | 2917 |
| Tor exit-node style source IP hits | 360 |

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
