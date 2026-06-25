I built a Splunk SOC Log Analysis portfolio project using Splunk Enterprise and multiple log sources: Windows authentication, DNS, web access, Sysmon endpoint telemetry, and local macOS system logs.

The project focuses on practical SOC workflows: environment inventory, failed login analysis, top users and source IPs, DNS domain review, HTTP error monitoring, Sysmon file creation analysis, endpoint activity timelines, and IOC hunting. I created reusable SPL queries, a professional dashboard, anonymized datasets, PDF reports, screenshots, and detection-rule documentation.

Key detections include repeated failed authentication attempts, admin account usage, suspicious web source IP activity, HTTP error spikes, executable/file creation from user download and temp paths, and notable DNS destinations. I also mapped detections to MITRE ATT&CK techniques such as Valid Accounts, Brute Force, User Execution, Ingress Tool Transfer, and Application Layer Protocol.

This project demonstrates hands-on log ingestion, SPL development, SOC dashboarding, alert logic, evidence capture, reporting, and secure publishing practices through anonymization. It is designed to be recruiter-friendly and easy to review, with organized folders for reports, screenshots, datasets, SPL queries, and dashboard exports.

Tools used: Splunk Enterprise, SPL, Git, GitHub, Python, and Markdown.