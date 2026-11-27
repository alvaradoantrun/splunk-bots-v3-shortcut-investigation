# Splunk BOTS v3 — Suspicious Shortcut Investigation

I investigated a simulated Symantec malware alert in Splunk Enterprise to determine whether `Bruce Birthday Happy Hour Pics.lnk` launched a program on the Windows workstation `BGIST-L`.

Microsoft 365 recorded a OneDrive upload, and Symantec reported deleting a local OneDrive copy and a later Edge `.partial` file with the same shortcut name. **Shortcut execution remained unconfirmed after review of 50 Sysmon process-creation records.**

## Investigation at a glance

- Searched the BOTS v3 index by filename and found 67 matching records across multiple log sources.
- Used Microsoft 365 audit record IDs to identify duplicate records of the same upload.
- Correlated Symantec Endpoint Protection, Microsoft 365, Sysmon, and Windows Application logs to build the timeline.
- Used SPL to extract executables, parent processes, and command lines from Sysmon Event ID 1 for a 30-minute window around the incident.

[Read the full investigation, including the timeline and SPL](investigation.md).

## Evidence

![Symantec record showing the affected workstation BGIST-L and an actual action of Cleaned by deletion](screenshots/01-symantec-alert.png)

- [Microsoft 365 OneDrive upload](screenshots/02-onedrive-upload.png)
- [Sysmon file creation in Edge’s temporary Downloads folder](screenshots/03-sysmon-file-creation.png)
- [Sysmon process-creation search and results](screenshots/04-sysmon-process-review.png)

## Lab environment

I ran Splunk Enterprise 10.6.2.5 on an Ubuntu Server 24.04 LTS VM in VMware Workstation. I verified the pre-indexed archive against the published checksum and loaded it into the `botsv3` index. The investigation uses Splunk’s public training dataset. [Boss of the SOC v3 dataset](https://github.com/splunk/botsv3)
