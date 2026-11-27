# Suspicious Shortcut Investigation

[Repository overview](README.md)

I investigated a Symantec Endpoint Protection alert for `Bruce Birthday Happy Hour Pics.lnk` in Splunk’s public Boss of the SOC v3 dataset. My question was whether the Windows shortcut launched a program on `BGIST-L`. I scoped the review to records related to the filename and Sysmon process starts on that workstation around the alert.

## 1. Triage the alert

The `symantec:ep:risk:file` record came from the Symantec management server (`host=SEPM`) and identified `BGIST-L` in its `Computer name` field. Symantec Auto-Protect classified the shortcut as `Backdoor.PsEmpire` in Bruce Gist’s local `OneDrive - Frothly\Birthday Pictures` folder. For the endpoint response, I used `Actual action: Cleaned by deletion`. The record also contains `Secondary action: Quarantined`.

<details>
<summary>Screenshot — Symantec Endpoint Protection alert</summary>

![Original Symantec alert showing classification, workstation, path, action, and timestamps](screenshots/01-symantec-alert.png)

</details>

## 2. Pivot on the filename

I searched across the whole `botsv3` index with the time picker set to **All time**. The filename pivot returned **67 matching records** and surfaced Microsoft 365 audit activity that a workstation-only search could miss.

```spl
index=botsv3 "Bruce Birthday Happy Hour Pics.lnk"
| sort _time
```

Two Microsoft 365 `FileUploaded` rows shared the same audit `Id` (`5c6deccd-321e-4986-3aa0-08d5f25cd911`). I counted them as one audit event. The record names `bgist@froth.ly` in `UserId`, `OneDrive` in `Workload`, and `Documents/Birthday Pictures` in `SourceRelativeUrl`. The screenshot uses `head 1` to display the earliest matching upload record. [Microsoft 365 audit schema](https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-schema)

<details>
<summary>Screenshot — Microsoft 365 OneDrive upload record</summary>

![Microsoft 365 audit record for the shortcut upload showing CreationTime, FileUploaded, the account, and the OneDrive workload](screenshots/02-onedrive-upload.png)

</details>

I then searched for the workstation name and filename as text. The four results were the `SEPM` alert, one Sysmon file-creation event, and two Windows Application records. Searching for the workstation name as text kept the `SEPM` event in scope because the affected computer appears in the event body.

```spl
index=botsv3 "BGIST-L" "Bruce Birthday Happy Hour Pics.lnk"
| sort _time
```

I matched the `TargetFilename` from Sysmon Event ID 11 to the exact path in both Windows Application records. The filename was `BRUCE BIRTHDAY HAPPY HOUR PICS.lnk.cjsmkqj.partial` under Edge’s temporary Downloads folder, which supports a download attempt. [Microsoft Sysmon event reference](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)

<details>
<summary>Screenshot — Sysmon Event ID 11 and the temporary file path</summary>

![Sysmon file-creation event showing browser_broker.exe writing the shortcut-named partial file in Edge's temporary Downloads folder](screenshots/03-sysmon-file-creation.png)

</details>

## 3. Reconstruct the timeline

The events occurred on **August 20, 2018**. The Microsoft 365 `CreationTime` and Sysmon event time use UTC. The table uses the Windows Application timestamps displayed by Splunk and the embedded SEPM `Event time`, which has no explicit timezone offset.

| Time | Source | Observation |
| --- | --- | --- |
| 09:57:33 | Microsoft 365 audit | OneDrive logged `FileUploaded` for the shortcut under `bgist@froth.ly`. |
| 09:58:20 | Symantec Endpoint Protection Manager | Auto-Protect detected the shortcut in the local OneDrive folder and reported deletion. The record was inserted at 10:00:00, the time Splunk displays for this event. |
| 10:00:06 | Sysmon Event ID 11 | `browser_broker.exe` created the `.partial` file on `BGIST-L`. |
| 10:01:02 and 10:01:21 | Windows Application log | Two Symantec records described successful deletion of the same Edge temporary file. |

## 4. Check for process execution

I searched Sysmon Event ID 1 for `BGIST-L` from **09:45 to 10:15 UTC**. I reviewed all 50 returned records using the process image, parent image, and command line. I searched across process starts because a launched process may omit the shortcut path from its command line.

The SPL below uses absolute times. Set the Splunk user timezone to UTC to reproduce the window as written.

```spl
index=botsv3 "BGIST-L" sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
earliest="08/20/2018:09:45:00" latest="08/20/2018:10:15:00"
| regex "<EventID>1</EventID>"
| sort _time
| rex "Name='Image'>(?<Program>[^<]*)"
| rex "Name='ParentImage'>(?<Parent>[^<]*)"
| rex "Name='CommandLine'>(?<CommandLine>[^<]*)"
| table _time Program Parent CommandLine
```

Between the upload and the last deletion record, the export showed five process starts. Symantec’s `SavUI.exe` and `ToastUI.exe` each appeared at 10:00:11 and 10:00:39. `dllhost.exe` started at 10:01:07. The available parent and command-line fields gave me no direct link from those starts to the shortcut.

<details>
<summary>Screenshot — Process-creation SPL and first page of the 50 results</summary>

![Splunk table showing 50 process-creation results with time, program, parent, and command line](screenshots/04-sysmon-process-review.png)

</details>

## Assessment

**Execution was unconfirmed in the 30-minute Sysmon review.** The evidence supports a cloud upload under the account, Symantec’s reported deletion of the local OneDrive copy, and a later Edge temporary file that Symantec also reported deleting. OneDrive sync is a plausible route for the first local copy. The exact delivery mechanism and any launch outside the observed process telemetry remain unknown.
