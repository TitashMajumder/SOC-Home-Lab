# SOC Investigation 001 – Windows Process Creation Analysis

## 1. Investigation Overview

| Parameter | Details |
|---|---|
| Case ID | SOC-001 |
| Date | 9 December 2026 |
| Investigation Type | Endpoint Process Analysis |
| Environment | Windows 11 |
| Log Source | Microsoft Sysmon |
| Event ID | 1 – Process Creation |
| Severity | Informational |
| Classification | Likely Benign |
| Status | Closed – Lab Exercise |

## 2. Objective

The objective of this investigation is to analyse a
Windows process creation event, identify potential
indicators of malicious activity, and determine
whether the observed process is legitimate or
suspicious through evidence correlation.

## 3. Tools and Technologies

- Microsoft Sysmon
- Windows Event Viewer
- Windows PowerShell
- VirusTotal
- SHA256 Hashing
- Authenticode Signature Verification

## 4. Investigation Workflow

Endpoint Monitoring → Log Collection → Process
Analysis → Hash Reputation Analysis → Digital
Signature Verification → Hash Comparison →
Final Classification

## 5. Sysmon Installation

Microsoft Sysmon was installed on a Windows 11
endpoint to collect detailed system activity logs.

The following command was executed in an
Administrator PowerShell session:

```powershell
.\Sysmon64.exe -accepteula -i
```

![Sysmon Installation](C:\SOC-Home-Lab\Investigations\001-Process-Creation\Evidence\01-Sysmon-Installation.png)

Sysmon provides additional endpoint visibility
by recording process creation and other system
activities according to its configuration.

## 6. Service Verification

The Sysmon service status was verified using:

```powershell
Get-Service *Sysmon*
```

The service was confirmed to be running.

![Sysmon Service](Evidence/02-Sysmon-Service.png)

## 7. Event Log Collection

Windows Event Viewer was accessed using:

```text
eventvwr.msc
```

The following log location was selected:

Applications and Services Logs > Microsoft >
Windows > Sysmon > Operational

Event ID 1 was used to filter process creation
events.

![Event Viewer](Evidence/03-Event-Viewer.png)

## 8. Process Creation Analysis

An Opera browser process was selected for
investigation.

| Field | Observed Value |
|---|---|
| Process Name | opera.exe |
| Process ID | 1668 |
| Parent Process | opera.exe |
| Parent Process ID | 15988 |
| Integrity Level | Low |
| UTC Time | 2026-12-09 13:01:41.907 |
| Command-line indicators | --type=renderer --extension-process |
| Parent Command Line | opera.exe --autostart |

![Process Creation Event](Evidence/04-Process-Creation-Log.png)

### Analysis

The parent-child relationship and command-line
arguments were consistent with the multiprocess
architecture of a modern web browser.

Additional verification was performed before
classifying the process.

## 9. Hash Reputation Analysis

The SHA256 hash was extracted from the Sysmon
process creation event.

SHA256:

```text
E2AF25D13A79F37876E9F1DA25FF6B43F720C7D9065CE8CD5F211C12EB486EC3
```

The hash was searched using VirusTotal.

### Findings

- Detection Ratio: 0/66
- File Name: Opera
- File Size: 3.59 MB
- File Type: 64-bit Executable

![VirusTotal Analysis](Evidence/05-VirusTotal-Analysis.png)

No security vendors flagged the file as malicious.
However, additional verification was necessary
because zero detections do not guarantee safety.

## 10. Digital Signature Verification

The executable's digital signature was verified
using PowerShell.

```powershell
Get-AuthenticodeSignature "$env:LOCALAPPDATA\Programs\Opera\opera.exe" |
Format-List Status, StatusMessage, SignerCertificate
```

### Findings

| Parameter | Result |
|---|---|
| Signature Status | Valid |
| Status Message | Signature Verified |
| Publisher | Opera Norway AS |
| Certificate Authority | DigiCert |

![Digital Signature](Evidence/06-Digital-Signature.png)

The valid digital signature provided additional
evidence of software authenticity and integrity.

## 11. SHA256 Hash Verification

The executable's SHA256 hash was independently
calculated using PowerShell.

```powershell
Get-FileHash "$env:LOCALAPPDATA\Programs\Opera\opera.exe" -Algorithm SHA256
```

![Hash Verification](Evidence/07-Hash-Verification.png)

The calculated hash matched the original Sysmon
event hash exactly.

This confirmed that the verified executable had
the same file content as the executable recorded
in the process creation event.

## 12. Final Investigation Findings

| Security Check | Result |
|---|---|
| Executable Location | Expected |
| Parent-Child Relationship | Normal |
| Command-Line Arguments | Expected |
| VirusTotal Detection | 0/66 |
| Digital Signature | Valid |
| Publisher | Opera Norway AS |
| SHA256 Verification | Matched |

## 13. Final Verdict

- Classification: Likely Benign
- Severity: Informational
- Escalation Required: No
- Remediation Required: No
- Status: Closed – Lab Exercise

The available evidence was consistent with
legitimate Opera browser activity. No obvious
indicators of malicious behaviour were identified
within the investigated event.

## 14. Limitations

- The investigation focused on a single process
  creation event.
- Zero antivirus detections do not guarantee
  that an executable is safe.
- A valid digital signature does not rule out
  malicious use of legitimate software.
- Network activity and runtime behaviour were
  not independently investigated.
- No SIEM-generated alert was involved in this
  exercise.

## 15. Skills Demonstrated

- Windows Endpoint Monitoring
- Sysmon Event Log Analysis
- Process Creation Investigation
- Parent-Child Process Analysis
- Command-Line Analysis
- Threat Intelligence Analysis
- SHA256 Hash Analysis
- Digital Signature Verification
- Evidence Correlation
- Security Investigation Documentation

## 16. Conclusion

This investigation demonstrated a structured
approach to Windows endpoint process analysis
using Sysmon, Event Viewer, VirusTotal and
PowerShell.

By correlating multiple sources of evidence,
the observed process was classified as likely
benign. The exercise provided practical
experience in fundamental SOC Level 1
investigation techniques.

[def]: C:\SOC-Home-Lab\Investigations\001-Process-Creation\Evidence\01-Sysmon-Installation.png