# SOC Investigation 002 – Windows Authentication Failure Analysis and Brute-Force Detection

## 1. Investigation Overview

| Parameter | Details |
|---|---|
| Case ID | SOC-002 |
| Date | 11 December 2026 |
| Investigation Type | Authentication Monitoring and Detection Engineering |
| Environment | Windows 11 |
| Log Source | Windows Security |
| Event IDs | 4625 – Failed Logon; 4624 – Successful Logon |
| Detection Rule | SOC-AUTH-001 |
| Initial Severity | Medium |
| Final Severity | Informational |
| Classification | Authorised Brute-Force-Like Simulation |
| Status | Investigation Complete – Cleanup Pending Verification |

## 2. Objective

The objective of this investigation is to analyse Windows authentication failures, identify repeated failed login patterns, correlate failed and successful authentication events, and develop a threshold-based detection rule using PowerShell.

The exercise demonstrates fundamental SOC Level 1 alert triage and detection engineering techniques in a controlled environment.

## 3. Tools and Technologies

- Windows Event Viewer
- Windows PowerShell 5.1
- Windows Security Auditing
- Auditpol and Net User
- Windows Secondary Logon Service
- CIM and Tasklist
- XML Event Parsing
- MITRE ATT&CK Framework

## 4. Investigation Workflow

```mermaid
flowchart TD
    A[Audit Policy Verification] --> B[Test Account Creation]
    B --> C[Account Policy Analysis]
    C --> D[Failed Login Simulation]
    D --> E[Event ID 4625 Analysis]
    E --> F[Caller Process Verification]
    F --> G[Repeated Failure Simulation]
    G --> H[Successful Login Correlation]
    H --> I[Detection Rule Execution]
    I --> J[Alert Triage]
    J --> K[Final Classification]
```

## 5. Audit Policy Verification

The Windows logon auditing configuration was verified using Administrator PowerShell:

```powershell
auditpol /get /subcategory:"Logon"
```

The policy was configured to record both successful and failed logon events.

![Audit Policy](Evidence/01-Audit-Policy.png)

## 6. Test Account Creation

A dedicated local account was created to isolate the authentication simulation from the primary user account.

```powershell
net user SOC_Test * /add
net user SOC_Test
```

| Parameter | Observed Value |
|---|---|
| Username | SOC_Test |
| Account Active | Yes |
| Password Required | Yes |
| Local Group | Users |
| Last Logon at Creation | Never |

![Test Account](Evidence/02-Test-Account.png)

## 7. Account Lockout Policy Analysis

```powershell
net accounts
```

| Parameter | Observed Value |
|---|---|
| Minimum Password Age | 0 days |
| Maximum Password Age | 42 days |
| Minimum Password Length | 0 |
| Password History | None |
| Lockout Threshold | Never |
| Lockout Duration | 30 minutes |
| Lockout Observation Window | 30 minutes |
| Computer Role | WORKSTATION |

![Account Lockout Policy](Evidence/03-Account-Lockout-Policy.png)

Automatic account lockout was disabled. The configured duration and observation window were therefore inactive. The minimum password length and lack of password history were also identified as potential policy weaknesses. These settings are not evidence of compromise, and no policy changes were made during the exercise.

## 8. Failed Authentication Simulation

The initial RUNAS method returned `Unable to acquire user password`. The Secondary Logon service was checked and confirmed to be running:

```powershell
Get-Service seclogon
```

An alternative PowerShell authentication method was used with an intentionally incorrect password for the dedicated test account:

```powershell
$cred = Get-Credential -UserName "$env:COMPUTERNAME\SOC_Test" -Message "SOC-002 Authentication Test"
Start-Process cmd.exe -Credential $cred
```

The command returned `The user name or password is incorrect`, confirming that the supplied credentials were rejected. The original RUNAS password acquisition error was not independently resolved.

![Failed Login Attempt](Evidence/04-Failed-Login-Attempt.png)

## 9. Security Event Collection

Event ID 4625 was retrieved using PowerShell:

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = 4625
} -MaxEvents 1 | Format-List TimeCreated, Id, Message
```

![PowerShell Event Collection](Evidence/05-Failed-Login-PowerShell.png)

The event was independently viewed in Event Viewer under:

`Windows Logs > Security > Filter Current Log > 4625`

![Failed Login Event](Evidence/06-Failed-Login-Event-Viewer.webp)

## 10. Authentication Event Analysis

| Field | Observed Value |
|---|---|
| Event ID | 4625 |
| Timestamp (IST) | 2026-12-11 01:04:22 |
| Timestamp (UTC) | 2026-12-10 19:34:22 |
| Keywords | Audit Failure |
| Target Account | SOC_Test |
| Target SID | S-1-0-0 (NULL SID) |
| Logon Type | 2 – Interactive |
| Failure Reason | Unknown user name or bad password |
| Status | 0xC000006D |
| Substatus | 0xC000006A |
| Caller Process | C:\Windows\System32\svchost.exe |
| Caller PID | 0x242c (9260) |
| Source IP | ::1 |
| Source Port | 0 |
| Logon Process | seclogo |
| Authentication Package | Negotiate |

### Analysis

- Status `0xC000006D` indicates a general logon failure.
- Substatus `0xC000006A` identifies an incorrect password.
- Logon Type 2 indicates interactive authentication.
- The IPv6 loopback address `::1` indicates a local source in the recorded event.
- Negotiate selects an appropriate authentication protocol; the underlying protocol was not explicitly established by this event.
- The requesting account and the target account were distinct.

The evidence was consistent with the controlled local authentication test. A single failed login does not establish a brute-force attack.

## 11. Caller Process and Service Verification

The hexadecimal caller PID was converted to decimal and correlated with the running Windows service:

```powershell
[Convert]::ToInt32("242c", 16)
tasklist /svc /fi "PID eq 9260"

Get-CimInstance Win32_Service |
Where-Object { $_.ProcessId -eq 9260 } |
Select-Object Name, DisplayName, State, ProcessId
```

| Parameter | Result |
|---|---|
| Decimal PID | 9260 |
| Process | svchost.exe |
| Service | seclogon |
| Display Name | Secondary Logon |
| State | Running |

![Caller Process Verification](Evidence/07-Caller-Process-Service-Verification.webp)

The live process-to-service mapping supported the conclusion that Secondary Logon handled the authentication request. PID reuse remains a limitation of retrospective process correlation.

## 12. Repeated Failed Login Simulation

Five controlled authentication attempts were performed against the dedicated test account using the same intentionally incorrect password, with a two-second delay between attempts.

![Repeated Failed Login Attempts](Evidence/08-Repeated-Failed-Login-Attempts.png)

The resulting Windows Security events were collected using a time-based filter.

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    Id = 4625
    StartTime = $startTime
} | Select-Object TimeCreated, Id, RecordId |
Format-Table -AutoSize
```

![Repeated Failed Login Events](Evidence/09-Repeated-Failed-Login-Events.png)

| Attempt | Time (IST) | Event ID | Record ID |
|---:|---|---:|---:|
| 1 | 01:11:52 | 4625 | 3007768 |
| 2 | 01:11:54 | 4625 | 3007769 |
| 3 | 01:11:56 | 4625 | 3007770 |
| 4 | 01:11:58 | 4625 | 3007771 |
| 5 | 01:12:00 | 4625 | 3007772 |

Five failures occurred within eight seconds. The regular intervals were consistent with the controlled automated test. This reproduced a brute-force-like detection pattern without attempting to discover a password.

## 13. Successful Login and Event Correlation

A successful authentication was subsequently performed using the correct test account credentials.

```powershell
$validCred = Get-Credential -UserName "$env:COMPUTERNAME\SOC_Test" -Message "SOC-002 Successful Login Test"
Start-Process cmd.exe -Credential $validCred
```

Windows Security events were parsed using their XML representation to extract named authentication fields. Events were filtered for `SOC_Test` and sorted chronologically.

![Authentication Event Correlation](Evidence/11-Authentication-Event-Correlation.webp)

| Time (IST) | Event ID | Account | Source IP | Logon Type | Result |
|---|---:|---|---|---:|---|
| 01:11:52 | 4625 | SOC_Test | ::1 | 2 | Failed |
| 01:11:54 | 4625 | SOC_Test | ::1 | 2 | Failed |
| 01:11:56 | 4625 | SOC_Test | ::1 | 2 | Failed |
| 01:11:58 | 4625 | SOC_Test | ::1 | 2 | Failed |
| 01:12:00 | 4625 | SOC_Test | ::1 | 2 | Failed |
| 01:16:27 | 4624 | SOC_Test | ::1 | 2 | Successful |

The successful login occurred 4 minutes and 27 seconds after the final failure. All six events shared the same target account, source address and logon type.

In a production environment, repeated failures followed by success could warrant investigation for credential compromise. In this exercise, the sequence was authorised and deliberately generated.

## 14. Detection Rule Development

A retrospective PowerShell detection prototype was developed to identify repeated authentication failures.

| Parameter | Configuration |
|---|---|
| Rule ID | SOC-AUTH-001 |
| Rule Name | Multiple Failed Logins |
| Event ID | 4625 |
| Threshold | 5 or more failures |
| Detection Window | 60 seconds |
| Grouping | Target account, source IP, destination host |
| Initial Severity | Medium |
| MITRE ATT&CK | T1110 – Brute Force |

### Detection Logic

1. Retrieve Windows Security Event ID 4625.
2. Parse event XML and extract authentication fields.
3. Filter for the dedicated test account.
4. Group events by account, source IP and host.
5. Sort events chronologically.
6. Count failures within a 60-second sliding window.
7. Generate an alert when the threshold is met.

The script is intended to be stored at `Scripts/Detect-FailedLogins.ps1`.

## 15. Detection Rule Validation

![Brute Force Detection Alert](Evidence/12-Brute-Force-Detection-Alert.webp)

The script successfully produced the following alert (timestamps normalised to ISO-style local time):

```text
[SECURITY ALERT]
Rule: SOC-AUTH-001
Type: Multiple Failed Logins
Account: SOC_Test
Source IP: ::1
Host: Titash
Failed Attempts: 5
First Attempt: 2026-12-11 01:11:52
Last Attempt: 2026-12-11 01:12:00
Detection Window: 60 seconds
Severity: Medium
MITRE ATT&CK: T1110
```

| Validation Check | Result |
|---|---|
| Required Failure Count | 5 |
| Observed Failure Count | 5 |
| Configured Time Window | 60 seconds |
| Actual Failure Duration | 8 seconds |
| Alert Generated | Yes |
| Positive Test Case | Passed |

The detection threshold was satisfied. The rule detected the intended behaviour successfully. The successful-login correlation was performed separately and was not implemented as part of this alert rule.

## 16. MITRE ATT&CK Mapping

| Category | Mapping |
|---|---|
| Tactic | Credential Access |
| Tactic ID | TA0006 |
| Technique | Brute Force |
| Technique ID | T1110 |
| Related Sub-technique | Password Guessing (T1110.001) |

The mapping represents the simulated detection pattern rather than a confirmed adversary technique. The same incorrect password was reused during the exercise.

Reference: [MITRE ATT&CK – Brute Force](https://attack.mitre.org/techniques/T1110/)

## 17. Alert Triage and Final Findings

| Security Check | Result |
|---|---|
| Failed Authentication Recorded | Confirmed |
| Incorrect Password in Initial Event | Confirmed |
| Repeated Authentication Failures | Confirmed |
| Detection Threshold Satisfied | Yes |
| Source Address | Local IPv6 Loopback |
| Successful Login Following Failures | Confirmed |
| Caller Service Correlation | Secondary Logon |
| Authorised Activity | Yes |
| Evidence of Actual Compromise | Not Identified Within Scope |
| Escalation Required | No |

## 18. Final Verdict

- **Detection Result:** True positive for the configured repeated-failure condition.
- **Classification:** Authorised brute-force-like simulation.
- **Initial Alert Severity:** Medium.
- **Final Severity:** Informational.
- **Escalation Required:** No.
- **Incident Response Required:** No.
- **Investigation Status:** Analysis complete; cleanup pending verification.

The alert correctly detected the simulated authentication pattern. Evidence correlation established the authorised context, and no actual account compromise was identified within the investigated scope.

## 19. Security Recommendations

- Enforce an appropriate minimum password length and screen against weak passwords.
- Implement suitable account lockout or authentication rate-limiting controls.
- Enable MFA wherever supported.
- Monitor repeated authentication failures and correlate them with subsequent successful logins.
- Tune detection thresholds using normal authentication baselines.
- Forward relevant Windows Security events to a centralised SIEM for continuous monitoring.

## 20. Lab Cleanup

Recommended cleanup consists of closing the test account's Command Prompt, removing temporary credential variables and deleting the dedicated account if no longer needed.

```powershell
Remove-Variable cred, validCred -ErrorAction SilentlyContinue
net user SOC_Test /delete
net user SOC_Test
```

Cleanup execution has not yet been verified. Existing Security event logs should be preserved.

## 21. Limitations

- The investigation was performed on a single Windows workstation.
- The simulation reused one incorrect password and did not perform actual password discovery.
- The detection script was retrospective and restricted to the test account.
- Negative test cases and production false-positive rates were not evaluated.
- Successful-login correlation was separate from the automated failure detection rule.
- No live SIEM, remote attack traffic or independent runtime investigation was involved.
- The original RUNAS password acquisition error remained unresolved.
- A separate `whoami` screenshot and cleanup screenshot were not provided.

## 22. Skills Demonstrated

- Windows Security Log Analysis
- Authentication Event Investigation
- Windows Audit and Account Policy Analysis
- Hexadecimal Failure Code Interpretation
- Process-to-Service Correlation
- PowerShell Scripting and XML Parsing
- Threshold-Based Detection Engineering
- Failed and Successful Logon Correlation
- MITRE ATT&CK Mapping
- SOC Alert Triage and Classification
- Evidence-Based Incident Documentation

## 23. Conclusion

This investigation demonstrated a structured approach to Windows authentication monitoring, repeated failed login detection and security alert triage.

By correlating Event IDs 4625 and 4624, verifying the caller service, and implementing a custom PowerShell detection rule, the exercise successfully reproduced and detected a brute-force-like authentication pattern. The activity was classified as an authorised lab simulation based on its known context.

The exercise provided practical experience in SOC Level 1 investigation and foundational detection engineering.
