# SOC Home Lab – Security Operations Center

## Project Overview

This project is a hands-on Security Operations Center
(SOC) home lab designed to develop practical skills
in security monitoring, threat detection, log analysis,
threat intelligence and incident investigation.

The project focuses on real-world SOC Level 1
investigation techniques using security tools and
controlled lab simulations.

## Objectives

- Understand Windows endpoint security monitoring.
- Collect and analyse security event logs.
- Investigate suspicious process execution.
- Perform threat intelligence and hash analysis.
- Detect authentication-based attacks.
- Understand alert triage and escalation.
- Develop practical incident reporting skills.
- Implement centralised security monitoring using a SIEM.

## Tools and Technologies

| Tool | Purpose | Status |
|---|---|---|
| Windows 11 | Endpoint environment | Active |
| Microsoft Sysmon | Endpoint activity monitoring | Active |
| Windows Event Viewer | Event log analysis | Active |
| PowerShell | Security investigation and verification | Active |
| VirusTotal | Threat intelligence and reputation analysis | Active |
| VirtualBox | Isolated virtual lab environment | Planned for investigations |
| Kali Linux | Controlled attack simulation | Planned |
| Metasploitable 2 | Vulnerable lab target | Planned |
| Wireshark | Network traffic analysis | Planned |
| Wazuh | SIEM and security monitoring | Planned |
| MITRE ATT&CK | Adversary technique mapping | Planned |

## Current Lab Architecture

Windows 11 Endpoint
        |
        v
Microsoft Sysmon
        |
        v
Windows Event Viewer
        |
        v
Security Event Investigation
        |
        v
Threat Intelligence and Evidence Correlation
        |
        v
Investigation Report

## Security Investigations

| ID | Investigation | Status |
|---|---|---|
| SOC-001 | [Windows Process Creation Analysis](Investigations/001-Process-Creation/README.md) | Completed |
| SOC-002 | Suspicious PowerShell Execution | Planned |
| SOC-003 | Failed Login Investigation | Planned |
| SOC-004 | Brute-Force Detection | Planned |
| SOC-005 | DNS and Network Traffic Analysis | Planned |
| SOC-006 | Persistence Detection | Planned |
| SOC-007 | SIEM Integration | Planned |
| SOC-008 | End-to-End Incident Investigation | Planned |

## Completed Investigation

### SOC-001 – Windows Process Creation Analysis

Investigated an Opera browser process using Sysmon
Event ID 1 and performed the following activities:

- Process creation log analysis
- Parent-child process correlation
- Command-line analysis
- SHA256 hash reputation analysis
- VirusTotal investigation
- Digital signature verification
- File hash comparison
- Security event classification

**Final Verdict:** Likely Benign

[View Complete Investigation and Evidence](Investigations/001-Process-Creation/README.md)

## Skills Demonstrated

- Windows Endpoint Monitoring
- Security Log Analysis
- Process Investigation
- Threat Intelligence
- SHA256 Hash Analysis
- Digital Signature Verification
- PowerShell
- Evidence Correlation
- Security Investigation Reporting

## Future Enhancements

- Suspicious PowerShell execution detection
- Authentication log monitoring
- Brute-force attack detection
- Network traffic analysis
- MITRE ATT&CK technique mapping
- Wazuh SIEM integration
- Security alert triage
- Incident response and escalation

## Ethical Disclaimer

This project is developed strictly for educational
and cybersecurity training purposes. All security
simulations will be performed in authorised and
controlled lab environments.

## Author

**Titash Majumder**

B.Tech in Information Technology

Aspiring SOC Analyst | Cybersecurity Enthusiast

## Project Status

Currently under active development. New security
investigations, detection techniques and practical
SOC exercises will be added progressively.