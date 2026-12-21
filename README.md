
# SOC Detection Lab

## Project Overview

A hands-on cybersecurity lab focused on SOC operations, threat hunting, incident response, and detection engineering.

This project explores how adversary techniques generate security telemetry and how that telemetry can be transformed into actionable detections.

Each investigation includes practical attack simulations, security event analysis, SPL queries, detection rules, and validation evidence.

## Objectives

- Simulate adversary techniques in a controlled environment.
- Analyze endpoint, network, and identity telemetry.
- Develop and validate SIEM detection rules.
- Investigate security events using threat hunting queries.
- Evaluate false positives and detection tuning strategies.
- Document findings and investigation methodologies.

## Lab Architecture

| System | Role |
|---|---|
| DC01 | Windows Server 2025 - Domain Controller |
| CLIENT01 | Windows 11 - Domain-joined Endpoint |
| KALI01 | Kali Linux - Attack Simulation |
| SIEM01 | Ubuntu Server - Splunk Enterprise |

## Technology Stack

- Splunk Enterprise
- Splunk Universal Forwarder
- Splunk Search Processing Language (SPL)
- Active Directory
- Windows Security Event Logs
- PowerShell
- Kali Linux
- Atomic Red Team
- MITRE ATT&CK

## Detection Engineering Workflow

Attack Simulation → Telemetry Analysis → Threat Hunting → Detection Development → Detection Validation → Detection Tuning → Documentation

## Project Roadmap

| ID | Project | MITRE ATT&CK | Status |
|---|---|---|---|
| 001 | [Domain Account and Group Discovery](investigations/001-domain-account-discovery/) | T1087.002 / T1069.002 | Validated |
| 002 | [Password Spraying](investigations/002-password-spraying/) | T1110.003 | Validated |
| 003 | [Suspicious PowerShell Execution](investigations/003-suspicious-powershell/) | T1059.001 | Validated |
| 004 | [Domain Group Modification](investigations/004-domain-group-modification/) | T1098.007 | Validated (historical replay) |
| 005 | [Suspicious Kerberos Service Ticket Activity](investigations/005-suspicious-kerberos-activity/) | T1558.003 (related) | Planned |
| 006 | [Kerberos Pre-Authentication Failures](investigations/006-kerberos-preauthentication-failures/) | T1110 (related) | Planned |
| 007 | [Suspicious NTLM Authentication](investigations/007-suspicious-ntlm-authentication/) | Depends on behavior | Planned |
| 008 | [Account Lockout Investigation](investigations/008-account-lockout-investigation/) | Depends on behavior | Planned |
| 009 | [Windows Management Instrumentation](investigations/009-windows-management-instrumentation/) | T1047 | Planned |
| 010 | [Scheduled Task Creation](investigations/010-scheduled-task-creation/) | T1053.005 | Planned |
| 011 | [Windows Service Creation](investigations/011-windows-service-creation/) | T1543.003 | Planned |
| 012 | [Detection Tuning](investigations/012-detection-tuning/) | N/A | Planned |

## Validated Detection Coverage

| Detection | Data Source | Detection Method |
|---|---|---|
| Domain Account and Group Discovery | Windows Event ID 4688 | Process and command-line analysis |
| Potential Password Spraying | Windows Event ID 4625 | Threshold-based correlation |
| Potential Encoded PowerShell Execution | Windows Event ID 4688 | Encoded command parameter matching |
| Privileged Domain Group Modification | Windows Event ID 4728 | Domain Admins membership addition (historical replay) |

## Technical Skills Demonstrated

- Windows security telemetry analysis
- Active Directory security investigations
- Process and parent-child relationship analysis
- Authentication failure analysis
- SPL query development
- Source-based event correlation
- Threshold-based detection engineering
- Scheduled SIEM alert configuration
- MITRE ATT&CK mapping
- Automated detection validation
- Adversary simulation using Atomic Red Team

## Project Structure

Each investigation includes:

- Attack scenario and objectives
- MITRE ATT&CK mapping
- Security telemetry analysis
- Threat hunting queries
- Detection logic
- Validation results
- False positive considerations
- Investigation findings
- Supporting evidence

## Detection Limitations

Validated detections demonstrate successful alert generation under controlled laboratory conditions.

Production readiness, broader technique coverage, false positive reduction, and detection tuning require further evaluation.

## Disclaimer

All activities are conducted in an isolated, authorized laboratory environment for educational and defensive security purposes.

No confidential customer data or production environment information is included in this repository.

## Author

Cyber Security Analyst | SOC Operations | Incident Response

Focused on Detection Engineering, Threat Hunting, and continuous technical development.
