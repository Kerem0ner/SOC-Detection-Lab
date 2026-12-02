# SOC Detection Lab

## Project Overview

A hands-on cybersecurity lab focused on SOC operations,
threat hunting, incident response, and detection engineering.

This project explores how adversary techniques generate
security telemetry and how that telemetry can be transformed
into actionable detections.

## Objectives

- Simulate adversary techniques in a controlled environment.
- Analyze endpoint, network, and identity telemetry.
- Develop and validate SIEM detection rules.
- Investigate security events using threat hunting queries.
- Evaluate false positives and detection tuning strategies.
- Document findings and investigation methodologies.

## Lab Architecture

| System | Role |
| --- | --- |
| DC01 | Windows Server 2025 - Domain Controller |
| CLIENT01 | Windows 11 - Domain-joined Endpoint |
| KALI01 | Kali Linux - Attack Simulation |
| SIEM01 | Ubuntu Server - Splunk Enterprise |

## Technology Stack

- Splunk Enterprise
- Splunk Universal Forwarder
- Active Directory
- Windows Security Event Logs
- Kali Linux
- Atomic Red Team (Planned)
- MITRE ATT&CK

## Detection Engineering Workflow

Attack Simulation
→ Telemetry Analysis
→ Threat Hunting
→ Detection Development
→ Detection Validation
→ Detection Tuning
→ Documentation

## Project Roadmap

| ID | Project | MITRE ATT&CK | Status |
| --- | --- | --- | --- |
| 001 | Domain Account Discovery | T1087.002 | In Progress |
| 002 | Password Spraying | T1110.003 | Planned |
| 003 | Suspicious PowerShell | T1059.001 | Planned |
| 004 | Domain Group Modification | T1098.007 | Planned |
| 005 | Detection Tuning | N/A | Planned |

## Project Structure

Each investigation will include:

- Attack scenario and objectives
- MITRE ATT&CK mapping
- Security telemetry analysis
- Threat hunting queries
- Detection logic
- Validation results
- False positive considerations
- Investigation findings

## Disclaimer

All activities are conducted in an isolated, authorized
laboratory environment for educational and defensive
security purposes.

No confidential customer data or production environment
information is included in this repository.

## Author

Cyber Security Analyst | SOC Operations | Incident Response

Focused on Detection Engineering, Threat Hunting,
and continuous technical development.
