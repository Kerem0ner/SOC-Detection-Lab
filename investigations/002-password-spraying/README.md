
# Project 002 - Password Spraying Detection

## Overview

This investigation demonstrates the development and validation of a threshold-based detection rule for potential password spraying activity in an Active Directory environment using Splunk Enterprise.

**Status:** Detection Validated  
**Detection Tuning:** Deferred

## MITRE ATT&CK Mapping

| Tactic | Technique | ID |
|---|---|---|
| Credential Access | Brute Force | T1110 |
| Credential Access | Password Spraying | T1110.003 |

## Lab Environment

| Component | Technology |
|---|---|
| Domain Controller | Windows Server 2025 - DC01 |
| Endpoint | Windows 11 - CLIENT01 |
| Active Directory | lab.local |
| Source IP | 192.168.56.20 |
| Destination IP | 192.168.56.10 |
| SIEM | Splunk Enterprise |
| Attack Simulation | Atomic Red Team |
| Data Source | Windows Security Event ID 4625 |

## 1. Attack Concept

Password spraying is a credential access technique in which an attacker attempts a single password against multiple user accounts.

Unlike traditional brute force attacks targeting a single account, password spraying distributes authentication attempts across multiple identities.

![Password Spraying Concept](evidence/PW_Spraying.png)

## 2. Simulation Preparation

The domain account lockout policy was reviewed before executing the simulation.

![Account Lockout Policy](evidence/AccountLock_Policy.png)

Atomic Red Team test T1110.003-1 was selected to simulate authentication attempts using native Windows utilities.

A controlled username list was prepared to limit the scope of the simulation.

![Atomic Test Details](evidence/PwSprayingT1110.003.png)

## 3. Attack Simulation

The simulation was executed from CLIENT01 against the lab domain controller.

![Atomic Test Execution](evidence/PwSparyingExecuting_Atom01.png)

The activity generated failed network authentication events on DC01.

## 4. Windows Event Analysis

Windows Security Event ID 4625 was used to investigate failed authentication attempts.

```spl
index=main sourcetype="WinEventLog:Security"
EventCode=4625 host=DC01
| table _time host Account_Name Source_Network_Address Workstation_Name Logon_Type Status Sub_Status
| sort - _time
```

![Windows Authentication Events](evidence/PwSprayingLogs_01.png)

### Observed Telemetry

| Field | Value | Description |
|---|---|---|
| Event ID | 4625 | Failed Logon |
| Host | DC01 | Event recording system |
| Source IP | 192.168.56.20 | Authentication source |
| Workstation | CLIENT01 | Source workstation |
| Logon Type | 3 | Network Logon |
| Status | 0xC000006D | Logon Failure |
| Sub Status | 0xC0000064 | User does not exist |

The observed failure code indicates authentication attempts against nonexistent usernames rather than incorrect passwords for existing accounts.

## 5. Threat Hunting and Correlation

Authentication events were aggregated by source IP address to identify attempts targeting multiple usernames.

```spl
index=main sourcetype="WinEventLog:Security" EventCode=4625
| eval username=mvfilter(Account_Name!="-")
| stats count as Failed_Attempts
        dc(username) as Unique_Users
        values(username) as Target_Users
        values(Sub_Status) as Failure_Codes
        by Source_Network_Address
| sort - Unique_Users
```

![Source-Based Correlation](evidence/PwSprayingLogs_02.png)

### Hunting Results

| Metric | Result |
|---|---|
| Source IP | 192.168.56.20 |
| Failed Attempts | 5 |
| Unique Users | 5 |
| Failure Code | 0xC0000064 |

### SPL Functions

| Function | Purpose |
|---|---|
| mvfilter() | Remove placeholder account values |
| count | Count failed authentication events |
| dc() | Count distinct usernames |
| values() | List observed field values |
| stats | Aggregate authentication telemetry |
| where | Apply detection thresholds |

## 6. Detection Engineering

A threshold-based detection rule was developed to identify potential password spraying activity.

### Detection Query

```spl
index=main sourcetype="WinEventLog:Security" EventCode=4625
| eval username=lower(mvfilter(Account_Name!="-"))
| stats count as Failed_Attempts
        dc(username) as Unique_Users
        values(username) as Target_Users
        values(Sub_Status) as Failure_Codes
        by Source_Network_Address
| where Unique_Users >= 5
| sort - Unique_Users
```

### Detection Logic

Generate an alert when at least five distinct usernames experience failed authentication attempts from the same source IP address within a five-minute search window.

### Alert Configuration

| Parameter | Value |
|---|---|
| Alert Name | Potential Password Spraying from Same Source |
| Alert Type | Scheduled |
| Cron Expression | `*/5 * * * *` |
| Search Window | Last 5 minutes |
| Threshold | At least 5 distinct usernames |
| Trigger Condition | Number of results > 0 |
| Trigger Mode | Per Result |
| Severity | Medium |
| MITRE ATT&CK | T1110.003 |

## 7. Detection Validation

The simulation was repeated after creating the scheduled detection rule.

Splunk successfully generated an automated alert on December 2, 2026, at 16:00:08 (UTC+3).

![Triggered Alert](evidence/PwSprayingAlertOnSplunk.png)

### Alert Investigation Evidence

![Alert Results](evidence/PwSprayingAlertOnSplunkLogs.png)

The automated alert confirms that the configured correlation threshold was met.

## 8. Detection Tuning and Limitations

Potential false positives include:

- Misconfigured applications and authentication services.
- Automated processes using outdated credentials.
- Multiple users sharing a common source IP address.
- Legitimate administrative or testing activities.

Detection limitations:

- Event ID 4625 does not reveal the attempted password.
- The simulation generated failures against nonexistent usernames.
- Incorrect-password attempts against existing accounts require additional validation.
- Fixed search windows may split related authentication events.
- Distributed and low-frequency password spraying may evade the current threshold.

The current threshold was selected for laboratory validation and requires production-specific tuning.

No detection exclusions were implemented.

## Investigation Workflow

- [x] Lab readiness and telemetry validation
- [x] Account lockout policy review
- [x] Attack simulation
- [x] Windows authentication event analysis
- [x] SPL threat hunting
- [x] Source-based correlation
- [x] Detection rule development
- [x] Automated alert triggering
- [ ] Existing-account wrong-password validation
- [ ] Detection tuning

## Key Takeaways

- Understanding authentication telemetry and failure codes.
- Distinguishing the event recording system from the authentication source.
- Developing threshold-based correlation using Splunk SPL.
- Identifying suspicious authentication patterns across multiple usernames.
- Validating automated SIEM detection rules.

## Evidence

All collected screenshots are available in the [evidence directory](evidence/).

## References

- [MITRE ATT&CK - T1110.003](https://attack.mitre.org/techniques/T1110/003/)
- [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)
- [Windows Security Event ID 4625](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625)

