# Project 001 - Domain Account Discovery

## MITRE ATT&CK Mapping

- Tactic: Discovery (TA0007)
- Technique: Account Discovery (T1087)
- Sub-technique: Domain Account (T1087.002)

## Objective

Investigate how domain account enumeration generates
security telemetry in an Active Directory environment.

Develop and validate a detection rule using Splunk
Enterprise.

## Investigation Workflow

- [ ] Lab readiness and telemetry validation
- [ ] Attack simulation
- [ ] Windows event analysis
- [ ] SPL threat hunting
- [ ] Detection rule development
- [ ] Detection validation
- [ ] False positive analysis
- [ ] Investigation report

## Attack Simulation

### Atomic Red Team - T1087.002

![Atomic Red Team - Domain Account Discovery](evidence/Account_DiscoveryT1087.002.png)

*Figure 1 - Atomic Red Team test configuration for Domain Account Discovery.*

| Command | Objective | MITRE ATT&CK |
| --- | --- | --- |
| `net user /domain` | Enumerate domain accounts | T1087.002 |
| `net group /domain` | Enumerate domain groups | T1069.002 |

### Technical Insight

- Tactic: Discovery (TA0007)
- Executor: Command Prompt
- Elevation Required: False
- Target Host: CLIENT01

### SOC Perspective

Windows Security Event ID 4688 provides visibility into
process creation and command-line arguments.

Domain enumeration commands may indicate adversary
discovery or legitimate administrative activity.

Test configuration reviewed. Execution pending.


In Progress

## References

- https://attack.mitre.org/techniques/T1087/002/
