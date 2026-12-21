# 004 — Privileged Domain Group Modification

## Objective

Detect additions to Domain Admins using Windows Security Event ID 4728 in an isolated Active Directory lab. MITRE ATT&CK: T1098.007 (Additional Local or Domain Groups).

## Telemetry and visibility

DC01 forwards Windows Security events to Splunk Enterprise (index main, sourcetype WinEventLog:Security). Security Group Management auditing was initially disabled. A manual audit change was reverted within 7.6 seconds, as observed in two Event ID 4719 records. The audit setting was subsequently configured through the domain controller GPO and a fresh nonprivileged group membership change produced Event ID 4728.

## Controlled validation

| Test | Date | Result |
|---|---|---|
| Historical Domain Admins addition (Atomic Red Team) | 2026-12-06 | Positive match |
| Nonprivileged SOC-Lab-Test group addition | 2026-12-21 | Telemetry received; excluded by privileged-group filter |
| Scheduled alert against historical telemetry | 2026-12-21 | High severity, per result, one matching event |

The new test did not grant administrative privileges. The temporary test group was removed after validation.

## Detection

See [SPL rule](detection.spl) and [experimental Sigma rule](sigma.yml). The SPL extracts the actor and member CN separately from the rendered event. The member CN is not necessarily the sAMAccountName.

## Alert configuration

- Name: Privileged Domain Group Modification
- Schedule: every five minutes (cron: */5 * * * *)
- Trigger: results greater than zero, per result
- Severity: High
- Historical validation window: last 30 days
- Intended ongoing window: last five minutes (final setting not independently verified)

The alert triggered at 15:15:03 +03 on 2026-12-21. Its result was the historical 4728 event from 2026-12-06, not a new privileged membership change.

## Investigation and false positives

Review the actor, added member, target group, domain controller and logon ID. Correlate with authentication and account-management telemetry, verify the change ticket and authorization, and assess the member's current privileges. Approved administrator or identity-management changes can legitimately match; do not automatically suppress all administrator activity.

## Limitations

The SPL is scoped to Domain Admins additions and English rendered event fields. Other privileged groups, localized names, nested membership and other group scopes require additional coverage. Sigma has not been independently validated. Live privileged-group alerting, ingestion-delay handling and duplicate prevention remain future work.

## Evidence

Screenshot files are pending upload. The validation results above are based on observed lab screenshots.
