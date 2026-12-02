# Investigation 003 — Suspicious PowerShell Execution

![Manual PowerShell Execution](./evidence/PowerShell_ManualExecution.png)

## 1. Objective

Detect suspicious PowerShell execution involving encoded commands, investigate the associated Windows telemetry, and implement a host-independent detection rule in Splunk.

## 2. MITRE ATT&CK Mapping

| Attribute | Details |
|---|---|
| Tactic | Execution |
| Technique | Command and Scripting Interpreter |
| Sub-technique | PowerShell |
| Technique ID | T1059.001 |
| Simulation | Manual Adversary Simulation |
| Detection Platform | Splunk Enterprise |
| Severity | Medium |

## 3. Telemetry Validation

Windows Security and PowerShell Operational logs were examined to identify available telemetry.

```spl
index=main (EventCode=4103 OR EventCode=4104)
| stats count by host sourcetype EventCode
```

PowerShell Script Block Logging (Event ID 4104) was confirmed on CLIENT01.

![Telemetry Validation](evidence/EventCode4103_04.png)

## 4. Adversary Simulation

A benign PowerShell command was encoded using Base64 and executed on CLIENT01.

```powershell
$command = 'Write-Output "SOC Lab PowerShell Test"'
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
powershell.exe -EncodedCommand $encoded
```

The objective was to reproduce encoded PowerShell execution without executing a malicious payload.

![Manual PowerShell Execution](evidence/PowerShell_ManualExecution.png)

## 5. Threat Hunting

### Windows Event ID 4688 — Process Creation

```spl
index=main sourcetype="WinEventLog:Security"
EventCode=4688 New_Process_Name="*\\powershell.exe"
Process_Command_Line="*-EncodedCommand*"
| table _time host New_Process_Name Creator_Process_Name Process_Command_Line
| sort - _time
```

The process creation event exposed the PowerShell executable, parent process, encoded command-line parameter, and Base64 content.

![Process Creation](evidence/PowerShell4688.png)

### Windows Event ID 4104 — Script Block Logging

```spl
index=main host=CLIENT01 EventCode=4104
| table _time host EventCode Message
| sort - _time
```

Script Block Logging provided visibility into the readable PowerShell script content.

![PowerShell Event 4104](evidence/EventCode4104.png)

![Script Block Analysis](evidence/Scriptblock4104.png)

### Global Raw Event Search

When the log source, hostname, event ID, and field names are unknown, a keyword-based search can help identify relevant telemetry.

```spl
index=* "*SOC*Test*"
| stats count by index host source sourcetype
```

This approach supports initial data discovery before narrowing the investigation to specific fields and log sources.

## 6. Detection Engineering

A host-independent SPL detection rule was developed to identify selected EncodedCommand parameter variations.

```spl
index=main sourcetype="WinEventLog:Security" EventCode=4688
New_Process_Name="*\\powershell.exe"
| regex Process_Command_Line="(?i)\s-(e|ec|enc|encodedcommand)\s+"
| table _time host New_Process_Name Creator_Process_Name Process_Command_Line
| sort - _time
```

### Detection Logic

- Identify Windows process creation events.
- Match PowerShell executable names.
- Inspect command-line arguments.
- Detect selected encoded command parameter variations.
- Return relevant process and host information.

The detection is not restricted to a specific hostname.

## 7. Alert Configuration

| Parameter | Configuration |
|---|---|
| Alert Name | Potential Encoded PowerShell Execution |
| Alert Type | Scheduled |
| Cron Schedule | */5 * * * * |
| Search Window | Last 5 minutes |
| Trigger Condition | Number of results greater than 0 |
| Trigger Mode | For each result |
| Severity | Medium |
| Throttling | Disabled |

![Alert Configuration](evidence/PowershellAlertRule.png)

## 8. Detection Validation

The benign encoded PowerShell simulation was used to test the detection workflow.

The detection search successfully identified the process creation event containing the EncodedCommand parameter.

### Scheduled Alert Evidence

![Splunk Alert Page](evidence/SplunkAlertPagePowerShellExec.png)

![Alert Investigation](evidence/AlertViewPowershellExec.png)

## 9. SOC Investigation Methodology

| Investigation Stage | Purpose |
|---|---|
| Detection | Identify suspicious PowerShell execution |
| Process Analysis | Examine executable and parent process |
| Command-Line Analysis | Identify encoded execution parameters |
| Script Block Analysis | Examine readable script content |
| Contextual Analysis | Determine whether the activity is legitimate or suspicious |

Event ID 4688 is used as the primary detection source, while Event ID 4104 provides additional investigation context.

## 10. Limitations and Future Improvements

- Encoded PowerShell execution is not inherently malicious.
- Legitimate administrative tools may generate similar events.
- Only the full EncodedCommand parameter was practically validated.
- Additional parameter variations require further testing.
- PowerShell Core (pwsh.exe) is not covered by the current rule.
- Automatic correlation between Event IDs 4688 and 4104 has not been implemented.
- False-positive analysis and detection tuning remain future improvements.
- Manual simulation was used because the Atomic Red Team test dependency could not be resolved.

## 11. Technical Skills Demonstrated

- Windows Security Event Analysis
- PowerShell Script Block Analysis
- Splunk SPL Threat Hunting
- Regular Expression-Based Detection
- Detection Engineering
- Scheduled Alert Configuration
- Global Raw Event Search
- MITRE ATT&CK Mapping
- SOC Investigation Methodology

## 12. References

- [MITRE ATT&CK — T1059.001](https://attack.mitre.org/techniques/T1059/001/)
- [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team)
- [Splunk Documentation](https://docs.splunk.com/)

---

All activities were performed in an isolated and authorized cybersecurity lab environment for educational and defensive security purposes.
