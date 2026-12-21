# 004 - Domain Group Modification

## Objective

In this lab, I wanted to detect when a user is added to the Domain Admins group.

- MITRE ATT&CK: T1098.007
- Data source: Windows Security Event ID 4728
- SIEM: Splunk Enterprise

## 1. Audit policy

At first, I could not find Event ID 4728 in Splunk. Security Group Management auditing was disabled on DC01.

I enabled auditing, but it was disabled again about 8 seconds later. Event ID 4719 showed this change. I then configured the audit policy through GPO.

![Security Group Management audit settings](evidence/01_Audit_Policy_Configuration.png)


## 2. Group membership test

I used a normal security group called SOC-Lab-Test and added a lab user to it. This time, Event ID 4728 appeared in Splunk.

![Controlled group membership change](evidence/02_Controlled_Group_Modification.png)


![Event ID 4728 in Splunk](evidence/03_Event_4728_Telemetry.png)


I also used a previous Domain Admins membership event from December 6 as a positive test.

## 3. Detection query

I used Event ID 4728 and filtered the results by the Domain Admins group. I extracted the actor, member CN, group name and logon ID.



![Actor and member field extraction](evidence/04_Field_Extraction_Validation.png)

See [detection.spl](detection.spl).

| Test | Result |
|---|---|
| Domain Admins addition (historical event) | Match |
| SOC-Lab-Test addition (new event) | No match |

![Detection query result](evidence/05_Detection_Validation.png)


## 4. Splunk alert

- Alert name: Privileged Domain Group Modification
- Severity: High
- Schedule: Every 5 minutes
- Trigger: More than 0 results, per result
- Test time range: Last 30 days

![Splunk alert settings](evidence/06_Alert_Configuration.png)


On December 21, the scheduled alert returned one result from December 6. This confirmed that the alert worked with historical data.

![Triggered alert](evidence/07_Triggered_Alert.png)


![Historical alert result](evidence/08_Alert_Results.png)


The intended normal search window is 5 minutes. The final setting still needs to be checked.

## 5. Investigation

When this alert appears, I check who made the change, which account was added and whether the change was approved.

An approved administrator or IAM activity can also trigger this alert.

## 6. Limitations

This rule only covers additions to Domain Admins. Other privileged groups need separate coverage. The member CN may be different from the account login name.

The [Sigma rule](sigma.yml) is experimental and has not been tested. A new privileged group change has not yet been tested with the scheduled alert.

## Evidence

All eight screenshots are in the [evidence](evidence/) folder.
