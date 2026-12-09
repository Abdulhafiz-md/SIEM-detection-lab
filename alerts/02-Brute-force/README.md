# Alert 02: RDP Brute-Force Attack Detection & Investigation

**MITRE ATT&CK:** [T1110.001 – Password Guessing](https://attack.mitre.org/techniques/T1110/001/)  
**Severity:** High  
**Status:** True Positive  
**Platform:** Splunk Enterprise | Windows 10 | Kali Linux  
**Data Sources:** Windows Security Logs | Sysmon

---

## 1. Overview

This investigation focuses on detecting and analyzing an RDP brute-force attack against a Windows 10 host.

The detection identifies multiple failed RDP authentication attempts against the same account from a single source IP, followed by a successful authentication from that same source.

The objective was not only to identify the brute-force activity but also to determine whether the compromised credentials were subsequently used to establish an interactive session.

### Alert Details

| Attribute          | Description                                    |
| :----------------- | :--------------------------------------------- |
| Alert Name         | Multiple Failed RDP Logons Followed by Success |
| Attack Technique   | T1110.001 – Password Guessing                  |
| Severity           | High                                           |
| Target Host        | 10.0.2.15 (Windows 10)                         |
| Source Host        | 10.0.2.4 (Kali Linux)                          |
| Target Account     | `tcm`                                          |
| Service            | Remote Desktop Protocol (RDP)                  |
| Destination Port   | 3389                                           |
| Detection Platform | Splunk                                         |
| Index              | `wineventlog`                                  |

---

## 2. Detection Logic

The detection is based on Windows Security Event IDs:

| Event ID | Description      | Significance                                      |
| :------: | :--------------- | :------------------------------------------------ |
|   4625   | Failed Logon     | Indicates an unsuccessful authentication attempt. |
|   4624   | Successful Logon | Indicates that authentication succeeded.          |

**Detection conditions:**

- At least five failed authentication attempts.
- Attempts target the same account.
- Attempts originate from the same source IP.
- A successful authentication follows the failures.
- The successful authentication originates from the same source IP.

### SPL Query

```spl
index="wineventlog" (EventCode=4625 OR EventCode=4624) Account_Name=tcm
| sort _time
| table _time, EventCode, src_ip, Account_Name, Logon_Type
```

![initial Detection spl](../../images/bruteforce_spl.png)

This query retrieves authentication events for the target account and displays them chronologically.

## 3. Lab Environment & Attack Simulation

A controlled brute-force simulation was performed to validate the detection.

| Component         | Configuration                 |
| :---------------- | :---------------------------- |
| Attacking Machine | Kali Linux                    |
| Attacker IP       | 10.0.2.4                      |
| Target Machine    | Windows 10                    |
| Target IP         | 10.0.2.15                     |
| Target Account    | `tcm`                         |
| Protocol          | RDP                           |
| Port              | 3389                          |
| Tool              | Hydra                         |
| Wordlist          | 10 entries                    |
| Correct Password  | Included in the test wordlist |

The simulation generated multiple failed authentication attempts followed by one successful authentication.

The activity was conducted within an isolated lab environment.

---

## 4. Investigation

### Step 1: Confirm the Authentication Pattern

The first step was to examine the authentication events in Splunk and determine whether the failures and subsequent success shared the same source IP and target account.

### Observed Events

| Timestamp    | Event ID | Source IP | Account | Logon Type | Result      |
| :----------- | :------: | :-------- | :------ | :--------: | :---------- |
| 14:15:18.585 |   4625   | 10.0.2.4  | tcm     |     3      | Failed      |
| 14:15:18.586 |   4625   | 10.0.2.4  | tcm     |     3      | Failed      |
| 14:15:18.586 |   4625   | 10.0.2.4  | tcm     |     3      | Failed      |
| 14:15:18.588 |   4625   | 10.0.2.4  | tcm     |     3      | Failed      |
| 14:15:18.660 |   4625   | 10.0.2.4  | tcm     |     3      | Failed      |
| 14:15:20.705 |   4625   | 10.0.2.4  | tcm     |     3      | Failed      |
| 14:15:20.708 |   4625   | 10.0.2.4  | tcm     |     3      | Failed      |
| 14:15:20.784 |   4625   | 10.0.2.4  | tcm     |     3      | Failed      |
| 14:15:22.767 | **4624** | 10.0.2.4  | tcm     |     3      | **Success** |

### Findings

- 8 failed authentication attempts.
- 1 successful authentication.
- All events originated from `10.0.2.4`.
- All attempts targeted the `tcm` account.
- The activity occurred within approximately 2.2 seconds.

The unusually short interval between authentication attempts strongly suggests automated password guessing rather than normal human interaction.

**Conclusion:** The authentication pattern is consistent with an RDP brute-force attack, and the successful authentication confirms that the correct credentials were discovered.

---

### Step 2: Determine Whether the Credentials Were Used

After confirming the successful authentication, the next objective was to investigate whether the attacker performed any activity after authentication.

The successful Event ID 4624 contained the following Logon ID:

```text
0xA0E92
```

This identifier was used to correlate the authentication event with Sysmon telemetry.

**Process Creation Search (Event ID 1):**

```spl
index=sysmon EventCode=1 LogonId=0xA0E92
```

![sysmon eventCode=1](../../images/spl_logonid.png)

**Network Connection Search (Event ID 3):**

```spl
index=sysmon EventCode=3 LogonId=0xA0E92
```

### Results

| Investigation       | Sysmon Event | Result             |
| :------------------ | :----------: | :----------------- |
| Process Creation    |  Event ID 1  | No matching events |
| Network Connections |  Event ID 3  | No matching events |

### Understanding the Results

The absence of Sysmon events initially raises the question of whether the attacker actually established a session.

However, examining the Logon Type provides important context.

| Logon Type | Description                                 |
| :--------: | :------------------------------------------ |
|     3      | Network Logon                               |
|     10     | RemoteInteractive (RDP interactive session) |

The successful authentication was recorded as **Logon Type 3**, not Type 10.

This indicates that Windows accepted the credentials through a network authentication process, but the observed event does not demonstrate that a full interactive desktop session was established.

Hydra can validate credentials through RDP authentication without opening an interactive Windows desktop.

Therefore, the absence of corresponding process creation and network activity is consistent with the observed authentication behavior.

**Important:** No matching Sysmon events do not prove that the host was completely clean. They only mean that no matching telemetry was found for the specific Logon ID and event types investigated.

---

## 5. Detection Tuning & False Positives

A detection must identify malicious behavior without generating excessive false positives.

| Scenario                                      | Potential Impact                   | Recommended Handling                                                        |
| :-------------------------------------------- | :--------------------------------- | :-------------------------------------------------------------------------- |
| User repeatedly enters an incorrect password  | Multiple failed logons             | Apply a reasonable failure threshold and time window.                       |
| Service account uses an outdated password     | Repeated authentication failures   | Investigate known service accounts and use carefully maintained exceptions. |
| Automated script retries authentication       | May resemble brute-force activity  | Correlate with known automation sources and expected behavior.              |
| Slow password guessing                        | May evade a short detection window | Implement longer lookback windows and complementary detections.             |
| Successful authentication from a different IP | May be unrelated to the failures   | Investigate the successful authentication separately.                       |

### Known Detection Limitations

**1. Slow Password Guessing**

An attacker who distributes attempts over a longer period may evade a five-minute detection window.

A longer lookback period or additional behavioral detection is needed.

**2. Manual Event Correlation**

The current query retrieves events but does not automatically determine whether the required sequence occurred.

A production detection should correlate the events programmatically.

**3. Telemetry Limitations**

The absence of Sysmon events does not guarantee that no malicious activity occurred. Other telemetry sources, including Windows Security logs and RDP operational logs, may provide additional evidence.

---

## 6. SOC Triage Playbook

The following workflow summarizes how an L1 SOC analyst should investigate this alert.

| Step | Investigation                      | Objective                                                                                |
| :--: | :--------------------------------- | :--------------------------------------------------------------------------------------- |
|  1   | Compare source IPs                 | Confirm that failures and success originate from the same source.                        |
|  2   | Examine Logon Type                 | Determine whether authentication resulted in a network logon or interactive RDP session. |
|  3   | Extract Logon ID                   | Identify the successful authentication session.                                          |
|  4   | Pivot into Sysmon                  | Search for process creation and network activity associated with the Logon ID.           |
|  5   | Assess credential compromise       | Determine whether the credentials should be considered compromised.                      |
|  6   | Escalate and recommend containment | Initiate appropriate incident response actions.                                          |

### Investigation Decision Matrix

| Finding                                              | Assessment                                                        | Recommended Action                   |
| :--------------------------------------------------- | :---------------------------------------------------------------- | :----------------------------------- |
| Failed attempts only                                 | Possible brute-force attempt                                      | Monitor and investigate source IP.   |
| Success from a different source                      | Potentially unrelated authentication                              | Investigate separately.              |
| Matching success, no post-logon activity observed    | True positive: credential compromise                              | Escalate and reset credentials.      |
| Matching success with suspicious post-logon activity | True positive: credential compromise and potential account misuse | Escalate for full incident response. |

---

## 7. Incident Report

### Executive Summary

A brute-force attack was detected against the Remote Desktop Protocol service running on Windows 10 host `10.0.2.15`.

The attacking host, `10.0.2.4`, generated eight failed authentication attempts against the `tcm` account, followed by one successful authentication.

All events occurred within approximately 2.2 seconds, indicating automated password guessing.

The successful authentication confirms that the correct credentials were discovered. However, the investigation did not identify corresponding Sysmon process creation or network connection events associated with the Logon ID.

### Incident Evidence

| Evidence              | Observation        |
| :-------------------- | :----------------- |
| Source IP             | 10.0.2.4           |
| Destination IP        | 10.0.2.15          |
| Target Account        | tcm                |
| Failed Logons         | 8                  |
| Successful Logons     | 1                  |
| Authentication Events | 4625 and 4624      |
| Successful Logon Type | 3                  |
| Logon ID              | `0xA0E92`          |
| Sysmon Process Events | No matching events |
| Sysmon Network Events | No matching events |

### Timeline

| Time                      | Activity                                               |
| :------------------------ | :----------------------------------------------------- |
| 14:15:18.585–14:15:20.784 | Eight failed authentication attempts                   |
| 14:15:22.767              | Successful authentication                              |
| Post-authentication       | Sysmon correlation performed; no matching events found |

### Assessment

**Classification: True Positive**

The investigation confirmed that the `tcm` account credentials were successfully guessed through automated password guessing.

There was no evidence of subsequent interactive desktop activity in the telemetry examined.

However, the absence of post-authentication Sysmon events does not reduce the significance of the successful authentication.

The credentials should be treated as compromised.

### Recommended Response Actions

1. Escalate the incident to the appropriate security team.
2. Force a password reset for the compromised account.
3. Review whether RDP access is necessary from the source network.
4. Restrict RDP access to trusted hosts and authorized network segments.
5. Monitor the affected account and source IP for subsequent suspicious activity.
6. Review other authentication events to identify possible additional compromised accounts.

---

## 8. Lessons Learned

This investigation provided practical experience with several important SOC concepts:

- Windows Security Event IDs 4624 and 4625.
- Detecting automated password guessing.
- Mapping authentication activity to MITRE ATT&CK.
- Investigating RDP Logon Types.
- Using Logon IDs to correlate authentication and endpoint telemetry.
- Investigating Sysmon process creation and network connection events.
- Distinguishing credential validation from an interactive RDP session.
- Identifying detection limitations and potential false positives.
- Writing evidence-based incident reports and recommending containment actions.

---

### Final Takeaway

This investigation demonstrates that identifying a successful authentication is only the beginning of an investigation.

A SOC analyst must establish whether the authentication was suspicious, determine what access was obtained, correlate available endpoint telemetry, understand visibility limitations, and recommend appropriate containment actions.

**The key finding in this case was not simply that a brute-force attack occurred, but that the attacker successfully obtained valid credentials.**

---
