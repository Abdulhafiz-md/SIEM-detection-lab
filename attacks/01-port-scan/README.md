# Alert 01: Port scan (T1046)

## Alert definition

|                   |                                                                                                             |
| ----------------- | ----------------------------------------------------------------------------------------------------------- |
| Alert name        | Port scan: many blocked destination ports from one source                                                   |
| ATT&CK            | T1046 Network Service Discovery (Discovery)                                                                 |
| Severity          | Medium. Reconnaissance usually comes before a real intrusion attempt, but it is not an intrusion by itself. |
| Data source       | Windows Security log, event 5152 (Filtering Platform packet drop), index `wineventlog`                      |
| Log prerequisite  | `auditpol /set /subcategory:"Filtering Platform Packet Drop" /success:disable /failure:enable`              |
| Logic             | One source address touches more than 50 distinct destination ports in one minute                            |
| Designed schedule | Every 5 minutes over the last 5 minutes. In this lab I run it manually (Splunk is on the Free license).     |

### Detection query

```
index="wineventlog" EventCode=5152
| bin _time span=1m
| stats dc(Destination_Port) as distinct_ports, count by _time, Source_Address
| where distinct_ports > 50
```

### Why this data source

Sysmon does not see a scan against closed ports, because no connection is ever completed. The Windows firewall sees every packet, so the evidence is in the firewall drops. Knowing which log sees which stage of an activity decides which source to collect.

## Test activity (what generated the alert)

From Kali (10.0.2.4) against the Windows 10 host (10.0.2.15), on 2026-12-07 around 14:40:

```
sudo nmap -sS -p 1-1000 -T4 10.0.2.15
```

A SYN scan of the first 1,000 ports.

![nmap scan result](../../images/nmap_scan_on_vm_01.png)

## Tuning and false positives

- Normal activity over a 40-minute window (13:58 to 14:38) had at most **2** distinct destination ports per source per minute, mostly multicast addresses and a few public IPs. The threshold of 50 is far above that.
- Likely false positives in a real network: authorized vulnerability scanners, network inventory tools, monitoring systems. Handle them with an allowlist of known scanner addresses, not by raising the threshold.
- Known gap: a slow scan (a few ports per minute) stays under the threshold. A longer window (10 to 60 minutes, with a scaled threshold) would catch it.
- Known gap: probes of ports the firewall allows are not logged as drops.

normal activity(before nmap):

![screenshot before nmap scan](../../images/event_5152_bf_nmap.png)

after nmap scan:

![screenshot after nmap scan](../../images/event_5152_after_nmap.png)

Detection Query:

![Detection spl query](../../images/splunk_detection_for_nmap.png)

## Triage playbook

When this alert fires, work through these questions in order.

**1. Who is the source?** Internal or external? Known scanner, server, or workstation? Check the asset inventory.

**2. What was targeted?** The ports show the intent.

```
index="wineventlog" EventCode=5152 Source_Address=10.0.2.4
| stats count by Destination_Port
| sort - count
| head 20
```

Ports such as 22, 445 or 3389 point at remote access or lateral movement.

**3. Did anything follow?** Look for successful logons and repeated failed logons from the same address after the scan.

```
index="wineventlog" (EventCode=4624 OR EventCode=4625) Source_Address=10.0.2.4
```

**4. Was it authorized?** Check for a scheduled scan or a change ticket.

**5. Decide.**

| Finding                                 | Decision                                                     |
| --------------------------------------- | ------------------------------------------------------------ |
| Authorized scanner                      | Close as benign, add to allowlist                            |
| Unknown internal host, nothing followed | Escalate to the host owner, monitor the source for 24 hours  |
| External source, or a logon followed    | True positive: escalate, block the source, start an incident |

## Incident report (lab example)

**Summary:** On 2026-12-07 at about 14:40, host 10.0.2.4 sent roughly 2,000 blocked packets to 997 distinct ports on 10.0.2.15 within one minute.

**Timeline:**

- 14:40: the alert logic fires. Source 10.0.2.4, 997 distinct ports, 1,994 events in the minute.
- Before 14:40: baseline shows at most 2 distinct ports per source per minute.

**Evidence:** Security 5152 events (`Source_Address=10.0.2.4`, many different `Destination_Port` values).

![Detection spl query](../../images/splunk_detection_for_nmap.png)

**Assessment:** True positive, authorized. This was my own test from the lab attacker machine. In a real environment, an unknown source would be treated as reconnaissance.

**Recommended action:** None for the lab. In production: identify the source, check for follow-up logons, block or isolate if unauthorized.

**Not covered by this alert:** slow scans, scans of allowed ports, scans that do not pass through the Windows Firewall.
