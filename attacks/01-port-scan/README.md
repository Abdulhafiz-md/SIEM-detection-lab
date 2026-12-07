# Attack 1: Port scan (T1046)

## Summary

A SYN scan from Kali against the Windows 10 victim. Windows Firewall silently drops the probes, and each dropped packet is recorded as Security event 5152. The detection counts how many distinct destination ports one source address touches in one minute.

|             |                                                                   |
| ----------- | ----------------------------------------------------------------- |
| ATT&CK      | T1046 Network Service Discovery (Discovery)                       |
| Attacker    | Kali, 10.0.2.4                                                    |
| Victim      | Windows 10, 10.0.2.15                                             |
| Data source | Windows Security log, event 5152 (Filtering Platform packet drop) |
| Date        | 2026-12-07, about 14:40                                           |

## Prerequisite on the victim

Sysmon does not see a scan against closed ports, because no connection is ever completed. The evidence is in the firewall, so I enabled auditing of dropped packets (Administrator PowerShell):

```
auditpol /set /subcategory:"Filtering Platform Packet Drop" /success:disable /failure:enable
auditpol /get /subcategory:"Filtering Platform Packet Drop"
```

The forwarder already ships the Security log to the `wineventlog` index.

## Attack

```
sudo nmap -sS -p 1-1000 -T4 10.0.2.15
```

`-sS` sends a SYN to each port and never completes the handshake, `-p 1-1000` limits the range, `-T4` speeds up the timing. Windows Firewall drops most probes without replying, so nmap sees the ports as filtered and resends each probe once, which is why the number of events is about double the number of ports.

the nmap scan result shows 3 open ports
PORT STATE SERVICE
135/tcp open msrpc
139/tcp open netbios-ssn
445/tcp open microsoft-ds

![nmap scan result](../../images/nmap_scan_on_vm_01.png)

## Evidence in Splunk

- Baseline before the scan:

[! Baseline before the scan](../../images/event_5152_bf_nmap.png)

- During the scan, one source (10.0.2.4) produced **1,994** events covering **997 distinct destination ports** in a single minute (14:40).
- 997 of 1,000 ports logged a drop.the missing 3 ports are the ones nmap reported as open (allowed ports are not logged as drops).
- Key fields: `Source_Address`, `Destination_Port`.

## Detection (SPL)

```
index="wineventlog" EventCode=5152
| bin _time span=1m
| stats dc(Destination_Port) as distinct_ports, count by _time, Source_Address
| where distinct_ports > 50
```

Result: one row, 10.0.2.4 at 14:40, 997 distinct ports, 1,994 events.

![splunk detection image](../../images/splunk_detection_for_nmap.png)

## Tuning and false positives

Normal activity over a 40-minute window (13:58 to 14:38) had at most **2** distinct destination ports per source per minute, mostly multicast addresses (224.0.0.251, 224.0.0.252) and a few public addresses. The threshold of 50 sits far above that, so there were no false positives in this window.

Likely false positives in a real network: authorized vulnerability scanners (Nessus, Qualys), network inventory tools, and monitoring systems. Handle them with an allowlist of known scanner addresses, not by raising the threshold.

## Limitations

- A slow scan (for example `-T1`, a few ports per minute) stays under 50 ports per minute. A longer window (10 to 60 minutes with a threshold scaled up) would catch it.
- Only scans of ports the firewall blocks are logged. Probes of allowed ports are not recorded as drops.
- This lab has little background traffic. A busy network would need a threshold tuned to its own baseline.

## Takeaway

A scan is noisy at the network layer, but invisible to Sysmon. Knowing which log sees which stage of an attack decided which data source I collected.
