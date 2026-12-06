# Purple-Team Detection Lab (Splunk)

A home lab where I attack a Windows 10 machine from Kali, find the evidence in Splunk, write a detection for it, and map it to MITRE ATT&CK. Later I will rebuild the same detections in Wazuh and compare the two SIEMs.

**Status:** in progress (Phase 3 complete, Phase 4 next)

## Architecture

| VM | Role | OS | RAM | vCPU | IP |
|----|------|----|-----|------|----|
| Ubuntu | SIEM (Splunk Enterprise 10.4.3) | Ubuntu Desktop | 4 GB | 2 | 10.0.2.3 |
| Windows 10 | Victim (Sysmon + Splunk Universal Forwarder) | Windows 10 | 3 GB | 2 | 10.0.2.15 |
| Kali | Attacker | Kali Linux | 4 GB | 2 | 10.0.2.4 |

All three VMs share one VirtualBox NAT Network, isolated from my home LAN.

```
Kali (attacker) --> Windows 10 (victim) --Sysmon + Security events--> UF --TCP 9997--> Splunk (Ubuntu)
```

## Roadmap

| Phase | Topic | Status |
|-------|-------|--------|
| 1 | Lab design: resources, networking, snapshots | Done |
| 2 | Splunk Enterprise on Ubuntu | Done |
| 3 | Sysmon + Universal Forwarder, logs arriving in Splunk | Done |
| 4 | Attack 1: port scan, detection, ATT&CK mapping | Next |
| 5 | Attacks 2 and 3 (brute force, scheduled-task persistence) | Planned |
| 6 | Wazuh rebuild and comparison | Planned |

## Documentation

- [Phase 1: Lab design](docs/01-lab-design.md)
- [Phase 2: Splunk install](docs/02-splunk-install.md)
- [Phase 3: Sysmon and forwarder](docs/03-sysmon-and-forwarder.md)
- [Troubleshooting log](docs/troubleshooting-log.md)

Each attack gets its own folder under `attacks/` with the steps, screenshots, SPL query, ATT&CK mapping and how an analyst would triage it.

## Host

Windows 11 host, 8 cores, 16 GB RAM, VirtualBox 7.2.12. Everything uses free software.
