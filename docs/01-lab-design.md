# Phase 1: Lab design

## Goal

Build three VMs that can talk to each other, are safe to attack, and can be returned to a known-good state.

## Architecture

| VM         | Role                                  | OS             | RAM  | vCPU | IP        | Network     |
| ---------- | ------------------------------------- | -------------- | ---- | ---- | --------- | ----------- |
| Ubuntu     | SIEM (Splunk)                         | Ubuntu Desktop | 4 GB | 2    | 10.0.2.3  | NAT Network |
| Windows 10 | Victim (Sysmon + Universal Forwarder) | Windows 10     | 3 GB | 2    | 10.0.2.15 | NAT Network |
| Kali       | Attacker                              | Kali Linux     | 4 GB | 2    | 10.0.2.4  | NAT Network |

Host: Windows 11, 8 cores, 16 GB RAM, about 80 GB free SSD, VirtualBox 7.2.12.

Data flow: Kali attacks Windows. Windows (Sysmon and the Security log) produces events. The Universal Forwarder sends them over TCP 9997 to Splunk on Ubuntu, which indexes them so I can search.

## Network design decisions

**Why one shared NAT Network.** Kali must reach Windows to attack it, and Windows must reach Ubuntu to ship logs. A NAT Network lets every VM start a conversation with every other VM, while keeping all of it off my home LAN.

**Why not bridged.** A bridged VM is a normal device on the real network. Port scans and brute-force attempts from Kali could reach devices I do not own or have permission to test, could disrupt services or lock out accounts, and a typo in an IP address could point an attack at the real network.

**Why not plain NAT.** With plain NAT every VM sits in its own private bubble and the VMs cannot see each other.

**What I got wrong first.** Kali started on a bridged adapter while Ubuntu and Windows were on a NAT Network. Different virtual networks meant Kali and the other two could not reach each other. Moving Kali onto the same NAT Network fixed it (see the troubleshooting log).

**TODO (your words):** one or two sentences on what you learned about NAT versus bridged, in your own language.

## Resource allocation

RAM: 4 GB Kali, 4 GB Ubuntu, 3 GB Windows. That leaves about 5 GB for the Windows 11 host. Splunk is the heaviest VM, so it gets the most.
CPU: 2 vCPUs per VM, 6 of the host's 8 cores, leaving 2 for the host.

## Snapshot strategy

- A baseline snapshot of all three VMs before changing anything.
- A snapshot after each phase works (for example `phase3-pipeline-ok`).
- Before each attack, snapshot Windows and Ubuntu together, so Splunk and the forwarder stay consistent. Reverting only Windows would leave the old events in Splunk and can make the forwarder resend events.
- Delete old snapshots when they are no longer needed, because disk space is limited.

**TODO:** list the snapshots you actually took, with dates.

## Verification

- [ ] All three VMs got 10.0.2.x addresses and ping each other
- [ ] VirtualBox network settings show NAT Network on all three
      ![vbox network configuration screenshots](../images/VM_networks.png)
- [ ] The Splunk page loads from the Windows VM at `http://10.0.2.3:8000`
      ![splunk on windowsvm](../images/splunk_windowVM.png)
- [ ] `Test-NetConnection 10.0.2.3 -Port 9997` returns `TcpTestSucceeded : True`
      ![connection test from windows on powershell screenshots](../images/test_connection.png)
