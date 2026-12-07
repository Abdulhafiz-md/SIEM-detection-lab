# Phase 3: Sysmon and the Universal Forwarder

## How the evidence travels

1. **Sysmon** is a driver in the Windows kernel. It registers for callbacks (a process starts, a network connection opens, a file is created) and writes a structured record to the event log channel `Microsoft-Windows-Sysmon/Operational`. The event ID says what happened (1 process creation, 3 network connection, 11 file create, 13 registry change). An XML config decides what gets logged.
2. The **Universal Forwarder** reads the event log channels I list in `inputs.conf`, remembers how far it has read, and sends new events over TCP to Splunk's receiving port (9997).
3. **Splunk** indexes the events. Field extraction happens at search time, using add-ons.

## Sysmon

- Sysmon 15.21, running as service `Sysmon64`.
- Config file `sysmonconfig-export.xml`, a community config. you can get the config from `https://github.com/SwiftOnSecurity/sysmon-config` and its SHA256 hash is `SHA256=055FEBC600E6D7448CDF3812307275912927A62B1F94D0D933B64B294BC87162`
- What the config does: ProcessCreate logs everything except known-noisy processes (so command lines for tools like `schtasks.exe` are recorded). NetworkConnect logs only suspicious tools, risky folders and certain ports. FileCreate and registry rules watch persistence locations, including `C:\Windows\System32\Tasks` and Run keys. ImageLoad is disabled.
- Limitation: a port scan against closed ports completes no connections, so Sysmon alone will show little. Phase 4 adds Windows Filtering Platform auditing (Security event 5152) for that reason.

## Universal Forwarder

- Installed on Windows 10, receiver `10.0.2.3:9997`, runs as the service account `NT SERVICE\SplunkForwarder`.
- `configs/inputs.conf` in this repo is the file I used. It reads the Sysmon channel (index `sysmon`, XML rendering) and the Security log (index `wineventlog`).

## Add-ons (Ubuntu)

Installed manually into `~/splunk/etc/apps/` because the web interface blocks app installs on the Free license:

- Splunk Add-on for Sysmon
- Splunk Add-on for Microsoft Windows (needed to parse the XmlWinEventLog sourcetype)

## Verification

- [ ] `index=sysmon | stats count by EventCode` returns a table

      ![splunk sysmon EventCode status screenshot](../images/splunk_sysmon_eventcode.png)

- [ ] An event shows fields such as `Image` and `CommandLine`

      ![splunk intersting fields](../images/splunk_interstingFields.png)

- [ ] `| tstats count where index=* by index, host` shows the Windows host in both indexes

      ![splunk statistics of the two indexes screenshots ](../images/splunnk_tstats_count.png)

## Problems met in this phase

Access denied reading the Sysmon channel, and events arriving but not parsed. See `troubleshooting-log.md`.
