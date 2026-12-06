# Troubleshooting log

Format: symptom, evidence, cause, fix, lesson.

## 1. Kali could not reach the other VMs

- **Symptom:** Kali could not ping Windows or Ubuntu.
- **Evidence:** Kali was on a bridged adapter, Ubuntu and Windows on a NAT Network.
- **Cause:** They were on different virtual networks. A NAT Network drops unsolicited inbound traffic from outside it.
- **Fix:** Moved Kali onto the same NAT Network. Kali 10.0.2.4, Ubuntu 10.0.2.3, Windows 10.0.2.15, all pinging each other.
- **Lesson:** Different subnets alone do not block traffic. The direction of the first packet and the network mode decide it.

## 2. Splunk started as root, then would not start as my user

- **Symptom:** Starting Splunk as my user failed with "Pid file unreadable: Permission denied" and "port 8000 already bound".
- **Evidence:** `ls -ld ~/splunk/var` showed owner `root`.
- **Cause:** I had started Splunk with `--run-as-root`, so root created `var/`. `sudo ./splunk stop` printed only the root warning and never stopped the process (it needs `--run-as-root`), so the old Splunk kept the port and kept writing root-owned files.
- **Fix:** `./splunk stop --run-as-root`, confirm port 8000 was free with `ss -tlnp`, `chown -R` the folder back to my user, start without sudo.
- **Lesson:** Stop the process first, then fix ownership. Running a service as root is also bad practice: a flaw in it would give an attacker root.

## 3. Installing an add-on failed: "Requires license feature='Auth'"

- **Symptom:** Splunk Web refused to install an app.
- **Evidence:** The error named the `Auth` license feature; Splunk was installed about 70 days earlier.
- **Cause:** The 60-day Enterprise trial had expired and Splunk fell back to the Free license, which has no authentication, and app management needs it in Splunk 10.
- **Fix:** Installed add-ons manually by extracting the `.spl` files into `~/splunk/etc/apps/` and restarting. **TODO:** note here whether you applied for a Splunk developer license.
- **Lesson:** Know your license state. The Free license also limits other features, so check them before relying on alerts.

## 4. The forwarder shipped the Security log but not Sysmon

- **Symptom:** `index=sysmon` was empty while `index=wineventlog` had events from the same host.
- **Evidence:** `splunkd.log` on the Windows VM showed `Could not subscribe to Windows Event Log channel 'Microsoft-Windows-Sysmon/Operational': errorCode=5`. `btool` showed the stanza had loaded, and `Get-WinEvent -ListLog *Sysmon*` showed the channel held thousands of events.
- **Cause:** Error code 5 is access denied. The forwarder runs as `NT SERVICE\SplunkForwarder`, which could read Security but not the Sysmon channel.
- **Fix:** Added that account to the local `Event Log Readers` group and restarted the service.
- **Lesson:** Each event channel has its own access list. This is least privilege, better than running the forwarder as Local System.

## 5. Events arrived but fields were not extracted

- **Symptom:** `index=sysmon | stats count by EventCode` showed nothing.
- **Evidence:** Raw XML events existed, but no `EventCode` field.
- **Cause:** `stats ... by field` silently drops events that lack the field, and the XML was not being parsed. The Sysmon add-on alone was not enough: the `XmlWinEventLog` sourcetype also needs the Splunk Add-on for Microsoft Windows.
- **Fix:** Installed both add-ons manually and restarted Splunk.
- **Lesson:** Splunk extracts fields at search time. Missing dependencies fail quietly, so check each one.
