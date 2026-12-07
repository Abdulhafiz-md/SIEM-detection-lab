# Phase 2: Splunk Enterprise on Ubuntu

## What Splunk does

`splunkd` is the main process. It receives raw text, splits it into events, gives each event a timestamp, and stores it in compressed files called buckets inside an index. A search reads those index files rather than scanning raw logs, which is why searching is fast. Splunk also indexes its own logs into the `_internal` index, so if `_internal` has data, indexing works before any other machine sends anything.

## Setup

- Splunk Enterprise 10.4.3 (Linux, amd64), extracted to `~/splunk` on the Ubuntu VM.
- Runs as my normal user, not root (see troubleshooting log).

| Port | Purpose                        |
| ---- | ------------------------------ |
| 8000 | Web interface                  |
| 8089 | Management                     |
| 8191 | KV store                       |
| 9997 | Receiving data from forwarders |

## Configuration done

- Created indexes `sysmon` and `wineventlog` (separate indexes keep searches fast and allow different retention).
- Enabled receiving on port 9997 (Settings, Forwarding and receiving).

## Verification

- [ ] Splunk starts as my normal user with no root warning
      ![splunk start on ubuntu terminal screenshots](../images/splunk_start.png)
- [ ] `index=_internal | head 5` returns events: Splunk is indexing and searching
      ![splunk indexed for internal screenshots](../images/splunk_index.png)
- [ ] Indexes `sysmon` and `wineventlog` exist

      ![splunk sysmon index](../images/splunk_sysmon_index.png) ![splunk wineventlog index]
      (../images/splunk_winevent_log.png)

- [ ] Receiving port 9997 is enabled

      ![splunk Receiving port 9997 ](../images/splunk_recieving_Port.png)

## Problems met in this phase

See `troubleshooting-log.md`: Splunk started as root, and the trial license expiring.
