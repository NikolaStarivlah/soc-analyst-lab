# Day 04 Lab Log — Phase 4 Complete: Windows, Linux, and Network Log Fundamentals

**Phase Completed:** Phase 4 — Windows, Linux, and Network Log Fundamentals
**Focus:** SOC Analyst L1 log interpretation, KQL query construction, ECS field literacy, raw telemetry review, and baseline-vs-anomaly investigation judgment

---

## Purpose

Phases 1–3 were infrastructure: Elastic SIEM, Suricata IDS, and Wazuh XDR, all
installed and validated. This phase was about actually reading the logs a SOC
L1 analyst lives in every day: Windows/Sysmon endpoint events, Windows Security
and System events, Linux authentication and service logs, and network/IDS
telemetry.

Running queries wasn't the point. The point was building my own reference for
each log type: which field names actually exist in *this* environment (not just
what documentation says should exist), what normal baseline activity looks
like, and how to tell routine system noise from something worth escalating.

```text
Windows 10 Victim VM -> Sysmon / Windows Event Logs -> Elastic Agent -> Elasticsearch -> Kibana Discover
Ubuntu SIEM VM -> Linux auth/service logs -> terminal review with grep, tail, and journalctl
Windows 10 Victim VM -> network activity -> Sysmon Event ID 3 and 22 -> Kibana Discover
Ubuntu SIEM VM -> Suricata IDS -> fast.log / eve.json
```

## Lab Environment Used

| System | Detail |
|---|---|
| **Ubuntu-SIEM** | Host-only IP `192.168.56.112` (confirmed via `ip a` after a VM restart caused DHCP to reassign it — see Troubleshooting below). Hosts Elasticsearch, Kibana, Fleet Server, and Suricata |
| **windows10victim** | Host-only IP `192.168.56.114`. Sysmon (SwiftOnSecurity config) + Elastic Agent enrolled through Fleet |
| **wazuh-server** | Powered off for the duration of this phase to conserve host resources; not needed for log-reading work |
| **Main analysis interface** | Kibana Discover, data view `logs-*`, time ranges Last 24 hours and full history (used specifically to distinguish "nothing recent" from "nothing ever collected") |

---

## Key Discovery: This Environment Normalizes to ECS, Not Raw Sysmon Field Names

The first real finding came before any individual event type, and it was about
method. The raw Sysmon field names documentation leads you to expect
(`winlog.event_data.Image`, `.CommandLine`, `.ParentImage`, `.User`) don't exist
anywhere in this deployment's field list.

Instead of assuming the fields were missing or broken, I expanded a raw
document into its JSON view to see the real schema. This Elastic Agent/Windows
integration version fully normalizes process telemetry into standard ECS
fields:

| ECS field | Replaces raw Sysmon field |
|---|---|
| `process.executable` / `process.name` | `Image` |
| `process.command_line` | `CommandLine` |
| `process.parent.executable` / `process.parent.args` | `ParentImage` / `ParentCommandLine` |
| `user.name` | `User` |

That's actually better than expected, because it means ECS enrichment is working
instead of leaving fields blank. But it also meant every event type from then on
needed its field names checked against a real document before any query or
column was built, instead of being taken from memory.

---

## Log and Event Scenarios Reviewed

### Sysmon Endpoint Telemetry

**Event ID 1 — Process Creation.** Query:
`winlog.channel : "Microsoft-Windows-Sysmon/Operational" and event.code : "1"`.
Columns: `process.executable`, `process.name`, `process.command_line`,
`process.parent.executable`, `process.parent.args`, `user.name`, `host.name`.
The baseline was dominated by `svchost.exe` spawning
`TiWorker.exe`/`TrustedInstaller.exe`/`taskhostw.exe` (normal Windows
servicing) and `services.exe` → `TrustedInstaller.exe`. One row stood out from
the SYSTEM-owned noise: `explorer.exe` → `mmc.exe` under `user.name : Nikola`.
That's a genuine user-driven action, and the account column is the only thing
that separates it from OS noise.

**net.exe / net1.exe drill-down.** A first wildcard search on
`process.command_line : *net*` returned mostly false matches (`netsvcs` and
other unrelated substrings). Searching
`process.name : "net.exe" or process.name : "net1.exe"` directly fixed that,
and turned up six `net user` runs, all under `user.name : SYSTEM`, with
`process.parent.executable` pointing to
`C:\Program Files (x86)\ossec-agent\wazuh-agent.exe`. That's the Wazuh agent's
own Syscollector module periodically listing local accounts for inventory, not
an attacker. The same `net user` command would be a red flag from an
interactive user session. Here it was benign automated monitoring, and it was
the parent process and account, not the command text, that settled it.

**Event ID 11 — File Created.** Query: `event.code : "11"`. As the Sysmon
schema predicts, `process.command_line` and `process.parent.executable` were
`(null)` on every row. This event type never carries that data, so it isn't a
mapping failure. Most of the volume was `mousocoreworker.exe` (Windows Update's
orchestrator) writing to `C:\Windows\SoftwareDistribution\Download\...`. I also
checked the `Temp`, `Public`, and `AppData` paths by hand, since those are the
likeliest places for a malicious drop, and found nothing unusual.

**Event ID 3 — Network Connection.** Query: `event.code : "3"`, with
`destination.ip` / `destination.port` added as columns. Only 26 hits came back
in 24 hours, since network events are far rarer than process or file events.
All of them were `OneDrive.exe` / `OneDrive.Sync.Service.exe` /
`OneDriveStandaloneUpdater.exe` under `Nikola`, almost all on port 443 to
various Microsoft cloud IPs. One row used port 80 instead of 443 to a
Microsoft-owned IP. That's exactly the kind of "breaks the pattern" detail worth
a second look in a real investigation, even though here it resolved to a
known-benign Microsoft telemetry endpoint.

**Event ID 22 — DNS Query.** Query: `event.code : "22"`, column
`dns.question.name`. Every resolved domain was Microsoft's own infrastructure
(`ecs.office.com`, `outlook.office.com`, `m365.cloud.microsoft`,
`oneclient.sfx.ms`, `default.exp-tas.com`). Two rows queried the machine's own
hostname (`DESKTOP-BN86O9N`), which is internal WMI/telemetry name resolution,
not a real external DNS lookup.

### Windows Security and System Events

**Event ID 4624 — Successful Logon.** The first query (`event.code : "4624"`)
returned 127 hits, every one `winlog.logon.type : "Service"` under SYSTEM:
Windows service startups, not human logons. Adding
`and not winlog.logon.type : "Service"` cut it to 7 rows. Some were
`DWM-1`/`UMFD-0`/`UMFD-1`, Windows' own auto-generated per-session virtual
accounts tied to boot-time processes, not real users. The other two were
genuine `Interactive` logons for `Nikola` via `svchost.exe` from loopback
(`127.0.0.1`), which was the actual console login for this session.

**Event ID 4625 — Failed Logon.** Empty. That's a valid, expected finding (no
bad-credential attempts in this window), not a broken query. An empty result
here is exactly the baseline worth having on record before ever needing to
spot a real brute-force or spray pattern.

**Event ID 4672 — Special Privileges Assigned.** 129 hits over two result pages,
all `SYSTEM` / `LOCAL SERVICE` / `NETWORK SERVICE` / `DWM-1`. No real named
account appeared anywhere, including `Nikola`, even though that account had
logged in interactively in the 4624 check. That's expected under Windows' UAC
split-token model: a standard interactive logon only gets a standard token, and
4672 only fires when something is actually run elevated, not just at logon.

**Event IDs 4720, 4732, 4726, 4740** (Account Created / Added to Group /
Deleted / Locked Out) and **System Event ID 7045** (New Service Installed) were
all queried and came back empty, consistent with no account-management or
service-installation activity during the review window.

**Sysmon Event IDs 7 and 10 — a config limitation, not a broken pipeline.**
Event ID 7 (Image/DLL Load) returned zero results even with the time range
opened to the full history. That ruled out "just quiet right now" and pointed
to a collection-level cause: the SwiftOnSecurity Sysmon configuration disables
ImageLoad monitoring by default because of its extreme volume. Event ID 10
(Process Access, the LSASS-access/credential-dumping check) got the same
treatment, starting with the bare `event.code : "10"` query and no filters
before assuming any field-name mismatch. It was also empty across all time,
which confirms ProcessAccess monitoring is disabled in this config too. Both
are documented as known visibility gaps, not as "nothing found."

### Registry Monitoring — Sysmon Event ID 13

The baseline query (`event.code : "13"`) returned 1,652 hits. Searching
"registry" in the field list turned up `registry.path` as the ECS equivalent of
the expected `TargetObject` field. Part of the baseline was `lsass.exe` writing
to its own LSA configuration keys (`HKLM\...\Control\Lsa\ProductType`,
`LsaCfgFlags`). That's the security subsystem configuring itself, which means
something quite different from anything *accessing* LSASS from outside.

A targeted follow-up scoped `registry.path` to the classic persistence
locations (`*\Run\*`, `*\RunOnce\*`, `*\Services\*`) and returned 57 hits, all
from known, legitimate executables: `UCPDMgr.exe` (Windows User Choice
Protection Driver), the Edge WebView2 updater's `setup.exe`, `WMIADAP.EXE` (WMI
Performance Adapter re-registering its service keys), and `OneDriveSetup.exe`
under `Nikola`'s profile registering its own auto-start entry. That last one is
worth remembering. The *technique*, a Run-key registry write, is identical to
what malware persistence looks like; it's the *executable identity and install
path* that confirm it's legitimate. The mechanism alone can't tell you intent.

### Linux Host Logs (Ubuntu-SIEM)

**SSH authentication**
(`sudo grep sshd /var/log/auth.log | tail -n 30`) showed `sshd` restarting
after the VM's reboot, then a single successful password login for `nikola`
from `192.168.56.1`. That's the VirtualBox host-only gateway address, meaning the
physical host machine, not an external source.

**sudo usage** (`sudo grep sudo /var/log/auth.log | tail -n 30`) showed exactly
two sudo sessions, and both were my own checks: the `grep sshd` command from the
previous step, and the `grep sudo` command catching its own invocation. No
unexpected users or commands.

**Service health via journalctl** covered `ssh`, `elasticsearch`, and `kibana`.
I ran it specifically because the VM had just rebooted, and a service that
"loaded once" isn't the same as one that survives a restart cleanly.

| Service | Result |
|---|---|
| `ssh` | Clean start-and-login pattern repeated consistently across every boot going back over two weeks of lab use |
| `elasticsearch` | Started successfully on every boot including the most recent one. The `WARNING: sun.misc.Unsafe...` and `WARNING: Unknown module: org.apache.arrow...` lines look concerning but are standard JVM deprecation notices from Elasticsearch's startup process, not errors |
| `kibana` | Actively healthy: Fleet reporting 2/2 agents healthy, content sync tasks running every minute. One notable line, a burst of `WARN: Unable to parse panelsJSON for telemetry collection` — identified as a known low-severity Kibana quirk where a saved dashboard object has a panel definition that breaks internal telemetry-stats parsing specifically, with no effect on Discover, alerting, or actual data. Flagged and explained rather than either ignored or over-escalated |

### Network and IDS — Suricata

The Suricata log files (`eve.json`, `stats.log`, `fast.log`) were actively
updating, with timestamps within minutes of the check, which ruled out a
stalled service. `fast.log` held two alerts:

```text
SURICATA Applayer Mismatch protocol both directions
[Classification: Generic Protocol Command Decode] [Priority: 3]
192.168.56.1:51156 -> 192.168.56.112:5601
192.168.56.1:51164 -> 192.168.56.112:5601
```

Field by field: the source IP is the host machine, the destination is this VM's
Kibana port, the rule SID is `2260000`, and Priority 3 is Suricata's lowest,
informational tier. It's a well-documented, generally benign signature that
fires when Suricata's protocol auto-detection gets confused by Kibana's
plain-HTTP traffic on port 5601. Almost certainly, normal browser sessions
loading Kibana during this same lab session set it off, not a real intrusion.
It was a useful reminder that the severity/priority fields matter just as much
as the signature name when triaging an alert.

---

## Troubleshooting Notes

| Problem | What Was Checked | Root Cause | Fix |
|---|---|---|---|
| Kibana unreachable via `https://192.168.56.112:5601`, browser threw `SSL_ERROR_RX_RECORD_TOO_LONG` | Nothing configures Kibana for TLS in this lab (unlike Wazuh's dashboard) | Protocol mismatch — Kibana is serving plain HTTP, and the browser was sending a TLS handshake to a non-TLS port | Connected via `http://192.168.56.112:5601` instead |
| Forgot the Ubuntu-SIEM host-only IP after a VM restart; two different logged values existed (`.112` from earlier setup notes vs `.101` from an older reference) | `ip a` on the Ubuntu-SIEM console, checked the host-only interface specifically (not the NAT interface) | DHCP reassigns host-only addresses on restart — IPs recorded in notes are a point-in-time snapshot, not fixed | Confirmed the live IP directly with `ip a` rather than trusting either recorded value |
| Expected raw Sysmon fields (`winlog.event_data.Image`, `.CommandLine`, etc.) didn't exist anywhere in the field list | Searched the field list for "Image", found only unrelated fields (`ImagePath`, `TargetImage` — which belong to different event types entirely); expanded a document's raw JSON to see the real schema | This Elastic Agent/integration version fully normalizes Sysmon data into ECS (`process.executable`, `process.command_line`, `process.parent.*`, `user.name`) instead of leaving raw fields in place | Rebuilt every subsequent query/column set around the confirmed ECS field names instead of assumed raw names |
| Wildcard search `process.command_line : *net*` (looking for `net.exe`/`net1.exe` activity) returned mostly irrelevant noise | Reviewed the actual matched command lines | The wildcard matched any substring containing "net" (`netsvcs`, etc.), not just the `net` command specifically | Queried `process.name : "net.exe" or process.name : "net1.exe"` directly instead of wildcarding the whole command line |
| Sysmon Event IDs 7 (Image Load) and 10 (Process Access) returned zero results, even after clearing time-range and field-search filters | Re-ran each as a bare, unfiltered `event.code` query; expanded the time range to the entire history before concluding anything | The SwiftOnSecurity Sysmon config disables both event types by default due to their extreme log volume — this is a collection-level gap, not a query error or missing data | Documented both as known visibility gaps in the current Sysmon config rather than "nothing suspicious found" |
| Clicking a value inside a document's detail flyout unexpectedly narrowed the whole result set from 477 to 5 | Noticed an unfamiliar filter chip had appeared under the search bar | Clicking a field value inside the flyout adds a "filter for this value" chip automatically — a different action than intended | Removed the filter chip; switched to adding columns exclusively from the main field list in the left sidebar instead of from within the flyout |

---

## What Phase 4 Proved

Field names can't be assumed, whether from documentation or from an earlier
phase's notes. Because this environment normalizes to ECS, every event type
needed its real schema confirmed against a raw document before a single query
or column was built.

An empty result is a legitimate, useful finding once it's been properly
verified with a bare query, the full time range, and no stray filters. It isn't
a failure to explain away. Some telemetry gaps are configuration decisions, not
pipeline failures, too: the SwiftOnSecurity template deliberately leaves out
Image Load and Process Access monitoring, which is a real visibility gap worth
knowing about for any future credential-dumping or DLL-hijacking investigation
in this lab.

Context decides everything. The same command, process name, or registry
technique can be completely benign or a genuine indicator, and parent process,
account, and source path did more analytical work this phase than any single
field on its own. The most repeated skill across every log type was separating
SYSTEM and service-account noise from real user activity: `net user` (the Wazuh
agent, not an attacker), 4624 logons (virtual session accounts, not a person),
and 4672 (UAC token behavior).

## Skills Practiced

The SOC analyst side was mostly query and field work: building KQL queries and
narrowing them from broad to targeted, checking fields against raw documents,
reading the ECS schema, and analyzing parent/child process chains. On top of
that came interpreting logon types, recognizing registry persistence
techniques, triaging IDS alerts by their fields and severity, and using account
context to separate automated tooling from human activity.

The security analyst side was troubleshooting with a "verify before concluding"
discipline: running bare queries before assuming field-name errors, and
checking the full time range before assuming a pipeline failure. It also
covered checking Linux service health with `journalctl` across multiple boots,
telling benign infrastructure warnings apart from real service failures, and
reading IDS signatures and priorities.

---

## Checklist

| Item | Status |
|---|---|
| Sysmon Event ID 1 (Process Creation) reviewed, ECS field mapping confirmed | Done |
| net.exe / net1.exe account-enumeration activity reviewed and attributed | Done |
| Sysmon Event ID 11 (File Created) reviewed | Done |
| Sysmon Event ID 3 (Network Connection) reviewed | Done |
| Sysmon Event ID 22 (DNS Query) reviewed | Done |
| Windows Security Event IDs 4624, 4625, 4672, 4720, 4732, 4726, 4740 reviewed | Done |
| Windows System Event ID 7045 reviewed | Done |
| Sysmon Event IDs 7 and 10 investigated; confirmed disabled by current Sysmon config, documented as a visibility gap | Done |
| Sysmon Event ID 13 (Registry) reviewed, including a targeted persistence-key search | Done |
| Linux SSH authentication log reviewed | Done |
| Linux sudo usage log reviewed | Done |
| Linux service health confirmed via journalctl (ssh, elasticsearch, kibana) | Done |
| Suricata log files and fast.log alerts reviewed | Done |
| All troubleshooting root-caused and documented | Done |

---

## Summary

This phase moved the lab from building infrastructure to actually reading logs:
Windows/Sysmon endpoint telemetry, Windows Security and System events, Linux
authentication and service logs, and network/IDS alerts, all directly in Kibana
Discover and the Ubuntu-SIEM terminal. The most significant finding wasn't a
single event. It was discovering that this environment's Elastic Agent version
normalizes Sysmon telemetry fully into ECS fields instead of keeping raw Sysmon
field names, so every query afterwards had to be built on verified field names,
not assumptions carried over from documentation or earlier notes.

Beyond that, the phase produced a working reference for what normal looks like
in this lab. SYSTEM and service-account noise dominates most event types, and
the few genuinely user-driven actions stand out by account context. Two Sysmon
event types (Image Load, Process Access) are disabled by the current
configuration, not just quiet. And a real, if low-severity, Suricata IDS alert
was triaged correctly by its priority field instead of its signature name.
Every empty result and every "normal" verdict in this log was confirmed through
a deliberate check (bare queries, full time ranges, raw JSON inspection) instead
of assumed, and that habit is what this phase was really built to reinforce.
