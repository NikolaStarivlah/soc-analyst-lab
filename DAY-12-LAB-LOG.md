# Phase 12 Detailed Lab Log - Endpoint and EDR Investigation

## Status

**Completed - October 6, 2026**

**Track 3 - Endpoint and Identity Investigation**

## Completion Summary

This phase was about investigating endpoints the way an EDR analyst would,
using Windows Sysmon telemetry in Splunk, Linux host artifacts, and a separate
check on Wazuh agent visibility. Three controlled investigations made up the
core of it: a suspicious PowerShell process chain, scheduled-task
persistence-style behavior, and Linux cron persistence.

Each case went through the same steps. Establish the host and user context,
review the process or artifact evidence, build a timeline, write down what the
evidence did and did not prove, pick a containment action, and verify cleanup.
That last step included checking that the persistence had actually stopped,
not just that the files were gone.

Before any scenario activity could be trusted, though, the pre-flight check
turned up three real problems in the telemetry pipeline. Sysmon events were
arriving in Splunk as raw XML with no extracted `EventCode`. The Phase 9
Universal Forwarder bookmark/re-scan defect was back, causing duplicate events
and bursty ingestion lag of up to ~15 minutes. And Splunk was throwing an
IOWait health warning. Each one got measured, no data turned out to be lost,
and I adapted the investigation method instead of changing forwarder
configuration mid-phase. Section 3 has the details.

All of the activity was generated on purpose inside the home lab. The
techniques were security-relevant, but the evidence did not prove malware,
credential theft, command-and-control traffic, or endpoint compromise.

### Final Deliverables

| Requirement | Result |
|---|---|
| Windows process-chain investigation | `powershell.exe -> cmd.exe -> powershell.exe -NoProfile -ExecutionPolicy Bypass -> notepad.exe` reconstructed from Sysmon Event ID 1, linked by process ID |
| Windows persistence investigation | `\Phase12\UpdaterCheck` create/query/delete lifecycle from `schtasks.exe` telemetry, plus the Task Scheduler service's on-disk artifact (Event ID 11) |
| Linux endpoint investigation | Crontab install, script, repeated execution, journal attribution, and verified cleanup on `splunk-soc` |
| Endpoint visibility | Splunk/Sysmon pipeline measured (lag, duplicates, field extraction); Wazuh agent availability verified separately |
| Timeline building | Actor, host, process or artifact, command, time, and follow-on activity documented for each case |
| Containment decisions | Close and remove decisions tied to evidence and lab context, with production responses |
| Evidence boundaries | Each case states what was observed, what could not be concluded, and which sensor supplied the evidence |

---

# 1. Objective

The point was to practice the investigation workflow that follows an EDR or
SIEM alert:

```text
Receive suspicious endpoint activity
  -> Confirm endpoint visibility
  -> Identify the user, host, process, and artifact
  -> Reconstruct the timeline
  -> Review parent and child process relationships
  -> Check persistence and follow-on behavior
  -> State what the evidence proves
  -> Select containment or closure
  -> Document cleanup and remaining visibility gaps
```

Proving a host was compromised was never the goal. The goal was showing that
suspicious endpoint behavior can be investigated without overstating the
conclusion.

---

# 2. Lab Environment and Evidence Sources

Every value below was reconfirmed live before any activity was generated.

| System | Role | Evidence used |
|---|---|---|
| `DESKTOP-BN86O9N` | Windows 10 domain workstation (`192.168.56.114`) | Sysmon Event IDs 1 and 11, process image, command line, parent process, user, integrity level |
| `splunk-soc` | Splunk Enterprise (`192.168.56.117`); also the Linux host for Investigation 3 | Raw XML event search, `rex` extraction, ingestion-lag measurement, timelines; crontab, script metadata, journal |
| `wazuh-server` | Wazuh manager (`192.168.56.116`) | Agent status and agent details, verified separately after the investigations |
| `DC01` | Domain controller | **Powered off all phase** - not needed, and kept off for host RAM |

All three host-only IPs checked out with `ip addr` / `ipconfig`, so no DHCP
drift this time.

Three identities did the work: `NIKOLA\soc.analyst1` (standard user, Medium
integrity) for Investigation 1, `NIKOLA\Administrator` (built-in, RID `-500`,
High integrity) for Investigation 2, and `nikola` (UID 1000) on `splunk-soc`
for Investigation 3.

With DC01 off, the elevated Administrator shell logged on with cached
credentials, so `whoami /groups` showed several domain groups as
`Unknown SID type`, since there was no DC to resolve the names. The RIDs
identified them instead: `-512` Domain Admins, `-519` Enterprise Admins, `-518`
Schema Admins, `-520` Group Policy Creator Owners, `-572` Denied RODC Password
Replication Group.

## Time Reference

Splunk displays **UTC**; the Windows clock is **EDT**. Splunk time = Windows
time + 4 hours. The Sysmon `UtcTime` field is UTC as well. All times in this log
are UTC unless marked otherwise. Both time settings stayed as they were, and I
converted manually.

---

# 3. Pre-Flight: Telemetry Pipeline Verification

Phase 11 left a clear instruction: before concluding that an endpoint technique
produced no evidence, confirm the collecting channel is both enabled and
configured to ship the events. Every investigation here depended on Sysmon
Event ID 1, so the pipeline got checked before any scenario activity. That
check surfaced three separate problems.

## 3.1 `EventCode=1` Matched No Sysmon Events

The first check returned exactly one event:

```spl
index=* host=DESKTOP-BN86O9N EventCode=1
| stats count latest(_time) as latest by source
```

Its only source was `WinEventLog:System`, a System-log event that happens to
share ID 1. That's the Phase 6 channel-vs-ID trap again. Sysmon itself was
running (`Get-Service Sysmon64`), and the Sysmon channel *was* arriving in
Splunk:

```spl
index=* host=DESKTOP-BN86O9N source="*Sysmon*" earliest=-24h
| stats count latest(_time) as latest by source
```

Breaking those Sysmon events down `by EventCode` returned "No results found"
despite 1,492 matching events. A raw string search for a fresh `whoami.exe`
found the event, but with an **empty** `EventCode` column, even though the raw
XML plainly contained `<EventID>1</EventID>`.

The cause: Sysmon events arrive as raw XML, and this Splunk build (no Windows
TA) doesn't extract `EventCode` from them. The telemetry existed; the field
didn't. The fix was to search with strings first and then extract with `rex`:

```spl
| rex field=_raw "<EventID>(?<EventID>\d+)</EventID>"
| rex field=_raw "<EventRecordID>(?<EventRecordID>\d+)</EventRecordID>"
| rex field=_raw "<Data Name='Image'>(?<Image>[^<]+)"
```

No configuration change was needed.

## 3.2 The Second `whoami` Was Missing - Ingestion Lag

A fresh `whoami` run at 02:12:50 UTC still hadn't shown up more than five
minutes later. Rather than guess, I measured the ingestion delay directly:

```spl
index=* host=DESKTOP-BN86O9N source="*Sysmon*" earliest=-60m
| eval lag_sec=_indextime-_time
| bin _time span=5m
| stats count avg(lag_sec) as avg_lag max(lag_sec) as max_lag by _time
```

| Bucket (UTC) | Count | Avg lag (s) | Max lag (s) |
|---|---|---|---|
| 02:00 | 453 | 498 | 900 |
| 02:05 | 1,137 | 543 | 882 |
| 02:10 | 1,173 | 364 | 573 |
| 02:15 | 79 | 71 | 246 |

Collection was running in every bucket, including the one holding the missing
event. It was just lagging up to ~15 minutes behind the Windows boot flood, and
draining. The delayed `whoami` eventually arrived with `lag_sec` 403.

## 3.3 Duplicate Events - The Phase 9 Defect Recurred

The same search showed the 02:06 `whoami` **three times** (lag 410 / 812 / 1232
s) and the 02:12 `whoami` **twice** (403 / 818 s), with copies spaced ~400
seconds apart. The forwarder's own internal logs explained why:

```spl
index=_internal host=DESKTOP-BN86O9N earliest=-60m
("winevtlog" OR "WinEventLog" OR "ExecProcessor") (log_level=WARN OR log_level=ERROR)
```

| Time (UTC) | Level | Message |
|---|---|---|
| 02:05:14 | ERROR | `splunk-winevtlog.exe` - `Unable to set seek position to the given bookmark` (x2) |
| 02:12:50 | WARN | `TcpOutputProc` - pipeline data from `splunk-winevtlog.exe` |
| 02:19:32 | WARN | same |
| 02:26:21 | WARN | same |

That's the Phase 9 signature. The VM had been off since the previous session,
the Sysmon log moved past the forwarder's saved bookmark, and after the seek
error the helper cycled roughly every 400 seconds, re-sending recent events
each time. That produced both the duplicates and the bursty lag. The 02:05:14
error also lined up with the "latest Sysmon event" from the very first check.

A per-source check showed all four channels (Application, Sysmon, Security,
System) were current, so nothing was stalled, and both `whoami` events had
eventually arrived. **Delay and duplication, but no data loss.**

## 3.4 Splunk Health Warning - IOWait

The health indicator kept cycling red -> yellow -> green during the session.
Its detail was **Resource Usage / IOWait** on `splunk-soc`, meaning host disk-I/O
pressure, consistent with the host-resource limits from Phases 10 and 11. It
adds lag but doesn't cause duplicates.

## 3.5 Decision - Adapt the Method, Not the Config

Phase 9's full fix included clearing checkpoint files. I chose not to apply it
mid-phase: the evidence was arriving intact, and Phase 9 had already built a
permanent safeguard against duplicates. Two operating rules covered the whole
phase instead:

1. Every investigation search extracts `EventRecordID` with `rex` and runs
   `dedup EventRecordID`.
2. After generating activity, wait ~7 minutes (one helper cycle) before
   concluding anything is missing.

The safeguard got tested before I relied on it: 5 raw `whoami` rows collapsed
to exactly 2 unique events (`EventRecordID` 47862 and 48699).

---

# 4. Investigation 1 - Suspicious PowerShell Process Chain

## Scenario

From the existing `soc.analyst1` PowerShell window, I opened `cmd.exe` and ran
a harmless PowerShell command with security-relevant options:

```cmd
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Set-Content -Path C:\Users\Public\phase12_inv1.txt -Value 'Phase 12 Investigation 1 - benign lab marker'; Start-Process notepad.exe"
```

It created the marker file `phase12_inv1.txt` and launched `notepad.exe` as
controlled follow-on execution. A host-side `type` confirmed the marker
content.

## Why the Behavior Matters

`-ExecutionPolicy Bypass` and `-NoProfile` show up in admin work and legitimate
automation, but they also show up a lot in malicious PowerShell. The flags are
suspicious by technique, not proof of malware.

## Splunk Search

The search uses raw-XML `rex` extraction, filters on the `EventID` pulled from
the XML instead of `EventCode=1`, and includes the dedup safeguard:

```spl
index=* host=DESKTOP-BN86O9N source="*Sysmon*" earliest="10/07/2026:02:32:00" latest="10/07/2026:02:35:00"
("powershell.exe" OR "cmd.exe" OR "notepad.exe" OR "phase12_inv1.txt")
| rex field=_raw "<EventRecordID>(?<EventRecordID>\d+)</EventRecordID>"
| rex field=_raw "<EventID>(?<EventID>\d+)</EventID>"
| where EventID="1"
| dedup EventRecordID
| rex field=_raw "<Data Name='User'>(?<User>[^<]+)"
| rex field=_raw "<Data Name='ProcessId'>(?<ProcessId>[^<]+)"
| rex field=_raw "<Data Name='ParentProcessId'>(?<ParentProcessId>[^<]+)"
| rex field=_raw "<Data Name='Image'>(?<Image>[^<]+)"
| rex field=_raw "<Data Name='ParentImage'>(?<ParentImage>[^<]+)"
| rex field=_raw "<Data Name='CommandLine'>(?<CommandLine>[^<]+)"
| table _time User ParentProcessId ParentImage ProcessId Image CommandLine
| sort _time
```

## Process Chain Recovered

| Time (UTC) | User | Parent (PID) | Process (PID) | Command line |
|---|---|---|---|---|
| 02:33:04.591 | NIKOLA\soc.analyst1 | powershell.exe (1028) | cmd.exe (2016) | `"C:\Windows\system32\cmd.exe"` |
| 02:33:16.963 | NIKOLA\soc.analyst1 | cmd.exe (2016) | powershell.exe (2100) | `powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Set-Content ... phase12_inv1.txt ...; Start-Process notepad.exe"` |
| 02:33:17.329 | NIKOLA\soc.analyst1 | powershell.exe (2100) | notepad.exe (4440) | `"C:\Windows\system32\notepad.exe"` |

Each `ProcessId` matches the next row's `ParentProcessId`. PID 1028 being the
interactive PowerShell window was confirmed, not assumed: the pre-flight
`whoami` events had the same parent PID.

### Noise in the Same Search

Six `splunk-powershell.exe` executions also came back, roughly once a minute,
running as `NT SERVICE\SplunkForwarder` with parent `splunkd.exe`. That's the
forwarder's own PowerShell helper, matched only because "powershell.exe" is a
substring of its name. Benign by context: expected parent, expected service
account, fixed install path, regular schedule.

## Follow-On Activity Check

Did the chain touch files, the network, the registry, or set up persistence?
To find out, I pulled **every** Sysmon event type from the three scenario
processes:

```spl
index=* host=DESKTOP-BN86O9N source="*Sysmon*" earliest="10/07/2026:02:32:00" latest="10/07/2026:02:40:00"
| rex field=_raw "<EventRecordID>(?<EventRecordID>\d+)</EventRecordID>"
| rex field=_raw "<EventID>(?<EventID>\d+)</EventID>"
| dedup EventRecordID
| rex field=_raw "<Data Name='ProcessId'>(?<ProcessId>[^<]+)"
| search ProcessId IN (2016, 2100, 4440)
| rex field=_raw "<Data Name='TargetFilename'>(?<TargetFilename>[^<]+)"
| rex field=_raw "<Data Name='TargetObject'>(?<TargetObject>[^<]+)"
| rex field=_raw "<Data Name='DestinationIp'>(?<DestinationIp>[^<]+)"
| rex field=_raw "<Data Name='QueryName'>(?<QueryName>[^<]+)"
| table _time EventID ProcessId TargetFilename TargetObject DestinationIp QueryName
```

Besides the three Event ID 1 rows, there was one Event ID 11:

| Time (UTC) | Event | Process | Target |
|---|---|---|---|
| 02:33:17.139 | 11 FileCreate | powershell.exe (2100) | `C:\Users\soc.analyst1\AppData\Local\Temp\__PSScriptPolicyTest_novkxz20.zri.ps1` |

That `__PSScriptPolicyTest_*.ps1` file is normal PowerShell startup behavior.
PowerShell writes a randomly named `.ps1` to the user's Temp folder to test
whether AppLocker/WDAC script policy applies, then deletes it, and Sysmon logged
it because the SwiftOnSecurity config watches `.ps1` creation. On its own it
looks alarming: a random `.ps1` in Temp right after `-ExecutionPolicy Bypass`.
But the name pattern, the timing (0.18 s after launch, before Notepad), and the
creating process all match that known artifact.

The `phase12_inv1.txt` marker produced **no** Event ID 11, because the config
doesn't log ordinary `.txt` creation in `C:\Users\Public`. That's a documented
visibility gap, and the file was proven with host-side evidence instead.

None of the three processes generated an Event ID 3 (network), 13 (registry),
or 22 (DNS).

## SOC Assessment

The evidence proved suspicious-style PowerShell execution happened. A standard
user at Medium integrity launched PowerShell from a command shell, with flags
that bypass script restrictions and skip profile loading, and that PowerShell
started a further process.

What it did **not** prove is just as important: no malware execution, no
credential theft, no command-and-control communication, no privilege
escalation (Medium integrity throughout), no persistence, no unauthorized
access, and no endpoint compromise.

**Verdict:** Suspicious by technique, benign by controlled lab context.

## Containment Decision and Cleanup

**Lab decision:** Don't isolate the host. Close as a benign simulation.

```powershell
Remove-Item C:\Users\Public\phase12_inv1.txt
Test-Path C:\Users\Public\phase12_inv1.txt       # False
Get-Process notepad -ErrorAction SilentlyContinue # nothing returned
```

**Production response:**

1. Validate whether the user was authorized to run the command.
2. Review the full parent-child process chain back to the logon session.
3. Search for encoded commands, downloads, script files, registry changes, and
   network connections from the same process tree.
4. Scope the same command line or hash across other endpoints.
5. Escalate and isolate if the activity is unexplained or accompanied by
   malicious follow-on evidence.

---

# 5. Investigation 2 - Scheduled Task Persistence-Style Behavior

## Actor Verification First

Creating an `ONLOGON` task needs elevation, and Phase 11 Issue #4 showed that
the wrong actor changes the finding. So before creating anything, the elevated
PowerShell running as `NIKOLA\Administrator` had its context checked:

```powershell
whoami                                # nikola\administrator
whoami /groups | findstr "Mandatory"  # Mandatory Label\High Mandatory Level
```

## Scenario

```powershell
schtasks.exe /Create /TN \Phase12\UpdaterCheck /TR notepad.exe /SC ONLOGON /F
schtasks.exe /Query /TN \Phase12\UpdaterCheck /V /FO LIST
```

Key `/Query` fields:

| Field | Value |
|---|---|
| TaskName | `\Phase12\UpdaterCheck` |
| Author | `NIKOLA\Administrator` |
| Task To Run | `notepad.exe` |
| Run As User | `Administrator` |
| Schedule Type | At logon time |
| Logon Mode | Interactive only |
| Last Run Time | `1999-11-30 12:00:00 AM` (placeholder) |
| Last Result | `267011` = `0x41303` `SCHED_S_TASK_HAS_NOT_RUN` |

Those last two fields prove the task was **registered but never executed**.

## Splunk Search

This search deliberately leaves out an `EventCode=1` filter, so the same query
would also catch any file or registry artifacts carrying the task name:

```spl
index=* host=DESKTOP-BN86O9N source="*Sysmon*" earliest="10/07/2026:02:48:00" latest="10/07/2026:03:02:00"
("schtasks.exe" OR "UpdaterCheck" OR "Phase12")
| rex field=_raw "<EventRecordID>(?<EventRecordID>\d+)</EventRecordID>"
| rex field=_raw "<EventID>(?<EventID>\d+)</EventID>"
| dedup EventRecordID
| rex field=_raw "<Data Name='User'>(?<User>[^<]+)"
| rex field=_raw "<Data Name='IntegrityLevel'>(?<IntegrityLevel>[^<]+)"
| rex field=_raw "<Data Name='ProcessId'>(?<ProcessId>[^<]+)"
| rex field=_raw "<Data Name='ParentProcessId'>(?<ParentProcessId>[^<]+)"
| rex field=_raw "<Data Name='Image'>(?<Image>[^<]+)"
| rex field=_raw "<Data Name='CommandLine'>(?<CommandLine>[^<]+)"
| rex field=_raw "<Data Name='TargetFilename'>(?<TargetFilename>[^<]+)"
| table _time EventID User IntegrityLevel ParentProcessId ProcessId Image CommandLine TargetFilename
| sort _time
```

## Timeline - Full Lifecycle

| Time (UTC) | Event | Actor | Process (PID) | Detail |
|---|---|---|---|---|
| 02:48:57.566 | 1 | NIKOLA\Administrator, High | schtasks.exe (2812), parent 8104 | `/Create /TN \Phase12\UpdaterCheck /TR notepad.exe /SC ONLOGON /F` |
| 02:48:57.580 | 11 | NT AUTHORITY\SYSTEM | svchost.exe (1272) | created `C:\Windows\System32\Tasks\Phase12` |
| 02:48:57.583 | 11 | NT AUTHORITY\SYSTEM | svchost.exe (1272) | created `C:\Windows\System32\Tasks\Phase12\UpdaterCheck` |
| 02:48:57.633 | 1 | NIKOLA\Administrator, High | schtasks.exe (6284), parent 8104 | `/Query /TN \Phase12\UpdaterCheck /V /FO LIST` |
| 02:59:28.518 | 1 | NIKOLA\Administrator, High | schtasks.exe (9976), parent 8104 | `/Delete /TN \Phase12\UpdaterCheck /F` |
| 02:59:28.570 | 1 | NIKOLA\Administrator, High | schtasks.exe (296), parent 8104 | `/Query /TN \Phase12\UpdaterCheck` (cleanup verification) |

Every `schtasks.exe` process shares parent PID 8104, the elevated PowerShell.

## Key Finding - The Artifact Belongs to the Service

Here's the part worth remembering. The task's XML definition on disk was
written by **`svchost.exe` running as SYSTEM** (the Task Scheduler service),
not by `schtasks.exe` and not by the Administrator. `schtasks.exe` only asks the
service, over RPC, to register the task. A hunt that looks for task creation by
the creating user or process would miss the artifact completely. What links the
two is **time and task name**: 17 ms apart, both carrying
`Phase12\UpdaterCheck`.

## Visibility Gaps

Three things the telemetry didn't show. There was no Event ID 13 for the
`TaskCache\Tree\Phase12\UpdaterCheck` registry key, even though the search
would have matched it, because the Sysmon config doesn't log that key. Cleanup
produced no file-delete event for the task file. And the COM `DeleteFolder`
call used to remove the empty `\Phase12` folder runs inside PowerShell, so it
left no process event at all.

## SOC Assessment

The evidence proved that the domain's built-in Administrator created, queried,
and deleted a scheduled task at High integrity, and that the Task Scheduler
service wrote it to disk. The logon trigger, the administrative context, and
the generic "UpdaterCheck" name make it persistence-like and worth
investigating.

It did **not** prove a malicious payload (the action was `notepad.exe`), that
the task ever ran (`SCHED_S_TASK_HAS_NOT_RUN`), credential theft, unauthorized
persistence, successful attacker access, or endpoint compromise.

**Verdict:** Persistence-style behavior observed; benign lab simulation.

## Containment Decision and Cleanup

**Lab decision:** Remove the scheduled task and its folder, and verify both are
gone.

```powershell
schtasks.exe /Delete /TN \Phase12\UpdaterCheck /F         # SUCCESS
schtasks.exe /Query /TN \Phase12\UpdaterCheck             # ERROR: cannot find the path specified
Test-Path C:\Windows\System32\Tasks\Phase12\UpdaterCheck  # False
$s = New-Object -ComObject Schedule.Service; $s.Connect()
$s.GetFolder("\").DeleteFolder("Phase12", 0)
Test-Path C:\Windows\System32\Tasks\Phase12               # False
```

`schtasks /Delete` on its own leaves the empty `\Phase12` folder behind, which
is why the folder came out separately. Removal was verified both on the host and
in Splunk.

**Production response:**

1. Confirm whether the task has an approved owner or change record.
2. Inspect the task action, arguments, working directory, trigger, and run-as
   account.
3. Review the referenced executable or script reputation and signature.
4. Search for similar tasks across endpoints, including `Tasks\` file creations
   by the Task Scheduler service.
5. Review adjacent process, file, registry, authentication, and network
   telemetry.
6. Remove or disable the task and escalate if it is unauthorized.

---

# 6. Investigation 3 - Linux Cron Persistence Timeline

## Host Choice

`splunk-soc` (Ubuntu 24.04, user `nikola`) served as the Linux host. It was
already running, and starting another VM on a host already showing IOWait
pressure made no sense. Since this case works from host artifacts rather than
a SIEM alert, the host's other role didn't affect the investigation.

## Scenario

```bash
crontab -l      # baseline: no crontab for nikola
mkdir -p ~/phase12_linux
cat > ~/phase12_linux/update-check.sh << 'EOF'
#!/bin/bash
echo "phase12 update-check ran at $(date -u '+%Y-%m-%d %H:%M:%S UTC')" >> /tmp/phase12_linux_marker.log
EOF
chmod +x ~/phase12_linux/update-check.sh
(crontab -l 2>/dev/null; echo "* * * * * /home/nikola/phase12_linux/update-check.sh") | crontab -
```

## Artifact Review

```bash
crontab -l
ls -la /home/nikola/phase12_linux/
stat /home/nikola/phase12_linux/update-check.sh
cat /home/nikola/phase12_linux/update-check.sh
cat /tmp/phase12_linux_marker.log
journalctl -u cron --since "15 min ago" --no-pager
journalctl -t crontab --since "20 min ago" --no-pager
sudo ls -la /var/spool/cron/crontabs/
```

### Script Metadata

| Field | Value |
|---|---|
| Owner | `nikola` (UID 1000 / GID 1000) |
| Mode | `0775` (`-rwxrwxr-x`) - **group-writable** |
| Birth / Modify | 03:08:32.42 |
| Change | 03:08:34.41 (`chmod +x` - inode change, content unchanged) |
| Access | 03:09:01.99 (first execution read the script) |

### Crontab File

`/var/spool/cron/crontabs/nikola` - owner `nikola`, group `crontab`, mode
`0600`, 228 bytes (the `crontab` command adds a "DO NOT EDIT" header), modified
03:08.

## Timeline

| Time (UTC) | Source | Event |
|---|---|---|
| 03:08:20 | `crontab` log (PID 10876) | `LIST` - baseline `crontab -l`, no crontab |
| 03:08:32 | `stat` | script created |
| 03:08:34 | `stat` | execute bit added |
| 03:08:41 | `crontab` log (PID 10914) | **`REPLACE (nikola)`** - cron entry installed |
| 03:08:41 | `crontab` log (PIDs 10915, 10916) | `LIST` - pipeline read + verification |
| 03:09:01 | cron journal + `stat` Access | first execution |
| 03:09:02, 03:10:01, 03:11:01 | marker log | repeated execution, once per minute |
| 03:10:01, 03:11:01 | cron journal | `(nikola) CMD (/home/nikola/phase12_linux/update-check.sh)` |
| 03:11:25 | `crontab` log (PID 11317) | `LIST` - analyst artifact review |
| 03:24:38 | `crontab` log (PID 14698) | **`DELETE (nikola)`** - cleanup |
| 03:25-03:28 | cron journal | no `nikola` cron session - persistence stopped |

## Findings Worth Recording

The entry went in at 03:08:41 and first ran at 03:09:01, because cron picks up
crontab changes at the next minute boundary. The script's `stat` access time
matches the first marker line to within milliseconds, which is independent
proof that cron actually read the script.

The permissions deserve a note. Ubuntu's default `umask 002` gave the script
mode `0775`, so it's group-writable. In production, a group-writable script run
by cron is a tampering risk, since anyone in that group could change what runs.

Finding the evidence took two places. `journalctl -u cron` shows executions but
not the crontab edit; the edit is logged by the `crontab` program under its own
identifier, which `journalctl -t crontab` finds.

There's also a log gap. The 03:09 run logged a PAM session open and close but
**no `CMD` line**, even though the marker and the access time prove it ran. A
missing log line isn't proof that nothing happened.

My own commands are in the timeline too. The 03:08:20 and 03:11:25 `LIST`
entries are investigation activity, not scenario activity, and writing that
down now keeps them from being misattributed later. Root's `debian-sa1` and
`e2scrub_all` cron jobs, meanwhile, are normal system noise.

## SOC Assessment

The crontab entry, the referenced script, the journal attribution, and the
timestamped output together proved that recurring execution happened under
`nikola`. A script launched automatically every minute from a user-writable
home directory is persistence-like and should be investigated whenever it's
unexpected.

The evidence did **not** prove malware, privilege escalation (it was a
user-level crontab, UID 1000), credential theft, command-and-control traffic,
unauthorized access, or host compromise.

**Verdict:** Linux persistence-style behavior observed; benign lab simulation.

## Containment Decision and Cleanup

**Lab decision:** Remove the cron entry, script directory, and marker file, then
verify that the persistence stopped, not just that the files are gone.

```bash
crontab -r                          # baseline was empty, so this restores it exactly
rm -r ~/phase12_linux
rm /tmp/phase12_linux_marker.log
crontab -l                          # no crontab for nikola
sudo ls -la /var/spool/cron/crontabs/   # empty
journalctl -t crontab --since "5 min ago" --no-pager   # DELETE (nikola) at 03:24:38
sleep 70; ls -la /tmp/phase12_linux_marker.log         # No such file or directory
journalctl -u cron --since "3 min ago" --no-pager      # only root debian-sa1
```

That last check crossed three minute boundaries with no `nikola` cron session at
all, which is a stronger test than looking for `CMD` lines given the 03:09 gap.
In production I'd remove only the offending line so legitimate entries stay
intact.

**Production response:**

1. Review user and root crontabs.
2. Review `/etc/cron*` paths and systemd timers.
3. Inspect scripts in user-writable or temporary directories.
4. Validate file ownership, permissions, timestamps, hashes, and package
   provenance.
5. Review shell history, process telemetry, authentication logs, and network
   connections.
6. Disable the persistence mechanism and isolate the host if the activity is
   unauthorized or linked to malicious follow-on behavior.

---

# 7. Wazuh Verification and Visibility Limits

With the investigations done, `splunk-soc` went down and `wazuh-server` came up
to check endpoint agent availability:

```bash
sudo /var/ossec/bin/agent_control -l
sudo /var/ossec/bin/agent_control -i 001
```

```powershell
Get-Service WazuhSvc     # Running
```

| Field | Value |
|---|---|
| Agent | `001 wazuhsoclab` |
| Status | Active |
| Operating system | Microsoft Windows 10 Pro |
| Client version | Wazuh v4.14.7 |
| Last keep alive | `1791344174` = 03:36:14 UTC |
| Syscheck last started | 02:04:47 UTC |
| Syscheck last ended | 03:32:20 UTC |

`IP: any` is the enrollment default (accept from any source IP), not an unknown
address.

The syscheck start time (02:04:47) matches the Windows boot, the first Sysmon
data in Splunk, and the 02:05:14 forwarder seek error: three independent
sources agreeing on when the endpoint came up. The end time falls just after
`wazuh-server` came online, which is consistent with the agent only being able
to report completion once the manager was reachable.

**The important limit:** `wazuh-server` was powered off during all three
investigations (host RAM), and `splunk-soc` has no Wazuh agent. So Wazuh was
**not an evidence source for any case**. Windows process and persistence
evidence came from Sysmon via Splunk, and Linux evidence came from host
artifacts and the journal. An agent that's connected now doesn't mean the
events were collected then.

That distinction matters in a real SOC. A connected agent doesn't guarantee
every event you want is being collected, and different products normalize
fields differently (here, raw XML in Splunk). A missing alert isn't proof that
nothing happened. When visibility is incomplete, the move is to pivot to raw
events, host artifacts, another sensor, or a different time range.

## Visibility Gaps Documented

| Area | Gap |
|---|---|
| Sysmon config | No FileCreate for ordinary `.txt`; no TaskCache registry events; no file-delete events; Event IDs 7 and 10 still disabled (Phase 4) |
| Splunk | No Windows TA - Sysmon fields require `rex` from raw XML |
| Forwarder | Phase 9 bookmark/re-scan defect still active after idle gaps |
| Linux journal | One cron run with no `CMD` line |
| Wazuh | Manager offline during activity; no agent on the Linux host |

---

# 8. Troubleshooting and How I Fixed It

## 8.1 `EventCode=1` Returned No Sysmon Events

The first visibility check came back with one `WinEventLog:System` event and no
Sysmon events at all. Sysmon events arrive as raw XML with no `EventCode`
extracted, and the System event only matched because it shares ID 1. A string
search plus `rex` on `<EventID>`, `<EventRecordID>`, and `<Data Name='...'>`
solved it without any config change.

## 8.2 A Fresh Event Did Not Appear for Minutes

A `whoami` run at 02:12:50 was still missing five minutes later. Measuring
`_indextime - _time` per 5-minute bucket showed collection was running, just
lagging up to ~15 minutes and draining. No fix was needed, since the event
arrived with 403 s lag, but it led to the wait-one-cycle rule before concluding
anything is absent.

## 8.3 Every Event Appeared Two or Three Times

The same `EventRecordID` was indexed repeatedly, with copies ~400 s apart. This
was the Phase 9 Universal Forwarder defect: the
`Unable to set seek position to the given bookmark` error after the idle gap,
followed by the `splunk-winevtlog.exe` helper cycling and re-sending events.
`dedup EventRecordID` in every search handled it (validated 5 -> 2). The full
Phase 9 remediation was deferred and tracked rather than applied mid-phase.

## 8.4 Splunk Health Warning

The health indicator kept cycling red / yellow / green, caused by IOWait on
`splunk-soc` from host disk pressure. Keeping only the two VMs needed per step
running, and swapping `splunk-soc` for `wazuh-server` for the final
verification, kept it manageable.

## 8.5 Administrator Groups Showed as `Unknown SID type`

Domain group names were missing from `whoami /groups`. With DC01 off, a
cached-credential logon can't resolve names. Identifying the groups by
well-known RID was enough. This wasn't a fault.

## 8.6 The Crontab Edit Was Missing From the Cron Journal

`journalctl -u cron` showed executions but no `REPLACE`. The edit is logged by
the `crontab` program under its own syslog identifier, not by the cron service,
so `journalctl -t crontab` was the place to look.

## General Troubleshooting Method

Whenever endpoint evidence came up short, the same checks applied in roughly
the same order. First, the right host and time range, including the UTC/EDT
offset. Then the expected event source and event ID, read together with the
channel and never the ID alone. Raw telemetry came before normalized fields,
and ingestion lag and duplication (`_indextime - _time`) got measured before
concluding anything was absent. After that came exact command-line strings and
artifact names, parent and child relationships by process ID, and host
artifacts that could confirm execution. And after containment, cleanup was
verified by behavior, not just by files being gone.

---

# 9. Endpoint Investigation Template

The structure I used, reusable for future endpoint alerts.

## Alert Summary

- Alert or behavior:
- Host:
- User and integrity level:
- First observed:
- Last observed:
- Evidence source (which sensor):

## Process and Artifact Evidence

- Parent process (PID):
- Process (PID):
- Child process (PID):
- Command line:
- File, registry, task, service, or cron artifact (and which process wrote it):
- Network activity:
- Hash or reputation:

## Evidence Assessment

- What the evidence proves:
- What the evidence does not prove:
- Known business or lab context:
- Visibility limitations:

## Analyst Decision

- Verdict:
- Severity:
- Containment action:
- Scope required:
- Escalation reason:
- Cleanup verification:

---

# 10. Skills Demonstrated

The core of this phase was the endpoint and EDR investigation workflow itself:
Sysmon Event ID 1 and 11 analysis, rebuilding parent-child process chains by
process ID, and building timelines across both Windows and Linux. It covered a
suspicious PowerShell case, a scheduled-task persistence case where the
artifact belonged to a service rather than the user, and a Linux cron case
pieced together from `crontab`, `stat`, and the journal.

A lot of the real work happened in the pipeline. That meant reading raw XML in
Splunk and extracting fields with `rex`, measuring ingestion lag and duplicates
with `_indextime` and `dedup EventRecordID`, and reading the forwarder's
internal logs (`index=_internal`) to root-cause what was going wrong.

Around all of it: checking the actor and integrity level before generating
telemetry, writing evidence-safe conclusions, recognizing visibility gaps and
which sensor supplied what, and making containment decisions with cleanup
verified by behavior.

---

# 11. Interview-Ready Summary

> Phase 12 was three endpoint investigations: a suspicious PowerShell process
> chain using `-NoProfile -ExecutionPolicy Bypass`, scheduled-task persistence
> created by a domain administrator, and Linux cron persistence. I rebuilt each
> timeline, the Windows process trees by process ID from Sysmon telemetry in
> Splunk and the Linux case from crontab logs, file metadata, and the cron
> journal, and wrote down what the evidence did and didn't prove before
> choosing containment and verifying cleanup.
>
> Before any of that, I had to make sure the telemetry could be trusted. Sysmon
> events were arriving as raw XML with no extracted event code, and a known
> Universal Forwarder defect had come back after an idle period, causing
> duplicate events and up to fifteen minutes of ingestion lag. I measured the
> lag with `_indextime`, matched the forwarder's internal logs to the same
> bookmark error I'd documented in Phase 9, confirmed nothing was being lost,
> and adapted my searches with `rex` extraction and `dedup` on the event record
> ID instead of changing configuration in the middle of an investigation.
>
> What stuck with me: a suspicious technique doesn't automatically mean
> compromise, a missing field or log line isn't missing activity, and a
> persistence artifact can belong to a system service rather than the user who
> caused it.

---

# 12. Phase 12 Outcome

Phase 12 is complete.

Coming out of it, I can rebuild a Windows process chain from Sysmon telemetry by
process ID, read suspicious PowerShell flags in context, and recognize normal
artifacts like the `__PSScriptPolicyTest` files. Scheduled-task persistence
now means checking the Task Scheduler service's on-disk artifact, not just the
user's command, and a Linux persistence timeline can be built from crontab
logs, file metadata, and the cron journal.

On the tooling side, pulling fields out of raw Sysmon XML in Splunk and
measuring lag and duplicates before trusting a result are now habits. Just as
important is the judgment part: keeping suspicious behavior separate from
confirmed compromise, being clear about visibility limits and which sensor
supplied which evidence, and documenting containment with cleanup verified by
behavior.

## Up Next

**Phase 13 - IAM, Hardening, and Least Privilege**

The next phase takes the identity and endpoint findings from Track 3 and turns
them into a review of administrative exposure, stale accounts, service
accounts, local and domain privilege, logging gaps, and prioritized hardening
recommendations. This phase hands it four inputs: the built-in domain
Administrator used interactively on a workstation with cached credentials, a
group-writable script executed by cron (`umask 002`), the logging gaps in
Section 7, and the unresolved forwarder defect, now tracked as a remediation
item.
