# Day 08 Lab Log — Phase 8 Complete: Splunk Fundamentals for SOC

**Phase Completed:** Phase 8 — Splunk Fundamentals for SOC
**Focus:** Splunk Enterprise deployment, Universal Forwarder configuration, Windows Security/Sysmon ingestion troubleshooting, SPL investigation searches, SOC dashboard creation, and Splunk/Elastic platform comparison

---

## Overview

Up to now, everything ran through Elastic. Phases 1–7 built the telemetry
foundation and my SOC documentation habits there: collection, investigation,
high-volume triage, ticket and escalation writing, and phishing analysis. This
phase added a second SIEM: a dedicated Splunk Enterprise server, fed by the
existing Windows victim endpoint through the Splunk Universal Forwarder, so SPL
investigation and dashboard building could be practiced alongside the
KQL/Elastic workflow.

Installing Splunk on the existing Elastic SIEM VM was never the plan. Instead, a
new dedicated `splunk-soc` VM went up (Ubuntu Server 24.04 LTS, host-only + NAT
dual-adapter, guided LVM storage). It's the same call I made for
`wazuh-server` in Phase 3: protect a working telemetry pipeline and keep new
platform testing isolated.

---

## Lab Architecture (Actual Values)

| Item | Value |
|---|---|
| Splunk server hostname | `splunk-soc` |
| Splunk host-only IP (real, DHCP-assigned) | `192.168.56.117` |
| Splunk NAT IP | `10.0.2.15` |
| Splunk Web | `http://192.168.56.117:8000` |
| Receiving port | TCP `9997` |
| Windows victim hostname | `DESKTOP-BN86O9N` |
| Splunk service account | `splunk` (Linux system account) + `NT SERVICE\SplunkForwarder` (Windows virtual account) |

Every value above was confirmed live with `ip a` / `hostname` rather than
assumed. Each lab build gets its own DHCP-assigned addresses and hostnames, so
example values from elsewhere are only ever placeholders, the same lesson as
Phase 1.

---

## Installation Summary

Splunk Enterprise 10.4.0 went onto the dedicated Ubuntu Server 24.04 VM from
the `.deb` package. The installer provisioned the `splunk` system account
itself, which gave Splunk a dedicated non-root service context. Boot-start
was enabled with `splunk enable boot-start -systemd-managed 1`, and a real
`sudo reboot` proved it: Splunk came back on its own with no manual steps.

Next came the receiving side. TCP 9997 was enabled in Splunk Web and confirmed
listening at the OS level with `ss -ltnp`. Before installing any agent, I
checked connectivity from the Windows endpoint to the receiver, so transport
problems and agent configuration problems couldn't get mixed up later.

The Universal Forwarder MSI was verified (size and Authenticode signature)
before it ran. It was installed with **Local System** as the service account and
the right indexer and port, and `splunk list forward-server` confirmed the
service was running and actively connected.

---

## Troubleshooting: Two Real Issues (One Anticipated, One Novel)

### Issue 1 — Windows Event Log inputs not enabled (anticipated)

The forwarder showed an active connection, and `_internal` housekeeping data
was reaching Splunk, but none of the Security, System, or Application event
data was searchable.

`btool inputs list --debug` explained it: there were no `[WinEventLog://...]`
stanzas anywhere in the forwarder's effective configuration. A connected agent
doesn't automatically mean the log channels you need are being monitored.

A new `inputs.conf` under `etc\system\local\` enabled `Application`,
`Security`, `System`, and `Microsoft-Windows-Sysmon/Operational`, followed by a
forwarder restart. `btool` confirmed all four stanzas were active, and
Security, System, and Application data started flowing within minutes.

The lesson in one line: `Agent connected ≠ required telemetry ingesting.`

### Issue 2 — Sysmon channel blocked by a restrictive `channelAccess` ACL (not anticipated)

With Issue 1 fixed, Security, System, and Application data flowed fine, but the
Sysmon Operational channel returned zero events. Sysmon itself was healthy and
actively logging, with 21,500+ historical records visible through
`Get-WinEvent`.

`splunkd.log` had the specific error:
`WinEventLogChannel::queryEvtChannel: Failed to query Windows Event Log channel=Microsoft-Windows-Sysmon/Operational`.
Digging into it turned up something I didn't expect. The Universal Forwarder's
Windows service doesn't actually run as the literal `SYSTEM` account, even when
"Local System" is chosen during install. It runs as the Windows virtual service
account `NT SERVICE\SplunkForwarder`. The standard logs work because Windows
grants built-in "Event Log Readers" access to those three channels, and the
installer extends that to Splunk's virtual account automatically. Sysmon's
Operational log is an "Applications and Services" log with its own custom
`channelAccess` security descriptor, and by default that descriptor doesn't
give the same access to `NT SERVICE\...` accounts. Other Splunk deployments
have documented hitting the same error on the same channel.

The fix came from comparison. I put the Sysmon channel's ACL
(`wevtutil gl "Microsoft-Windows-Sysmon/Operational"`) next to a channel that
already worked for this account type (`Microsoft-Windows-PowerShell/Operational`),
then applied the working channel's `channelAccess` descriptor to the Sysmon
channel with `wevtutil sl ... /ca:...` and restarted the forwarder. The error
went away, and more importantly, real Sysmon data (Event IDs 1 and 22) became
searchable in Splunk.

The fix had its own snag. The first `wevtutil sl` attempt failed with PowerShell
parser errors, because PowerShell treats unquoted parentheses as its own
expression syntax. The SDDL ACL string is full of parentheses, so it has to be
passed as a single quoted argument, not typed bare on the command line.

So one working Windows Event Log channel doesn't mean every channel is equally
accessible to the same service account. "High value" logs (Security, and
apparently Sysmon's Operational channel) can carry restrictions beyond what a
standard install's default permissions cover. Finding this meant reading
`splunkd.log` directly, because `btool` only shows configuration, not whether a
channel actually opened.

### Non-issue: Event ID 3 (network connections) — confirmed working, not deferred

Sysmon Event ID 3 (network connection) telemetry is often missing in builds
like this and ends up deferred as optional future tuning. Rather than assume
that, I checked. A live test generated `curl.exe` traffic to `github.com`, and
the existing dataset held a real Event ID 3 record (`OneDrive.exe →
20.89.1.10:443`, TCP), so this lab's Sysmon configuration already captures
Event ID 3 out of the box. No deferral was needed, which leaves one fewer open
item than a minimal build would have.

---

## SPL Investigation Searches (10 Completed)

All searches ran against `host=DESKTOP-BN86O9N`, combining
`sourcetype=WinEventLog:Security` (Windows authentication) and
`sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"` (endpoint
process and DNS activity, with `rex` pulling fields out of the raw XML).

| # | Search | Finding | Verdict |
|---|---|---|---|
| 1 | Sysmon DNS → `github.com` | Cleanly attributed to `curl.exe`, known user | Benign — controlled lab lookup |
| 2 | Sysmon process creation review | Command-line, parent process, and user attribution all confirmed usable | Telemetry validated |
| 3 | PowerShell command-line triage | 256 "security policy inspection" events (`secedit`) parented by `wazuh-agent.exe`; no high-interest patterns found | Benign — security agent policy check |
| 4 | Failed authentication (4625) | 9 failures, `Logon_Type 2` (interactive), source `127.0.0.1` | Needs context — local, not remote |
| 5 | Failed authentication aggregation | Same 9 failures, single ~7-second cluster | Review-worthy volume, no brute-force evidence |
| 6 | Successful logons (4624) | Dominated by SYSTEM/service/session accounts + known user | Benign — expected identities |
| 7 | Privileged logons (4672) | No unexpected accounts among 2,911 events | Benign — no unexpected privileged account |
| 8 | Combined authentication overview | Confirms Searches 4–7 in one aggregated view | Consistent with individual findings |
| 9 | Process execution frequency | Dominated by Splunk's own forwarder helper processes + normal Windows binaries | Benign — housekeeping-heavy, no anomalies |
| 10 | DNS process attribution | OneDrive/M365 telemetry, `wpad`, local hostname resolution | Benign — expected Microsoft/Windows traffic |

---

## Dashboards Built (3)

### 1. Authentication & Privileged Access

| Panel | What it shows |
|---|---|
| Successful Logons by Account | Event ID 4624, aggregated by account/logon type |
| Failed Logons by Account and Source | Event ID 4625, with a baked-in `Triage_Note` field carrying the corrected, non-overclaiming wording (*"High-volume local failures - validate lab context"*) directly into the panel output rather than leaving it as a verbal caveat |
| Privileged Logons by Account | Event ID 4672, with an automated `Review_Flag` field classifying every account as "Expected identity" or "Review - unexpected account" |

### 2. Endpoint Process & PowerShell Triage

| Panel | What it shows |
|---|---|
| Top Executed Processes | Sysmon Event ID 1 frequency table |
| PowerShell Review Categories | PowerShell activity categorized by command-line pattern and parent process, isolating the Wazuh-driven policy-inspection volume from general execution |
| PowerShell Execution Details | Per-event detail table with an automated `Verdict` field (agent-driven / high-interest / general), putting the parent-process-context lesson directly into the dashboard |

### 3. DNS Activity Investigation

| Panel | What it shows |
|---|---|
| Top Queried Domains | Sysmon Event ID 22 frequency table |
| DNS Queries by Process | Domain lookups attributed to the generating process |
| GitHub DNS Investigation Details | The `curl.exe → github.com` correlation from Search 1, with an automated benign verdict |

All nine panels reuse the validated SPL from the ten investigation searches.
That turned one-off queries into repeatable, analyst-facing views without
writing any dashboard logic from scratch.

---

## Splunk vs. Elastic SOC Workflow Comparison

### Data Ingestion and Setup

Elastic's Phase 2 setup was a bigger stack: Elasticsearch, Kibana, Fleet
Server, and per-integration agent policies. That gave great visibility into
how collection actually works, but meant more moving pieces to get right.
Splunk's setup was narrower (Enterprise server, Universal Forwarder, receiving
port), but narrower didn't mean simpler in practice. Both real issues this
phase, the missing inputs and then the channel-level ACL block, were about
getting the forwarder's Windows telemetry to actually flow, not the initial
install.

### Search Language and Investigation Workflow

KQL felt most natural for fast, direct filtering on known fields like
`event.code`, `winlog.channel`, and `winlog.event_data.CommandLine`, which
suits raw-event review. SPL felt stronger for turning raw evidence into
conclusions an analyst can use. `stats`, `eval`, and `case()` made it easy to
bucket PowerShell activity by risk pattern, attach triage wording to a result
set, and go from an investigation search to a dashboard panel with very little
rework. Both platforms took the same `rex`-style effort to get structured
fields out of raw Sysmon XML.

### Overall Analyst Experience

Elastic laid the foundation: log collection, endpoint visibility, and
high-volume triage practice. Splunk reinforced the same investigative mindset,
while making it easier to put analyst conclusions straight into searches and
dashboards (embedded verdict fields, triage notes, review flags) instead of
leaving that judgment implicit.

The most important lesson, repeated across both platforms and reinforced again
here:

```text
Suspicious technique does not equal confirmed malicious activity.
Context determines the verdict.
```

Examples from this phase:

| Activity | Initial Concern | Context | Verdict |
|---|---|---|---|
| PowerShell as SYSTEM | Could indicate attacker execution | Parent process was Wazuh agent performing `secedit` policy inspection | Benign by context |
| 9 failed logons | Could indicate brute force | Interactive logon type, source `127.0.0.1` (loopback), single short cluster | Review context; not confirmed brute force |
| 2,911 privileged logon events | Could indicate admin misuse | Entirely SYSTEM/service/session accounts + known user | Benign by context |
| `curl.exe` DNS activity to GitHub | Could indicate staging/download behavior | Controlled lab lookup by known user, repeated deliberately during testing | Benign by context |

---

## Issues Encountered and Troubleshooting Summary

| Issue | Diagnosis | Resolution | Lesson |
|---|---|---|---|
| Elastic VM already under memory pressure | Installing a second SIEM there risked a working pipeline | Built a dedicated `splunk-soc` VM instead | Protect stable systems; isolate new platform testing |
| Windows Event Log inputs not enabled after forwarder connected | `btool` showed no `WinEventLog://` stanzas configured | Wrote `inputs.conf` enabling Security/System/Application/Sysmon, restarted forwarder | Agent connectivity ≠ useful telemetry |
| Sysmon channel returned zero events despite healthy Sysmon logging | `splunkd.log` showed `queryEvtChannel` failure; root cause was the `NT SERVICE\SplunkForwarder` virtual account lacking access under Sysmon's custom `channelAccess` ACL | Applied a working channel's ACL (`Microsoft-Windows-PowerShell/Operational`) to the Sysmon channel via `wevtutil sl`, restarted forwarder | Standard-log access doesn't guarantee access to every Applications/Services log; verify via the actual daemon log, not just `btool` |
| `wevtutil sl` command failed with PowerShell parser errors | Unquoted parentheses in the SDDL ACL string were parsed as PowerShell syntax | Wrapped the entire `/ca:...` argument in double quotes | Command-line tool arguments with special characters need explicit quoting in PowerShell |
| Failed-logon volume could be mislabeled as brute force | Volume alone doesn't indicate attack | Corrected dashboard wording to reference local/interactive context rather than asserting an attack | Public SOC evidence must avoid overclaiming |

---

## SOC Skills Practiced

On the platform side, this phase covered installing Splunk Enterprise with
non-root service execution and systemd boot persistence, configuring the
receiving port and validating the listener at the OS level, and installing the
Universal Forwarder after checking the installer's integrity (size and
Authenticode signature). Troubleshooting started with Windows Event Log input
configuration and `btool`'s effective-configuration view, then went further:
diagnosing a Windows Event Log **channel-access** failure, which is a different
problem from a basic missing input, by reading raw `splunkd.log` output and
comparing channel ACLs with `wevtutil`.

On the analysis side, it was SPL searches with `rex` extraction from raw XML,
Windows authentication analysis (4624, 4625, 4672) with verdicts that don't
overclaim, Sysmon process-creation and DNS-query analysis (Event IDs 1 and 22),
and PowerShell triage using command-line patterns and parent-process context.
The dashboards carry analyst logic in them, with `eval`/`case()`-driven verdict
and triage-note fields, instead of being raw tables. And the phase closed with
a Splunk/SPL versus Elastic/KQL comparison.

Scope control ran through all of it: confirming a possible deferred-tuning item
instead of assuming it, and telling apart a real blocking issue (the channel
ACL) that needed action from an outcome documented elsewhere that didn't apply
to this build.

---

## Interview Translation

### Resume / Interview Summary

> In Phase 8 of my SOC home lab, I deployed Splunk Enterprise on a dedicated
> Ubuntu Server VM, set it up to run as a non-root service that survives
> reboots, and built a Windows Universal Forwarder pipeline into it. Two
> separate forwarder issues had to be fixed along the way: missing Windows
> Event Log inputs, and a channel-access restriction blocking Sysmon telemetry
> specifically. The second meant comparing channel ACLs and figuring out that
> Splunk's Windows service runs under a virtual service account with different
> default permissions than a literal SYSTEM login.
>
> With data flowing, I wrote ten SPL investigations across authentication,
> process execution, PowerShell, and DNS activity, built three SOC dashboards
> with triage logic embedded in them, and compared the Splunk/SPL workflow with
> my earlier Elastic/KQL experience.

### Interview Talking Points

**Why did you deploy Splunk on a separate VM instead of your existing Elastic SIEM VM?**
The Elastic server was already working and under some memory pressure. A
dedicated Splunk VM protected that pipeline and kept the platform comparison
clean.

**What did you troubleshoot?**
Two separate issues, not one. First, the forwarder connected but wasn't
shipping any Windows Event Log data, which explicitly enabling the
Security/System/Application/Sysmon inputs fixed. Then Security, System, and
Application data flowed but Sysmon didn't. `splunkd.log` showed a channel-query
failure, and the cause turned out to be that Splunk's Windows service runs as a
virtual service account rather than literal SYSTEM, while Sysmon's event log
channel has stricter default permissions than the standard logs. Applying a
working channel's access descriptor to the Sysmon channel fixed it.

**What was your most important analyst finding?**
The same theme came up in every search: volume and technique alone don't decide
severity. PowerShell as SYSTEM, a cluster of failed logons, and thousands of
privileged-logon events all looked review-worthy on their own, but in every
case the parent process, logon type, and source address explained the activity
as benign.

**Did every expected troubleshooting step apply to your build?**
No. Sysmon Event ID 3 (network connection telemetry) often has to be deferred in
builds like this, but in mine it was already working. Instead of assuming the
same gap, I tested it directly with real traffic before writing anything down.

---

## Phase 8 Completion Checklist

| Requirement | Status |
|---|---|
| Dedicated Splunk Enterprise VM created | Complete |
| Pre-installation and pre-forwarder snapshots taken | Complete |
| Splunk Enterprise installed | Complete |
| Splunk running under non-root service context | Complete |
| Splunk Web accessible | Complete |
| Boot-start configured and reboot validated | Complete |
| TCP 9997 receiver configured and validated | Complete |
| Universal Forwarder installer verified and signed | Complete |
| Universal Forwarder installed and actively connected | Complete |
| Windows Security/System/Application telemetry searchable | Complete |
| Sysmon telemetry searchable (channel-access issue diagnosed and fixed) | Complete |
| 10 SPL searches completed | Complete |
| 3 Splunk dashboards built (9 panels total) | Complete |
| Splunk vs. Elastic SOC workflow comparison documented | Complete |
| Event ID 3 status confirmed (working, not deferred) | Complete |

---

## Final Status

**Phase 8 complete.** Splunk is now a second working SIEM investigation
environment. Getting there took two genuine troubleshooting cases beyond what I
expected, most notably a Windows Event Log channel-access restriction that
meant finding and correcting a security descriptor mismatch between Splunk's
Windows service account and Sysmon's Operational log.
