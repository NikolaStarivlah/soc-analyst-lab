# Day 08 Lab Log — Phase 8 Complete: Splunk Fundamentals for SOC

**Phase Completed:** Phase 8 — Splunk Fundamentals for SOC
**Focus:** Splunk Enterprise deployment, Universal Forwarder configuration, Windows Security/Sysmon ingestion troubleshooting, SPL investigation searches, SOC dashboard creation, and Splunk/Elastic platform comparison

---

## Overview

Phases 1–7 built the lab's telemetry foundation and SOC documentation habits in Elastic — collection, investigation, high-volume triage, ticket/escalation writing, and phishing analysis. Phase 8 added a second SIEM platform to the lab: a dedicated Splunk Enterprise server, connected to the existing Windows victim endpoint through the Splunk Universal Forwarder, to practice SPL investigation and dashboard-building alongside the KQL/Elastic workflow already in place.

Rather than installing Splunk on the existing Elastic SIEM VM, a new dedicated `splunk-soc` VM was built (Ubuntu Server 24.04 LTS, host-only + NAT dual-adapter, guided LVM storage). This mirrored the same architecture decision already used for `wazuh-server` in Phase 3 — protect a working telemetry pipeline, isolate new platform testing.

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

Note: fixed IPs and hostnames referenced in any external walkthrough are illustrative defaults only — every lab build gets its own DHCP-assigned values, confirmed with `ip a` / `hostname` rather than assumed. This phase's actual host-only IP and Windows hostname both differed from the example values I started with, consistent with the lesson already established in Phase 1.

![VirtualBox settings for the splunk-soc VM](images/day-08/01-vm-settings.png)
*splunk-soc VM settings when it was created: 8192 MB RAM, 4 processors, 60 GB disk, and only the host-only adapter configured at that point. The NAT adapter was added before the OS install, as the next screenshot shows.*

![Ubuntu installer network screen showing both adapters](images/day-08/02-installer-network.png)
*Installer network screen: `enp0s3` on the host-only network at `192.168.56.117/24` and `enp0s8` on NAT at `10.0.2.15/24`.*

![Installer storage summary](images/day-08/03-storage-summary.png)
*Installer storage summary: LVM volume group on the 60 GB disk, with `/` at 28.996 GB and `/boot` at 2 GB.*

![First-boot resource validation](images/day-08/04-resource-validation.png)
*First-boot validation on `splunk-soc`: hostname, NAT address on `enp0s8`, 29 GB root volume with 21 GB free, and 7.8 GiB of RAM with 4 GiB of swap.*

---

## Installation Summary

- Downloaded and installed Splunk Enterprise 10.4.0 (`.deb`) on a dedicated Ubuntu Server 24.04 VM.
- Configured a dedicated non-root service context for Splunk (the installer itself provisioned the `splunk` system account during package setup).
- Enabled systemd boot-start (`splunk enable boot-start -systemd-managed 1`) and validated full reboot persistence — Splunk came back automatically after `sudo reboot` with no manual intervention.
- Enabled the TCP 9997 receiving port in Splunk Web and confirmed it listening at the OS level (`ss -ltnp`).
- Verified forwarder-to-receiver connectivity from the Windows endpoint *before* installing any agent, isolating transport from agent configuration.
- Downloaded and verified the Splunk Universal Forwarder MSI (size + Authenticode signature) before execution, installed with **Local System** as the service account and the correct indexer/port.
- Confirmed the forwarder service running and actively connected (`splunk list forward-server`).

![Splunk Web home page](images/day-08/05-splunk-web-home.png)
*Splunk Web reached from the host machine at `http://192.168.56.117:8000`.*

![Receive data page with port 9997 enabled](images/day-08/06-receiving-port-9997.png)
*Receiving port: 9997 saved and shown as Enabled under Forwarding and receiving.*

---

## Troubleshooting: Two Real Issues (One Anticipated, One Novel)

### Issue 1 — Windows Event Log inputs not enabled (anticipated)

**Symptom:** Forwarder showed an active connection and `_internal` housekeeping data reached Splunk, but Security/System/Application event data was not searchable.

![index=main stats count by host returning 0 events](images/day-08/07-main-index-empty.png)
*`index=main | stats count by host` returned 0 events for the last 24 hours, before any Windows Event Log inputs were configured.*

![index=_internal stats count by host showing both hosts](images/day-08/08-internal-forwarder-data.png)
*`index=_internal | stats count by host`: 73,488 events from two hosts, the Windows forwarder (2,974) and `splunk-soc` (70,514). The forwarder was reaching Splunk, but only with its own internal logs.*

**Root cause:** `btool inputs list --debug` confirmed no `[WinEventLog://...]` stanzas existed anywhere in the forwarder's effective configuration — a connected agent does not automatically mean the required log channels are being monitored.

**Fix:** Wrote `inputs.conf` under `etc\system\local\` enabling `Application`, `Security`, `System`, and `Microsoft-Windows-Sysmon/Operational`, then restarted the forwarder. `btool` re-confirmed all four stanzas active. Security, System, and Application data began flowing within minutes.

![stats count by host, sourcetype after the inputs fix](images/day-08/09-wineventlog-after-inputs-fix.png)
*After the inputs fix, `index=main | stats count by host, sourcetype` returned 737 events: Application 94, Security 534, System 109. No Sysmon sourcetype yet.*

**Lesson:** `Agent connected ≠ required telemetry ingesting.`

### Issue 2 — Sysmon channel blocked by a restrictive `channelAccess` ACL (not anticipated)

**Symptom:** After the Issue 1 fix, Security/System/Application data flowed correctly, but the Sysmon Operational channel returned zero events — despite Sysmon itself confirmed healthy and actively logging (21,500+ historical records via `Get-WinEvent`).

![Get-WinEvent record count for the Sysmon Operational log](images/day-08/10-sysmon-record-count.png)
*`Get-WinEvent` on the Windows victim reporting 21,503 records in `Microsoft-Windows-Sysmon/Operational`, so Sysmon itself was logging.*

**Root cause:** `splunkd.log` showed a specific error — `WinEventLogChannel::queryEvtChannel: Failed to query Windows Event Log channel=Microsoft-Windows-Sysmon/Operational`. Investigation revealed the Universal Forwarder's Windows service does not actually run as the literal `SYSTEM` account, even when "Local System" is selected during install — it runs as the Windows virtual service account `NT SERVICE\SplunkForwarder`. Standard logs (Security/System/Application) work because Windows grants built-in "Event Log Readers" access to those three specific channels, extended automatically to Splunk's virtual account by the installer. Sysmon's Operational log is an "Applications and Services" log with its own custom `channelAccess` security descriptor that does **not** extend the same access to `NT SERVICE\...` accounts by default — confirmed against comparable, documented cases from other Splunk deployments hitting the same error on the same channel.

**Fix:** Compared the Sysmon channel's ACL (`wevtutil gl "Microsoft-Windows-Sysmon/Operational"`) against a channel that already worked correctly for this account type (`Microsoft-Windows-PowerShell/Operational`), then applied that channel's working `channelAccess` descriptor to the Sysmon channel via `wevtutil sl ... /ca:...`, restarted the forwarder, and confirmed both the disappearance of the error and — more importantly — actual Sysmon data (Event IDs 1 and 22) becoming searchable in Splunk.

![Sysmon events searchable in Splunk](images/day-08/11-sysmon-events-flowing.png)
*After the `channelAccess` fix: a `sourcetype=*Sysmon*` search for the Windows host returned 48,316 events, shown as raw Sysmon XML.*

**Secondary snag during the fix:** The first `wevtutil sl` attempt failed with PowerShell parser errors — PowerShell interprets unquoted parentheses as its own expression syntax, so the SDDL ACL string (which is full of parentheses) needs to be passed as a single quoted argument, not typed bare on the command line.

**Lesson:** A working Windows Event Log channel does not guarantee every channel is equally accessible to the same service account — "high value" logs (Security, and apparently Sysmon's Operational channel) can carry access restrictions beyond what a standard install's default permissions cover, and diagnosing this required checking `splunkd.log` directly rather than relying on `btool`, which only shows configuration, not actual channel-open success or failure.

### Non-issue: Event ID 3 (network connections) — confirmed working, not deferred

Sysmon Event ID 3 (network connection) telemetry is the kind of data a minimal Sysmon configuration can leave out, which would mean deferring it as optional future tuning. This lab's Sysmon configuration already captures Event ID 3 out of the box. Verified with a live test: generating `curl.exe` traffic to `github.com` produced a real Event ID 3 record (`OneDrive.exe → 20.89.1.10:443`, TCP) within the existing dataset. No deferral was necessary for this phase — one fewer open item than a minimal build would have.

![Sysmon Event ID 3 search returning 5 events](images/day-08/12-sysmon-event-id-3.png)
*`SysmonEventID=3` search returning 5 events; the visible record shows `OneDrive.exe` connecting over TCP to `20.89.1.10` on port 443.*

---

## SPL Investigation Searches (10 Completed)

All searches were run against `host=DESKTOP-BN86O9N`, combining `sourcetype=WinEventLog:Security` (Windows authentication) and `sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"` (endpoint process/DNS activity, with `rex` used to extract fields from the raw XML).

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

### Search Evidence

**Search 1 — Sysmon DNS → `github.com`**

![Unfiltered Sysmon DNS query table](images/day-08/13-search01-dns-unfiltered.png)
*Unfiltered Sysmon Event ID 22 view: 540 events with host, user, image, and queried name extracted from the raw XML.*

![curl request to github.com on the Windows victim](images/day-08/14-curl-github-test-traffic.png)
*Test traffic: the tail of the HTML response from a `curl` request to github.com, run in an Administrator PowerShell on the Windows victim.*

![DNS search filtered to github.com](images/day-08/15-search01-curl-github-dns.png)
*The same search filtered to `github.com` returned 2 events, both from `C:\Windows\System32\curl.exe` under the local user.*

**Search 2 — Process creation review**

![Sysmon Event ID 1 process creation table](images/day-08/16-search02-process-creation.png)
*Sysmon Event ID 1: 28,172 events with image, command line, parent image, and user extracted; the newest 30 are shown. The newest rows are Splunk forwarder helper processes running as `NT SERVICE\SplunkForwarder`.*

**Search 3 — PowerShell command-line triage**

![PowerShell triage detail rows](images/day-08/17-search03-powershell-detail.png)
*352 PowerShell process events categorised with `eval`/`case()`; the first rows are `powershell.exe` launched by `explorer.exe` under the local user, categorised as general execution.*

![PowerShell triage aggregated by category and parent](images/day-08/18-search03-powershell-by-category.png)
*The same search aggregated: 256 `Security policy inspection` events (parent `wazuh-agent.exe`, running as SYSTEM), 64 general PowerShell events from `explorer.exe`, and 32 from `CompatTelRunner.exe`.*

**Search 4 — Failed authentication (4625)**

![Event ID 4625 table](images/day-08/19-search04-failed-logons.png)
*Event ID 4625: 9 events, all `Logon_Type` 2 from source `127.0.0.1`, with failure reason "Unknown user name or bad password."*

**Search 5 — Failed authentication aggregation**

![4625 aggregated by account and source](images/day-08/20-search05-failed-logon-aggregation.png)
*Aggregated failures: 9 per account, first seen 00:08:46.029 and last seen 00:08:53.461 on 09/05/2026, a window of roughly 7 seconds.*

**Search 6 — Successful logons (4624)**

![4624 by account and logon type](images/day-08/21-search06-successful-logons.png)
*Event ID 4624 by account and logon type: 3,024 events across 12 rows, led by the machine account and SYSTEM at logon type 5.*

**Search 7 — Privileged logons (4672)**

![4672 by account](images/day-08/22-search07-privileged-logons.png)
*Event ID 4672: 2,911 events across 6 accounts: SYSTEM (2,659), SplunkForwarder (117), Nikola (47), DWM-1 (44), and LOCAL SERVICE and NETWORK SERVICE (22 each).*

**Search 8 — Combined authentication overview**

![Combined successful, failed, and privileged logon overview](images/day-08/23-search08-auth-overview.png)
*Combined view of 6,245 events labelled Successful Logon, Failed Logon, or Privileged Logon, counted by account (18 rows).*

**Search 9 — Process execution frequency**

![Top 15 process images by count](images/day-08/24-search09-process-frequency.png)
*Sysmon Event ID 1 frequency: 41,173 events. The top images are Splunk forwarder helpers (`splunk-powershell.exe` at 4,800), `cmd.exe` (3,890), and `splunkd.exe` (3,224).*

**Search 10 — DNS process attribution**

![DNS queries by process and query name](images/day-08/25-search10-dns-by-process.png)
*Sysmon Event ID 22 by image and query name: 1,045 events. The top pairs are `spoolsv.exe` resolving the local hostname (138), `msedgewebview2.exe` → `wpad` (115), and `OneDrive.exe` → `oneclient.sfx.ms` (69).*

---

## Dashboards Built (3)

### 1. Authentication & Privileged Access
- **Successful Logons by Account** — Event ID 4624, aggregated by account/logon type.
- **Failed Logons by Account and Source** — Event ID 4625, with a baked-in `Triage_Note` field carrying the corrected, non-overclaiming wording (*"High-volume local failures - validate lab context"*) directly into the panel output rather than leaving it as a verbal caveat.
- **Privileged Logons by Account** — Event ID 4672, with an automated `Review_Flag` field classifying every account as "Expected identity" or "Review - unexpected account."

![Create New Dashboard dialog](images/day-08/26-dashboard-create-dialog.png)
*Create New Dashboard dialog, offering Classic Dashboards and Dashboard Studio. I used Classic Dashboards for all three.*

![Authentication and Privileged Access dashboard with its first panel](images/day-08/27-dashboard1-panel1.png)
*Edit view of Authentication & Privileged Access with the first panel, Successful Logons by Account, placed.*

![Dashboard 1 panels 2 and 3](images/day-08/28-dashboard1-panels-2-3.png)
*The second and third panels: Failed Logons by Account and Source (with the `Triage_Note` column) and Privileged Logons by Account (with `Review_Flag`). The empty "No title" bars above each panel appear only in edit mode; the saved view of the second dashboard, below, shows none.*

### 2. Endpoint Process & PowerShell Triage
- **Top Executed Processes** — Sysmon Event ID 1 frequency table.
- **PowerShell Review Categories** — categorized PowerShell activity by command-line pattern and parent process, isolating the Wazuh-driven policy-inspection volume from general execution.
- **PowerShell Execution Details** — per-event detail table with an automated `Verdict` field (agent-driven / high-interest / general), operationalizing the parent-process-context lesson directly in the dashboard.

![Saved Endpoint Process and PowerShell Triage dashboard](images/day-08/29-dashboard2-saved-view.png)
*Saved view of Endpoint Process & PowerShell Triage: Top Executed Processes, PowerShell Review Categories, and PowerShell Execution Details with the `Verdict` column.*

### 3. DNS Activity Investigation
- **Top Queried Domains** — Sysmon Event ID 22 frequency table.
- **DNS Queries by Process** — domain lookups attributed to the generating process.
- **GitHub DNS Investigation Details** — the `curl.exe → github.com` correlation from Search 1, with an automated benign verdict.

![DNS Activity Investigation with the Top Queried Domains panel](images/day-08/30-dashboard3-top-domains.png)
*Edit view of DNS Activity Investigation with the Top Queried Domains panel.*

![DNS Queries by Process panel](images/day-08/31-dashboard3-dns-by-process.png)
*DNS Queries by Process panel.*

![GitHub DNS Investigation Details panel](images/day-08/32-dashboard3-github-details.png)
*GitHub DNS Investigation Details panel: `curl.exe` → `github.com` rows carrying the verdict "Benign - controlled lab lookup".*

All nine panels reuse the validated SPL from the 10 investigation searches directly — turning one-off queries into repeatable, analyst-facing views rather than writing dashboard logic from scratch.

---

## Splunk vs. Elastic SOC Workflow Comparison

### Data Ingestion and Setup

Elastic's setup in Phase 2 involved a broader platform stack — Elasticsearch, Kibana, Fleet Server, and per-integration agent policies — which gave strong visibility into the underlying collection architecture but required more moving pieces to get right. Splunk's setup was comparatively narrower in scope (Enterprise server + Universal Forwarder + receiving port), but that narrowness didn't mean it was simpler in practice: the two real issues in this phase (missing inputs, then a channel-level ACL block) both lived specifically in getting the forwarder's Windows telemetry actually flowing, not in the initial install.

### Search Language and Investigation Workflow

KQL (Elastic) felt most natural for fast, direct filtering of known fields — `event.code`, `winlog.channel`, `winlog.event_data.CommandLine` — well suited to raw-event review. SPL felt stronger for turning raw evidence into analyst-facing conclusions: `stats`, `eval`, and `case()` made it straightforward to bucket PowerShell activity by risk pattern, attach triage wording directly to a result set, and go from investigation search to dashboard panel with minimal rework. Both platforms required the same `rex`-equivalent effort to pull structured fields out of raw Sysmon XML.

### Overall Analyst Experience

Elastic established the foundation — log collection, endpoint visibility, and high-volume triage practice. Splunk reinforced the same investigative mindset while making it easier to express analyst conclusions directly in searches and dashboards (embedded verdict fields, triage notes, review flags) rather than leaving that judgment implicit.

The most important lesson repeated across both platforms, and reinforced again in this phase:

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

- Splunk Enterprise installation, non-root service execution, and systemd boot persistence
- Splunk receiving-port configuration and OS-level listener validation
- Splunk Universal Forwarder installation with installer integrity verification (size + Authenticode signature)
- Windows Event Log input configuration and `btool` effective-configuration troubleshooting
- Diagnosing a Windows Event Log **channel-access** failure distinct from a basic missing-input gap, including reading raw `splunkd.log` output and comparing channel ACLs via `wevtutil`
- SPL searches and raw-XML field extraction with `rex`
- Windows authentication event analysis (4624, 4625, 4672) with context-aware, non-overclaiming verdict writing
- Sysmon process-creation and DNS-query analysis (Event IDs 1 and 22)
- PowerShell triage using command-line pattern matching and parent-process context
- Dashboard creation with embedded analyst logic (`eval`/`case()`-driven verdict and triage-note fields) rather than raw tables alone
- Platform comparison: Splunk/SPL vs. Elastic/KQL
- Scope control: confirming rather than assuming a deferred-tuning item, and correctly identifying when a real blocking issue (channel ACL) required action versus when a documented outcome from elsewhere didn't apply to this build

---

## Interview Translation

### Resume / Interview Summary

In Phase 8 of my SOC home lab, I deployed Splunk Enterprise on a dedicated Ubuntu Server VM, configured non-root service execution and reboot persistence, and built a Windows Universal Forwarder pipeline into it. I diagnosed and fixed two distinct forwarder-side issues — missing Windows Event Log inputs, and a Windows Event Log channel-access restriction blocking Sysmon telemetry specifically — the second of which required comparing channel ACLs and identifying that Splunk's Windows service runs under a virtual service account with different default permissions than a literal SYSTEM login. I then wrote ten SPL investigations across authentication, process execution, PowerShell, and DNS activity, and built three SOC dashboards with embedded triage logic, before comparing the Splunk/SPL workflow against my prior Elastic/KQL experience.

### Interview Talking Points

**Why did you deploy Splunk on a separate VM instead of your existing Elastic SIEM VM?**
The Elastic server was already working and under some memory pressure. A dedicated Splunk VM protected that working pipeline and kept the platform comparison clean.

**What did you troubleshoot?**
Two separate issues, not one. First, the forwarder connected but wasn't shipping Windows Event Log data at all — fixed by explicitly enabling the Security/System/Application/Sysmon inputs. Second, after that fix, Security/System/Application data flowed but Sysmon specifically didn't — I traced that to `splunkd.log` showing a channel-query failure, found that Splunk's Windows service runs as a virtual service account rather than literal SYSTEM, and that Sysmon's event log channel has stricter default permissions than the standard logs. I fixed it by applying a working channel's access descriptor to the Sysmon channel.

**What was your most important analyst finding?**
The recurring theme across every search: volume and technique alone don't determine severity. PowerShell as SYSTEM, a cluster of failed logons, and thousands of privileged-logon events all looked review-worthy in isolation, but parent process, logon type, and source address in every case explained the activity as benign.

**Did every expected troubleshooting item apply to your build?**
No — I confirmed Sysmon Event ID 3 (network connection telemetry), which could easily have needed deferring, was already working in mine. Rather than assuming the same gap existed, I tested it directly with real traffic before documenting anything.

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

**Phase 8 complete.** Splunk added as a second working SIEM investigation environment, including two genuine troubleshooting cases beyond the anticipated scope — most notably a Windows Event Log channel-access restriction that required identifying and correcting a security descriptor mismatch between Splunk's Windows service account and Sysmon's Operational log.
