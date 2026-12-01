# Day 06 Lab Log — Phase 6 Complete: SOC Ticket Writing, Escalation, and Shift Handoff

**Date:** August 29, 2026
**Phase Completed:** Phase 6 — SOC Ticket Writing, Escalation, and Shift Handoff
**Focus:** SOC ticket templates, severity reasoning, escalation summaries, shift handoff notes, and analyst documentation discipline — built from live Elastic/Kibana evidence rather than pre-written examples

---

## Phase 6 Status

**Completed for website / portfolio documentation**

This phase took the alerts and events reviewed in Phase 5 and turned them into
SOC-style tickets, escalation summaries, severity decisions, and shift handoff
notes. Every ticket here was built from a real document pulled live from
Kibana Discover. The process IDs, parent-process chains, SHA256 hashes, and
timestamps are actual values recorded in this lab, not template placeholders.

Phase 5 answered:

```text
What happened?
Who ran it?
What command/process executed?
What parent process launched it?
Was it expected?
Should I close, investigate, or escalate?
```

Phase 6 answered:

```text
How do I document this clearly in a ticket?
How do I explain severity?
How do I justify the verdict?
How do I recommend next action?
How do I hand this off to another analyst?
```

---

# 1. Phase Overview

Phase 5 was high-volume triage. This phase built on it by moving from
reviewing alerts in Kibana to writing clean SOC documentation directly from
live evidence: five SOC tickets, three escalation summaries, and two shift
handoff notes.

---

# 2. Lab Environment Used

## Ubuntu-SIEM VM

```text
Role: Elasticsearch, Kibana, Fleet Server, Elastic Agent management
Host-only IP: 192.168.56.112 (confirmed live via `ip a`)
```

## Windows 10 Victim VM

```text
Role: Endpoint monitored throughout; source of Phase 5/6 events
Host-only IP: 192.168.56.114 (confirmed live via `ipconfig`)
Hostname: DESKTOP-BN86O9N (confirmed via `hostname`)
User: DESKTOP-BN86O9N\Nikola (confirmed via `whoami`)
```

## Tools Used

The work ran in Elastic / Kibana Discover, on Sysmon
(Microsoft-Windows-Sysmon/Operational) and Windows Security log data collected
by Elastic Agent / Fleet, with the Phase 5 activity loop events as the source
material for the tickets.

Every value above was reconfirmed live on both VMs before any ticket was
written.

---

# 3. Phase 6 Goal

| Deliverable | Detail |
|---|---|
| SOC tickets | 5, each built from a real Kibana document |
| Escalation summaries | 3 (1 from a live, safely simulated event; 2 from existing ticket evidence) |
| Shift handoff notes | 2 |
| Supporting material | Severity reasoning notes, ticket and escalation writing templates, lessons learned |
| Output | Website/GitHub-ready documentation |

---

# 4. Key Concept: Triage vs Ticket vs Escalation

These four pieces of SOC writing get confused easily, so here's what each one
is for:

| Type | What it is | What it answers |
|---|---|---|
| **Triage** | First-look analysis | What happened? Who was involved? What evidence exists? Is this expected or suspicious? |
| **SOC Ticket** | A formal written record | What happened? What host/user was affected? What evidence supports the analysis? What was the verdict? What should be done next? |
| **Escalation Summary** | Shorter, written for L2/IR/security engineering | Here is the suspicious activity. Here is why it matters. Here is what I checked. Here is what I recommend next. |
| **Shift Handoff** | A summary of the shift so the next analyst can continue without losing context | What did I review? What did I close? What is still open? What should the next analyst watch? |

---

# 5. SOC Ticket Template

```markdown
# Ticket X - <Alert Name>

## Severity
Low / Medium / High / Critical

## Status
Open / Closed as benign / False Positive / Escalated

## Alert Summary
<One to three sentences explaining what happened.>

## Affected Asset
Host:
User:
IP / Endpoint Role:

## Detection Source
Tool:
Log Source:
Event ID:

## Evidence
Command/process:
Parent process:
Parent user:
Process ID:
Parent Process ID:
Timestamp:
Relevant fields:

## Analysis
<What the event means, why SOC cares, expected or suspicious.>

## Verdict
Benign by context / Suspicious by technique / False positive / Escalate

## Recommended Action
<Close, monitor, tune, investigate further, or escalate.>
```

---

# 6. Severity Reasoning Model

Severity comes from `command + user + parent process + destination + frequency + impact + follow-on activity`, never the command name alone.

```text
Low:      Normal/noisy activity, expected behavior, little risk.
Medium:   Suspicious technique, but no proof of compromise or system change.
High:     Risky action with possible compromise, privilege change, persistence,
          suspicious source, or malicious pattern.
Critical: Confirmed compromise, active malware, ransomware, data theft,
          domain-wide impact, or production outage.
```

The key point is that severity and verdict are different things.
`Severity: Medium / Verdict: Benign by context` means the behavior mattered
enough to review, but turned out to be authorized or expected once it was
analyzed.

---

# 7. Verification Notes From This Session

| Problem | What Was Checked | Root Cause | Fix |
|---|---|---|---|
| `curl.exe` query without an `event.code` filter returned a document missing `process.command_line`/parent fields | Expanded the JSON detail panel | The returned document was Sysmon Event ID 22 (DNS Query), not Event ID 1 (Process Creation) — Event 22 doesn't carry command-line/parent data, as established in Phase 5 | Re-ran query scoped to `event.code : "1"` to get the Process Creation document needed for the ticket |
| Unscoped `event.code : "4625"` query returned 3 hits that looked like failed logons | Inspected `winlog.channel` and the event message in each result | All 3 were from `winlog.channel: "Application"` under the `Microsoft-Windows-EventSystem` provider — a routine duplicate-log-suppression notice, unrelated to authentication | Re-ran query scoped to `winlog.channel : "Security"`; confirmed 0 real failed logons existed prior to the Escalation Summary 1 simulation |
| Needed real evidence for a "multiple failed logons" escalation scenario without an actual incident | N/A | CIS SCA review (Phase 3) confirmed no account-lockout policy is configured on this VM | Safely simulated 4 deliberate failed logon attempts via Win+L, then logged back in successfully — generated real, reversible Event ID 4625 data |

---

# 8. SOC Ticket 1 - PowerShell User Discovery Command

## Severity
Medium

## Status
Closed as benign lab activity

## Alert Summary
A PowerShell session executed `whoami.exe` on the Windows 10 victim endpoint to identify the current user context.

## Affected Asset
```text
Host: DESKTOP-BN86O9N
User: DESKTOP-BN86O9N\Nikola
IP / Endpoint Role: 192.168.56.114 (host-only) - Windows 10 victim VM
```

## Detection Source
```text
Tool: Elastic / Kibana Discover
Log Source: Microsoft-Windows-Sysmon/Operational (windows.sysmon_operational)
Event ID: Sysmon Event ID 1 - Process Creation (event.code: 1)
```

## Evidence
```text
Command/process: C:\Windows\System32\whoami.exe
Parent process: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
Parent user: DESKTOP-BN86O9N\Nikola
Process ID: 9624
Parent Process ID: 7916
Process GUID: {133A785F-5122-6A93-DD00-0000001700}
SHA256: 1d4902a04d99e8ccbfe7085e63155955fee397449d386453f6c452ae407b743
Working directory: C:\Users\Nikola\
Timestamp: Aug 29, 2026 @ 17:37:38.333
```

## Analysis
Sysmon Event ID 1 shows `whoami.exe` launched from a PowerShell session under `Nikola`. `whoami` is a routine way to confirm the current user context. Admins and troubleshooters use it all the time, but it's also a common first move for an attacker checking which account they've landed on. Here the activity is expected: it matches the Phase 5 scripted activity loop, runs under the known interactive account, and has a normal Microsoft-signed parent (`powershell.exe`). No suspicious follow-on activity was observed.

## Verdict
Benign by context / suspicious by technique

## Recommended Action
Close as authorized lab activity. In production, this event would still warrant a quick check of surrounding PowerShell activity, logon events, and any privilege-related events before closing.

---

# 9. SOC Ticket 2 - Local Administrators Group Enumeration

## Severity
Medium

## Status
Closed as benign lab activity

## Alert Summary
A Windows command was executed to enumerate members of the local Administrators group on the Windows 10 victim endpoint.

## Affected Asset
```text
Host: DESKTOP-BN86O9N
User: DESKTOP-BN86O9N\Nikola
IP / Endpoint Role: 192.168.56.114 (host-only) - Windows 10 victim VM
```

## Detection Source
```text
Tool: Elastic / Kibana Discover
Log Source: Microsoft-Windows-Sysmon/Operational (windows.sysmon_operational)
Event ID: Sysmon Event ID 1 - Process Creation (event.code: 1)
```

## Evidence
```text
Command/process: net1.exe (child, spawned by net.exe - pe.description "Net Command")
Parent process: "C:\Windows\system32\net.exe" localgroup administrators
Parent user: DESKTOP-BN86O9N\Nikola
Process ID: 2328
Parent Process ID: 8984
Process GUID (parent): {133A785F-32A8-6A92-3902-000000001500}
SHA256 (net1.exe): e62071aa18768dd88acaf97fa7b1f2fec9fcce89736c1ee9a800699328d196ea
Working directory: C:\Users\Nikola\
Timestamp: Aug 28, 2026 @ 21:15:20.236
```

## Analysis
Sysmon Event ID 1 shows `net.exe localgroup administrators` running and handing execution off to `net1.exe` internally, which is normal Windows behavior and not duplicate logging. The command lists the members of the local Administrators group. That matters because attackers commonly run it after a compromise, to see whether they already have elevated access or to find high-value accounts for privilege escalation or lateral movement. Here the activity is expected: it matches the Phase 5 scripted loop, runs under the known interactive account (`Nikola`), and both binaries are Microsoft-signed with normal metadata. No account creation or group-membership change showed up alongside it.

## Verdict
Benign by context / suspicious by technique

## Recommended Action
Close as authorized lab activity. In production, correlate this with nearby Event ID 4732 (added to group) or 4720 (account created) before closing, and confirm the user was authorized to run it.

---

# 10. SOC Ticket 3 - Command-Line Web Request to GitHub

## Severity
Medium

## Status
Closed as benign lab activity

## Alert Summary
A PowerShell session launched `curl.exe` to make an outbound HTTPS request to `github.com` from the Windows 10 victim endpoint.

## Affected Asset
```text
Host: DESKTOP-BN86O9N
User: DESKTOP-BN86O9N\Nikola
IP / Endpoint Role: 192.168.56.114 (host-only) - Windows 10 victim VM
```

## Detection Source
```text
Tool: Elastic / Kibana Discover
Log Source: Microsoft-Windows-Sysmon/Operational (windows.sysmon_operational)
Event ID: Sysmon Event ID 1 - Process Creation (event.code: 1)
```

## Evidence
```text
Command/process: "C:\Windows\system32\curl.exe" https://github.com
Parent process: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
Parent user: DESKTOP-BN86O9N\Nikola
Process ID: 1444
Parent Process ID: 4576
Process GUID: {133A785F-32A1-6A92-3302-000000001500}
SHA256: 3345339164cf384eff527b6c3160fea8d849a4231e6ca80513e3a739e505168
Working directory: C:\Users\Nikola\
Timestamp: Aug 28, 2026 @ 21:15:13.858
```

## Analysis
Sysmon Event ID 1 shows `curl.exe` launched from a PowerShell session to make an outbound HTTPS request to `github.com`. Command-line web requests have legitimate uses like testing, troubleshooting, and tool downloads, but they're also a common way for attackers to pull payloads or reach external infrastructure. Here the activity is expected, matching the Phase 5 scripted loop under the known interactive account. The matching DNS Query event (Sysmon 22) independently confirmed the destination resolved to `140.82.114.4` (GitHub's real IP), and no follow-on file execution was observed from this session.

## Verdict
Benign by context / suspicious by technique

## Recommended Action
Close as authorized lab activity. In production, review destination reputation, any downloaded content, and follow-on process execution before closing.

---

# 11. SOC Ticket 4 - DNS Lookup Using nslookup

## Severity
Low

## Status
Closed as benign lab activity

## Alert Summary
A PowerShell session launched `nslookup.exe` to query DNS resolution for `microsoft.com` from the Windows 10 victim endpoint.

## Affected Asset
```text
Host: DESKTOP-BN86O9N
User: DESKTOP-BN86O9N\Nikola
IP / Endpoint Role: 192.168.56.114 (host-only) - Windows 10 victim VM
```

## Detection Source
```text
Tool: Elastic / Kibana Discover
Log Source: Microsoft-Windows-Sysmon/Operational (windows.sysmon_operational)
Event ID: Sysmon Event ID 1 - Process Creation (event.code: 1)
```

## Evidence
```text
Command/process: "C:\Windows\system32\nslookup.exe" microsoft.com
Parent process: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
Parent user: DESKTOP-BN86O9N\Nikola
Process ID: 6960
Parent Process ID: 4576
Process GUID: {133A785F-31EC-6A92-3102-000000001500}
SHA256: 55ab032d256adbe3fde40cf90fe83ba5eab591e04ad720161ed8e6ef059ca747
Working directory: C:\Users\Nikola\
Timestamp: Aug 28, 2026 @ 21:15:13.729
```

## Analysis
Sysmon Event ID 1 shows `nslookup.exe` launched from PowerShell to resolve `microsoft.com`. DNS lookups are routine for troubleshooting and connectivity testing, but they also show up in attacker reconnaissance or C2 domain checks. Here the domain is a well-known, legitimate Microsoft domain, and the activity matches the Phase 5 scripted loop under the known interactive account. As Phase 5 established, `nslookup.exe` doesn't generate a Sysmon Event 22 (DNS Query) in this environment, because it resolves outside the standard OS resolver path. That makes this Process Creation event the only Sysmon record of the lookup, with no separate DNS Query record to independently confirm that resolution succeeded.

## Verdict
Benign by context

## Recommended Action
Close as authorized lab activity. In production, investigate further if the queried domain is unfamiliar, newly registered, or appears alongside other discovery/download activity.

---

# 12. SOC Ticket 5 - No Failed Logon Activity Observed (Security Log Baseline)

## Severity
Low

## Status
Closed - no incident, baseline confirmed

## Alert Summary
A targeted review of Windows Security Event ID 4625 (Failed Logon) on host `DESKTOP-BN86O9N` returned zero results over a 2-week window (Aug 10 - Aug 25, 2026).

## Affected Asset
```text
Host: DESKTOP-BN86O9N
User: DESKTOP-BN86O9N\Nikola
IP / Endpoint Role: 192.168.56.114 (host-only) - Windows 10 victim VM
```

## Detection Source
```text
Tool: Elastic / Kibana Discover
Log Source: Windows Security (winlog.channel: "Security")
Event ID: Windows Security Event ID 4625 - Failed Logon
```

## Evidence
```text
Query: agent.name : "DESKTOP-BN86O9N" and event.code : "4625" and winlog.channel : "Security"
Time range checked: Aug 10, 2026 @ 13:03 - Aug 25, 2026 @ 16:33 (~2 weeks)
Result: 0 documents
```

An earlier unscoped query (`event.code: "4625"` with no channel filter) did return 3 hits, but all of them were from `winlog.channel: "Application"` under the `Microsoft-Windows-EventSystem` provider: unrelated COM+ duplicate-suppression notices, not authentication events. An Event ID number only means something together with its channel and provider, and checking `winlog.channel` and the event message is what caught this before any conclusion was drawn.

## Analysis
No failed logon attempts were recorded in this host's Security log across the whole review window. That's a legitimate and useful baseline to have on record, and it fits the Phase 4/5 finding that an empty result, properly verified against the right channel and the full time range, is valid evidence in its own right and not a sign of a broken query.

## Verdict
Benign - clean baseline

## Recommended Action
No action required. Retain this as the current authentication baseline for this host; any future 4625 activity in the Security channel would represent a change from established normal and should be triaged against it.

---

# 13. Escalation Summary Template

```markdown
# Escalation Summary - <Alert Name>

## Summary
<What happened in 1-3 sentences.>

## Evidence Reviewed
- Host:
- User:
- Command:
- Parent process:
- Log source:
- Event ID:
- Related fields:

## Analyst Assessment
<Why this matters. Explain whether it is suspicious by technique, benign by context, or escalation-worthy.>

## Risk
Low / Medium / High / Critical

## Recommended L2 Actions
-
-
-
```

---

# 14. Escalation Summary 1 - Repeated Failed Logon Attempts (Live Simulation)

## Summary
Four failed logon attempts in a row were recorded for local user `Nikola` on host `DESKTOP-BN86O9N` within 16 seconds, followed by a successful logon. Every attempt was an Interactive (console) logon from the machine itself. This was a deliberate, safe, reversible simulation, run to generate real evidence for this summary instead of a hypothetical one. The Phase 3 CIS review had already confirmed there's no account-lockout policy configured.

## Evidence Reviewed
```text
Host: DESKTOP-BN86O9N
User: DESKTOP-BN86O9N\Nikola
Command: N/A - authentication event
Parent process: N/A - authentication event
Log source: Windows Security (winlog.channel: Security)
Event ID: 4625 - Failed Logon (x4)
Timestamps: Aug 29, 2026 @ 23:34:59.447, 23:35:01.841, 23:35:10.145, 23:35:15.519
Related fields:
- winlog.event_data.TargetUserName: Nikola
- winlog.event_data.TargetDomainName: DESKTOP-BN86O9N
- winlog.logon.type / LogonType: 2 (Interactive)
- winlog.event_data.SubStatus: 0xc000006a (bad password)
- winlog.event_data.FailureReason: Unknown user name or bad password
- source.ip / winlog.event_data.IpAddress: 127.0.0.1
- winlog.computer_name / WorkstationName: DESKTOP-BN86O9N
```

## Analyst Assessment
Windows Security Event ID 4625 means a logon attempt failed. Four failures in a row against the same known account in a short window would normally get a closer look for password guessing or brute force. But several fields point the other way. The logon type is `Interactive`, a console/keyboard logon, not a network or remote-service type like 3, 10, or 11. The source IP is the loopback address `127.0.0.1`, and the workstation name matches the target host itself. So these attempts came from the physical console of the machine being logged into, not from a remote or unknown source, which is consistent with a local user mistyping their own password a few times rather than an external attacker.

The same set of events would read very differently if the `LogonType` were network or RDP-based instead of Interactive, if the source IP were external or unrecognized, if the target account were unrecognized or privileged, or if the attempts spread across several usernames.

## Risk
```text
Low as observed - known user, console logon, loopback source, immediately followed by a successful logon.
Would be High if: LogonType were network/RDP-based, source IP were external, target account were privileged, or attempts continued without a subsequent success.
```

## Recommended L2 Actions
- Confirm `LogonType` on every 4625 before escalating — Interactive (2) from loopback is a materially different finding than Network (3) or RemoteInteractive (10) from an external IP.
- Check whether a matching 4624 (successful logon) immediately follows the failed attempts, for the same user — present here.
- If `LogonType` or source IP indicates a remote/network origin instead, treat as a possible brute-force/password-spray attempt and escalate.
- Establish a threshold (e.g., >5 failures in under a minute) for automated alerting rather than triaging every failed logon manually.

---

# 15. Escalation Summary 2 - curl.exe Launched from PowerShell

## Summary
A local user ran `curl.exe` from PowerShell to connect to `https://github.com` on host `DESKTOP-BN86O9N`. It's worth reviewing because command-line web requests serve legitimate administration, but also downloading files, contacting external infrastructure, or moving data out.

## Evidence Reviewed
```text
Host: DESKTOP-BN86O9N
User: DESKTOP-BN86O9N\Nikola
Command: "C:\Windows\system32\curl.exe" https://github.com
Parent process: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
Log source: Microsoft-Windows-Sysmon/Operational
Event ID: Sysmon Event ID 1 - Process Creation
Process ID: 1444 | Parent Process ID: 4576
SHA256: 3345339164cf384eff527b6c3160fea8d849a4231e6ca80513e3a739e505168
Timestamp: Aug 28, 2026 @ 21:15:13.858
```

## Analyst Assessment
Sysmon Event ID 1 shows `curl.exe` launched from PowerShell to make an outbound HTTPS request to GitHub. Command-line web tools can download scripts, payloads, or tools, reach external infrastructure, or move data, which is why this matters. It isn't automatically malicious, but it deserves review if it's unexpected, repeated, tied to unknown domains, or followed by file creation or execution. In this case the matching DNS Query event independently confirmed the destination resolved to a legitimate GitHub IP (`140.82.114.4`), and no follow-on file execution was observed.

## Risk
```text
Medium as observed - known destination, no downloads or follow-on execution detected.
High if: the command downloaded files, contacted an unrecognized/malicious domain, or was followed by execution of a new binary.
```

## Recommended L2 Actions
- Verify whether the user was authorized to use `curl.exe`.
- Review how many times `curl.exe` was executed in the surrounding window.
- Check the destination domain and IP reputation.
- Review whether any files were downloaded (correlate with Sysmon Event ID 11, File Created).
- Check for follow-on process execution after the curl command.
- Correlate with Sysmon Event ID 22 (DNS Query) to confirm what was actually resolved, since Event 1 alone doesn't confirm destination.

---

# 16. Escalation Summary 3 - Local Administrators Group Enumeration

## Summary
A local user ran a command to list the members of the local Administrators group on host `DESKTOP-BN86O9N`, revealing which accounts have local administrator privileges on the endpoint.

## Evidence Reviewed
```text
Host: DESKTOP-BN86O9N
User: DESKTOP-BN86O9N\Nikola
Command: net1.exe (child of "C:\Windows\system32\net.exe" localgroup administrators)
Parent process: net.exe
Log source: Microsoft-Windows-Sysmon/Operational
Event ID: Sysmon Event ID 1 - Process Creation
Process ID: 2328 | Parent Process ID: 8984
SHA256 (net1.exe): e62071aa18768dd88acaf97fa7b1f2fec9fcce89736c1ee9a800699328d196ea
Timestamp: Aug 28, 2026 @ 21:15:20.236
```

## Analyst Assessment
Sysmon Event ID 1 records process creation. `net.exe localgroup administrators` lists local admin group membership, handing off to `net1.exe` internally, which is normal Windows behavior and not duplicate logging. Attackers commonly run this after a compromise to check for elevated access or to find high-value accounts for privilege escalation or lateral movement. On its own, the command doesn't change anything on the system.

## Risk
```text
Medium by default - privilege discovery, no system modification observed.
High if followed by: new user creation (4720), a user added to Administrators (4732), a suspicious successful logon, or other discovery commands in sequence.
```

## Recommended L2 Actions
- Verify whether the user was authorized to enumerate local administrator membership.
- Review how many times the command was executed.
- Check Windows Security events for user creation (4720) or group membership changes (4732) in the surrounding window.
- Review nearby successful logons and PowerShell activity for additional discovery commands.

---

# 17. Shift Handoff Note 1 - End-of-Shift Summary

## Shift Summary
This shift produced five SOC tickets from Phase 5 lab events, using Elastic/Kibana with Sysmon and Windows Security telemetry. The activity reviewed covered PowerShell user discovery, local administrator group enumeration, a command-line web request, DNS lookups, and a baseline check of the Security log for failed logons. One escalation summary also came out of a live, simulated failed-logon scenario.

## Environment
```text
SIEM: Elastic / Kibana (192.168.56.112)
Endpoint: DESKTOP-BN86O9N (192.168.56.114)
User: DESKTOP-BN86O9N\Nikola
Log Sources:
- Microsoft-Windows-Sysmon/Operational
- Windows Security
```

## Tickets Created
```text
Ticket 1: PowerShell whoami - Closed as benign lab activity
Ticket 2: Local Administrators Group Enumeration - Closed as benign lab activity
Ticket 3: curl.exe to GitHub - Closed as benign lab activity
Ticket 4: nslookup to microsoft.com - Closed as benign lab activity
Ticket 5: No Failed Logon Activity Observed (2-week baseline) - Closed, clean baseline confirmed
```

## Escalation Summaries Created
```text
Escalation 1: Repeated Failed Logon Attempts (Simulated) - assessed low risk given
Interactive/loopback context; high-risk criteria documented for comparison
```

## Findings
No confirmed malicious activity turned up. Everything reviewed was script-generated lab activity or normal Windows behavior. Several items were suspicious by technique but benign by context: PowerShell `whoami`, `net localgroup administrators`, `curl.exe` to GitHub, and `nslookup` to a known Microsoft domain. The deliberate failed-logon simulation confirmed the environment logs Event ID 4625 with full context fields (logon type, sub-status, failure reason), and the 2-week pre-simulation baseline showed zero failed logons, which is now a clean baseline on record.

## Open Items
No open incidents remain from this session.

## Recommended Follow-Up
Ticket-writing practice should move on to higher-risk scenarios: new user creation, a user added to Administrators, remote or network-based failed logons, and LSASS access. The LogonType/source-IP distinction verified in Escalation 1 should carry into all future 4625 triage, because Interactive/loopback versus Network/external is what decides it, not the failure count.

---

# 18. Shift Handoff Note 2 - Next Analyst Handoff

## Summary for Next Analyst
The Phase 6 ticket-writing exercise is done, built from events generated by the Phase 5 scripted activity loop plus one live-simulated failed-logon scenario. The events reviewed were mostly benign lab-generated activity, but several map to common attacker techniques (discovery, privilege discovery, command-line web requests, and authentication failure), which made them good material for practicing SOC documentation.

## Reviewed Activity
```text
PowerShell whoami:
Reviewed as user discovery. Closed as benign lab activity.

net localgroup administrators (net.exe -> net1.exe):
Reviewed as local admin enumeration. Closed as benign lab activity.

curl.exe to github.com:
Reviewed as command-line web request. Destination confirmed via DNS Query
event (140.82.114.4). Closed as benign lab activity.

nslookup microsoft.com:
Reviewed as DNS lookup activity. No Sysmon Event 22 generated for this
tool in this environment (known visibility gap from Phase 5). Closed as
benign lab activity.

4625 failed logon baseline:
2-week Security-log review returned zero failed logons prior to
simulation - confirmed as a clean baseline, not a broken query.

4625 failed logon simulation:
4 failed attempts against a known local account, Interactive logon type,
source 127.0.0.1, followed by a successful logon. Assessed as low risk
due to console/loopback context - used to build Escalation Summary 1.
```

## Watch Items
If similar activity appears in a production environment, the following conditions should increase severity:

```text
Unknown user
Repeated attempts
Privileged account targeted
Logon type Network/RemoteInteractive rather than Interactive
Source IP other than loopback/localhost
Unknown or newly-registered domain
Payload download
Follow-on process execution
New account created (4720)
User added to Administrators (4732)
Remote login after failures
```

## Recommended Next Steps
Once Phase 6 is documented, move on to the next roadmap phase. Future practice should include tickets for higher-risk alerts (new account creation, privilege escalation, remote-based authentication failures) and escalation summaries where escalating is clearly justified, not just closed as benign.

---

# 19. Lessons Learned

An Event ID only means something together with its channel and provider. A bare
`event.code: "4625"` query returned 3 irrelevant hits from the Application log
(`Microsoft-Windows-EventSystem`) until it was scoped to
`winlog.channel: "Security"`. The same number means something completely
different in a different channel. Related to that, Windows Security events and
Sysmon events are separate pipelines: `4625` (Security) and Sysmon Event 1
(Sysmon/Operational) needed different queries and channels, and gave different
field sets, the whole way through.

Sysmon coverage depends on the tool, not the activity. `curl.exe`'s DNS activity
only shows up in Event 22, not Event 3, while `nslookup.exe` gives neither Event
22 nor useful command-line detail outside Event 1. This came up again when a
`curl.exe` query with no `event.code` filter returned a DNS Query document
without a `process.command_line` field. Nothing was missing; it was just the
wrong event type for what I needed.

An empty result, properly verified, is real evidence. The 2-week 4625 baseline
came back with zero results against the correct channel and the full time
range, so it went on record as a clean baseline instead of being written off as
a broken query.

Field context decides severity, not the event type. Four failed logons against a
known account looks worrying by count alone, but `LogonType: Interactive` and
`source.ip: 127.0.0.1` showed it was local console activity, not a remote
attack. The same events with a network logon type and an external IP would be
High.

And the command and its parent are two different things. That held throughout:
`whoami.exe`'s parent was `powershell.exe`, `net1.exe`'s parent was `net.exe`,
and `curl.exe`'s parent was `powershell.exe`. The command tells you what ran;
the parent tells you what launched it.

---

# 20. Interview Translation

> In Phase 6, I turned real SIEM evidence from my Elastic/Kibana lab into
> SOC-style tickets, escalation summaries, and shift handoff notes, with every
> field pulled directly from Kibana Discover instead of assumed values. The five
> tickets covered PowerShell discovery, local administrator enumeration, a
> command-line web request, DNS lookup activity, and Windows authentication
> events, each documenting the host, user, event source, exact process IDs,
> parent-process chain, and file hashes.
>
> Along the way I caught and corrected a real investigative mistake. An
> unscoped `event.code` query pulled in irrelevant Application-log noise instead
> of Security-log authentication events, which drove home that Windows event IDs
> always have to be read with their log channel. I also ran a safe, reversible
> failed-logon simulation to generate real Event ID 4625 data, then used the
> logon-type and source-IP fields to show why the same alert pattern can be low
> risk in one context and high risk in another, instead of judging severity from
> the event type alone.
>
> The phase reinforced how SOC analysts document findings with verifiable
> evidence, avoid overclaiming what a log proves, and separate genuinely
> suspicious indicators from benign context using the fields actually
> available.

---

# 21. Phase 6 Completion Checklist

| Item | Status |
|---|---|
| SOC ticket template applied | Done |
| 5 SOC tickets completed from real Kibana evidence (Tickets 1–5) | Done |
| Severity reasoning practiced and justified per ticket | Done |
| 3 escalation summaries completed (1 from a live simulation, 2 from existing ticket evidence) | Done |
| 2 shift handoff notes completed | Done |
| False-positive/benign context documented with supporting fields | Done |
| Evidence-to-alert matching verified for every ticket | Done |
| Windows Security vs. Sysmon distinction practiced and re-confirmed | Done |
| Query miscategorization caught and corrected (Application vs. Security channel) | Done |
| Sysmon event-type coverage gaps (curl/nslookup) carried forward from Phase 5 and reconfirmed | Done |
| Recommended actions written per ticket/escalation | Done |
| Environment identity confirmed live (DESKTOP-BN86O9N / Nikola / .112 / .114) | Done |

## Final Status

**Phase 6 complete.**
