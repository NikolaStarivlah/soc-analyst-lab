# Day 06 Lab Log — Phase 6 Complete: SOC Ticket Writing, Escalation, and Shift Handoff

**Date:** August 29, 2026
**Phase Completed:** Phase 6 — SOC Ticket Writing, Escalation, and Shift Handoff
**Focus:** Writing up what Elastic/Kibana showed: SOC tickets, severity reasoning, escalation summaries, and shift handoff notes, all built from live evidence

---

## Phase 6 Status

**Completed for website / portfolio documentation**

Phase 5 was about reading an event: what ran, who ran it, what launched it, whether it was expected, and whether to close it, investigate it, or escalate it. Phase 6 is about writing that judgment down so someone else can act on it: how to document the evidence, explain the severity, justify the verdict, recommend a next step, and hand the work to the next analyst.

Every ticket below was built from a document pulled live from Kibana Discover. Process IDs, parent chains, GUIDs, hashes, and timestamps are the values recorded in this lab, and the screenshots sit under each ticket so the values can be checked against the source.

---

# 1. Phase Overview

Most of the ticket evidence comes from the Phase 5 scripted activity loop, which ran on the Windows victim around 21:15 on Aug 28. Two pieces are newer: a manual `whoami` from the start of today's session, and the failed-logon cluster I generated on purpose late in the evening to have real Event ID 4625 data for an escalation summary. The output is five SOC tickets, three escalation summaries, and two shift handoff notes.

---

# 2. Lab Environment Used

| System | Role | Host-only IP | Identity |
|---|---|---|---|
| Ubuntu-SIEM | Elasticsearch, Kibana, Fleet Server, Elastic Agent management | 192.168.56.112 (confirmed live with `ip a`) | — |
| windows10victim | Monitored endpoint; source of the Phase 5/6 events | 192.168.56.114 (confirmed live with `ipconfig`) | Hostname DESKTOP-BN86O9N (`hostname`), user DESKTOP-BN86O9N\Nikola (`whoami`) |

Tools were Kibana Discover, Sysmon (Microsoft-Windows-Sysmon/Operational), the Windows Security log, Elastic Agent/Fleet, and the Phase 5 loop events as source material.

---

# 3. What This Phase Produced

Five tickets, each built from a real Kibana document. Three escalation summaries: one from a deliberately simulated failed-logon event, two from evidence already collected for the tickets. Two shift handoff notes. The severity model and the two writing templates are in sections 5, 6, and 13, and the lessons are in section 19.

---

# 4. Triage vs Ticket vs Escalation vs Handoff

| Document | What it answers |
|---|---|
| Triage | First look. What happened, who was involved, what evidence exists, and is it expected or suspicious? |
| SOC ticket | The formal record. What happened, which host and user, what evidence supports it, what the verdict is, and what happens next. |
| Escalation summary | Shorter, written for L2/IR/security engineering. Here is the suspicious activity, why it matters, what I checked, and what I recommend. |
| Shift handoff | What I reviewed, what I closed, what is still open, and what the next analyst should watch. |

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

Severity comes from the command, the user, the parent process, the destination, how often it happens, the impact, and whatever follows it. The command name alone decides very little.

| Level | Meaning |
|---|---|
| Low | Normal or noisy activity, expected behavior, little risk |
| Medium | Suspicious technique, but no proof of compromise or system change |
| High | Risky action with possible compromise, privilege change, persistence, a suspicious source, or a malicious pattern |
| Critical | Confirmed compromise, active malware, ransomware, data theft, domain-wide impact, or a production outage |

Severity and verdict are different things. "Severity: Medium, Verdict: Benign by context" means the behavior was worth reviewing, and after the review it turned out to be authorized or expected.

---

# 7. Verification Notes From This Session

Three things went sideways while collecting evidence, and each one changed what ended up in a ticket.

The first was `curl.exe`. A query on `process.name : "curl.exe"` with no event filter returned a document with no `process.command_line` and no parent fields. Expanding the JSON showed why: it was Sysmon Event ID 22 (DNS Query), which doesn't carry command-line or parent data, as Phase 5 had already established. Re-running with `event.code : "1"` returned the Process Creation document the ticket needed. The DNS event wasn't wasted, though. It ended up as the cross-check in Ticket 3.

The second was `event.code : "4625"`. Run without a channel filter, it returned three hits that looked like failed logons. Every one of them was in `winlog.channel: "Application"` from the `Microsoft-Windows-EventSystem` provider, a routine message about suppressing duplicate event log entries. Event IDs are only meaningful together with their channel and provider. Scoping the query to `winlog.channel : "Security"` returned nothing for Aug 10–25, which became Ticket 5.

The third was needing real evidence for a "multiple failed logons" escalation when nothing like that had happened. The Phase 3 CIS review had already shown that this VM has no account-lockout policy configured, so a short simulation was safe and reversible: lock the workstation with Win+L, type the wrong password four times, then log back in with the right one. That produced four genuine 4625 documents (Escalation Summary 1).

One more thing belongs here, and it's my own mistake. When I added screenshots to this log I re-read the raw fields against my original ticket text and found four transcription slips: the whoami Process GUID was missing two zeros, the whoami SHA256 was one character short, the curl SHA256 was one character short, and the nslookup process GUID began `31EC` where the screenshot reads `32A1` (`31EC` is the first segment of its parent PowerShell's GUID). All four are corrected below. The screenshots, not my first pass at transcribing them, are the source of truth.

---

# 8. SOC Ticket 1 - PowerShell User Discovery Command

| Severity | Status | Verdict |
|---|---|---|
| Medium | Closed as benign lab activity | Benign by context / suspicious by technique |

## Alert Summary

A PowerShell session on the Windows 10 victim ran `whoami.exe` to identify the current user context.

## Evidence

| Field | Value |
|---|---|
| Host | DESKTOP-BN86O9N |
| User | DESKTOP-BN86O9N\Nikola |
| Endpoint | 192.168.56.114 (host-only), Windows 10 victim VM |
| Source | Elastic / Kibana Discover, Microsoft-Windows-Sysmon/Operational (windows.sysmon_operational) |
| Event | Sysmon Event ID 1, Process Creation (event.code: 1) |
| Command/process | C:\Windows\System32\whoami.exe |
| Parent process | C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe |
| Parent user | DESKTOP-BN86O9N\Nikola |
| Process ID / Parent PID | 9624 / 7916 |
| Process GUID | {133A785F-5122-6A93-DD00-000000001700} |
| Parent GUID | {133A785F-510E-6A93-AF00-000000001700} |
| SHA256 | 1d4902a04d99e8ccbfe7085e63155955fee397449d386453f6c452ae407b8743 |
| PE metadata | Microsoft Corporation; "whoami - displays logged on user information"; file version 10.0.19041.1 |
| Working directory | C:\Users\Nikola\ |
| Timestamp | Aug 29, 2026 @ 17:37:38.333 (Sysmon UtcTime 2026-08-29 21:37:38.333) |

## Analysis

Sysmon logged `whoami.exe` starting under an interactive PowerShell session run by Nikola. The parent's command line is just the PowerShell executable, with no `-Command` argument. `whoami` is a routine way to confirm which account a shell is running as, which is why admins use it, and also why an attacker's first move after landing on a box is often the same command. User, parent, and working directory all fit ordinary lab use here.

My first draft tied this event to the Phase 5 loop, and the evidence doesn't support that. The loop ran around 21:15 on Aug 28; this event is Aug 29 at 17:37:38. Its parent is PowerShell PID 7916, while the loop's curl and nslookup (Tickets 3 and 4) both came from PowerShell PID 4576. The timing lines up with the `ipconfig` / `hostname` / `whoami` check I ran at the start of this session, so the most likely explanation is that this is my own manual `whoami`. That is consistent with the evidence but not proven. The parent PowerShell's own process-creation event (GUID above) or the session's history would settle it.

Two loose ends. I did not search for follow-on activity after this event, so I can't say nothing suspicious followed. And `user.id` reads `S-1-5-18` (the SYSTEM SID) while `user.name` reads Nikola. The Event 22 document in Ticket 3 shows the same pairing, with `winlog.user.name` set to SYSTEM, which fits the Sysmon service's own account being recorded in the event header. I haven't confirmed how the integration maps that field.

## Recommended Action

Close as lab activity. In production, this would still get a quick look at surrounding PowerShell activity, logon events, and privilege-related events before closing, because `whoami` on its own says nothing about intent.

## Evidence Screenshots

Kibana Discover, query `agent.name : "DESKTOP-BN86O9N" and process.name : "whoami.exe"`. The first screenshot shows the result list with the selected Process Creation document; the next two show the host fields, the Process Create message, and the process, parent, and hash fields used above.

![Ticket 1 - whoami.exe query results](./images/day-06/day06-t1-whoami-01-query-results.png)

![Ticket 1 - host fields and Process Create message](./images/day-06/day06-t1-whoami-02-host-and-message.png)

![Ticket 1 - parent process, hash, and user fields](./images/day-06/day06-t1-whoami-03-parent-and-hash.png)

---

# 9. SOC Ticket 2 - Local Administrators Group Enumeration

| Severity | Status | Verdict |
|---|---|---|
| Medium | Closed as benign lab activity | Benign by context / suspicious by technique |

## Alert Summary

A Windows command enumerated the members of the local Administrators group on the Windows 10 victim.

## Evidence

| Field | Value |
|---|---|
| Host | DESKTOP-BN86O9N |
| User | DESKTOP-BN86O9N\Nikola |
| Endpoint | 192.168.56.114 (host-only), Windows 10 victim VM |
| Source | Elastic / Kibana Discover, Microsoft-Windows-Sysmon/Operational (windows.sysmon_operational) |
| Event | Sysmon Event ID 1, Process Creation (event.code: 1) |
| Command/process | net1.exe (child of net.exe) |
| Parent process | "C:\Windows\system32\net.exe" localgroup administrators |
| Parent user | DESKTOP-BN86O9N\Nikola |
| Process ID / Parent PID | 2328 / 8984 |
| Parent GUID | {133A785F-32A8-6A92-3902-000000001500} |
| SHA256 (net1.exe) | e62071aa18768dd88acaf97fa7b1f2fec9fcce89736c1ee9a800699328d196ea |
| PE metadata (net1.exe) | Microsoft Corporation; "Net Command"; original file name net1.exe; file version 10.0.19041.3636 |
| Working directory | C:\Users\Nikola\ |
| Timestamp | Aug 28, 2026 @ 21:15:20.236 |

## Analysis

Sysmon logged `net.exe localgroup administrators`, which Windows hands off internally to `net1.exe`. Seeing both is expected behavior, not duplicate logging. The command lists who holds local administrator rights, which is exactly what an attacker wants to know after getting a foothold: whether the current account is already elevated, and which other accounts are worth going after for escalation or lateral movement.

In this lab it fits the Phase 5 loop, runs under the known interactive account, and `net1.exe`'s PE metadata reads as a normal Microsoft Windows component. I didn't verify the binary's signature. I also didn't search for account creation (4720) or group-membership changes (4732) around this timestamp during Phase 6, so "nothing changed alongside it" is an assumption I haven't backed with a query.

## Recommended Action

Close as lab activity. In production, correlate with nearby 4732 (added to a group) and 4720 (account created) events before closing, and confirm the user was authorized to run it.

## Evidence Screenshots

Kibana Discover, query `agent.name : "DESKTOP-BN86O9N" and (process.name : "net.exe" or process.name : "net1.exe")`. The second screenshot shows the `net1.exe` child process, its `localgroup administrators` arguments, and the `net.exe` parent.

![Ticket 2 - net.exe / net1.exe query results](./images/day-06/day06-t2-net-localgroup-01-query-results.png)

![Ticket 2 - net1.exe process details and parent](./images/day-06/day06-t2-net-localgroup-02-net1-details.png)

---

# 10. SOC Ticket 3 - Command-Line Web Request to GitHub

| Severity | Status | Verdict |
|---|---|---|
| Medium | Closed as benign lab activity | Benign by context / suspicious by technique |

## Alert Summary

A PowerShell session launched `curl.exe` to make an outbound HTTPS request to `github.com` from the Windows 10 victim.

## Evidence

| Field | Value |
|---|---|
| Host | DESKTOP-BN86O9N |
| User | DESKTOP-BN86O9N\Nikola |
| Endpoint | 192.168.56.114 (host-only), Windows 10 victim VM |
| Source | Elastic / Kibana Discover, Microsoft-Windows-Sysmon/Operational (windows.sysmon_operational) |
| Event | Sysmon Event ID 1, Process Creation (event.code: 1) |
| Command/process | "C:\Windows\system32\curl.exe" https://github.com |
| Parent process | C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe |
| Parent user | DESKTOP-BN86O9N\Nikola |
| Process ID / Parent PID | 1444 / 4576 |
| Process GUID | {133A785F-32A1-6A92-3302-000000001500} |
| Parent GUID | {133A785F-31EC-6A92-8301-000000001500} |
| SHA256 | 3345339164cf384eff527b6c3160fea8d849a4231ec6ca80513e3a739e505168 |
| PE metadata | Company "curl, https://curl.se/"; "The curl executable"; file version 8.13.0 |
| Working directory | C:\Users\Nikola\ |
| Timestamp | Aug 28, 2026 @ 21:15:13.858 (Sysmon UtcTime 2026-08-29 01:15:13.858) |
| DNS cross-check | Sysmon Event ID 22 for the same process GUID and PID 1444: `github.com` resolved to 140.82.114.4, `sysmon.dns.status: SUCCESS` |

## Analysis

Sysmon logged `curl.exe` launched from PowerShell to request `https://github.com`. Command-line web clients have plenty of legitimate uses (testing, troubleshooting, pulling tools) and are also a standard way for attackers to fetch payloads or reach out to their own infrastructure. In this lab it matches the Phase 5 loop under the known account, and the parent GUID is the same PowerShell session that launched the Ticket 4 nslookup.

The DNS event is what gives the destination any weight. Its process GUID and PID match this Process Creation event, and it records `github.com` resolving successfully to 140.82.114.4. That is an address I'd expect for GitHub, but I didn't check it against GitHub's published ranges or a reputation source. What the evidence does not show is whether the HTTP request completed or what came back: Phase 5 established that `curl.exe` produces no Network Connection (Event 3) here, and I didn't search for file-creation or follow-on process events after it. The ticket supports "curl was run against github.com", not "nothing was downloaded".

## Recommended Action

Close as lab activity. In production, review the destination's reputation, any downloaded content, and follow-on process execution before closing.

## Evidence Screenshots

The first two screenshots are the DNS cross-check: the unfiltered `curl.exe` query returned a Sysmon Event ID 22 document, which has no command line or parent fields but does show `github.com` resolving to `140.82.114.4`. The query was then re-run with `event.code : "1"` to pull the Process Creation document the ticket is built from (last three screenshots).

![Ticket 3 - curl.exe unfiltered query returning DNS events](./images/day-06/day06-t3-curl-01-dns-event22-results.png)

![Ticket 3 - Sysmon Event ID 22 DNS Query document](./images/day-06/day06-t3-curl-02-dns-event22-detail.png)

![Ticket 3 - curl.exe Process Creation query results (event.code 1)](./images/day-06/day06-t3-curl-03-process-creation-results.png)

![Ticket 3 - curl.exe command line and Process Create message](./images/day-06/day06-t3-curl-04-command-line.png)

![Ticket 3 - curl.exe parent process, hash, and user fields](./images/day-06/day06-t3-curl-05-parent-and-hash.png)

---

# 11. SOC Ticket 4 - DNS Lookup Using nslookup

| Severity | Status | Verdict |
|---|---|---|
| Low | Closed as benign lab activity | Benign by context |

## Alert Summary

A PowerShell session launched `nslookup.exe` to query DNS resolution for `microsoft.com` from the Windows 10 victim.

## Evidence

| Field | Value |
|---|---|
| Host | DESKTOP-BN86O9N |
| User | DESKTOP-BN86O9N\Nikola |
| Endpoint | 192.168.56.114 (host-only), Windows 10 victim VM |
| Source | Elastic / Kibana Discover, Microsoft-Windows-Sysmon/Operational (windows.sysmon_operational) |
| Event | Sysmon Event ID 1, Process Creation (event.code: 1) |
| Command/process | "C:\Windows\system32\nslookup.exe" microsoft.com |
| Parent process | C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe |
| Parent user | DESKTOP-BN86O9N\Nikola |
| Process ID / Parent PID | 6960 / 4576 |
| Process GUID | {133A785F-32A1-6A92-3102-000000001500} |
| Parent GUID | {133A785F-31EC-6A92-8301-000000001500} |
| SHA256 | 55ab032d256adbe3fde40cf90fe83ba5eab591e04ad720161ed8e6ef059ca747 |
| PE metadata | Microsoft Corporation; "nslookup"; file version 10.0.19041.1 |
| Working directory | C:\Users\Nikola\ |
| Timestamp | Aug 28, 2026 @ 21:15:13.729 (Sysmon UtcTime 2026-08-29 01:15:13.729) |

## Analysis

Sysmon logged `nslookup.exe` launched from PowerShell to resolve `microsoft.com`. DNS lookups are everyday troubleshooting, and they also show up in attacker reconnaissance and command-and-control domain checks. Here the domain is a well-known Microsoft one, the user is the known account, and the parent PowerShell (PID 4576, same GUID as the one behind the Ticket 3 curl) points to the Phase 5 loop.

This Process Creation event is the only Sysmon record of the lookup in this ticket. Phase 5 found that `nslookup.exe` doesn't produce a DNS Query (Event 22) in this environment, probably because it resolves outside the standard OS resolver path. That is an interpretation, and I didn't re-run an Event 22 search for nslookup this phase. The practical effect is that nothing here independently confirms the lookup succeeded.

## Recommended Action

Close as lab activity. In production, look further if the domain is unfamiliar or newly registered, or if the lookup appears alongside other discovery or download activity.

## Evidence Screenshots

Kibana Discover, query `agent.name : "DESKTOP-BN86O9N" and process.name : "nslookup.exe" and event.code : "1"`. The third screenshot shows the `microsoft.com` argument, the PowerShell parent, and the hash.

![Ticket 4 - nslookup.exe query results](./images/day-06/day06-t4-nslookup-01-query-results.png)

![Ticket 4 - host fields and Process Create message](./images/day-06/day06-t4-nslookup-02-host-and-message.png)

![Ticket 4 - nslookup.exe arguments, parent process, and hash](./images/day-06/day06-t4-nslookup-03-parent-and-hash.png)

---

# 12. SOC Ticket 5 - No Failed Logon Activity Observed (Security Log Baseline)

| Severity | Status | Verdict |
|---|---|---|
| Low | Closed, no incident; baseline recorded | Benign, clean baseline for Aug 10–25 |

## Alert Summary

A targeted review of Windows Security Event ID 4625 (Failed Logon) on `DESKTOP-BN86O9N` returned zero results for Aug 10 – Aug 25, 2026.

## Evidence

| Field | Value |
|---|---|
| Host | DESKTOP-BN86O9N |
| User | DESKTOP-BN86O9N\Nikola |
| Endpoint | 192.168.56.114 (host-only), Windows 10 victim VM |
| Source | Elastic / Kibana Discover, Windows Security (`winlog.channel: "Security"`) |
| Event | Windows Security Event ID 4625, Failed Logon |
| Query | `agent.name : "DESKTOP-BN86O9N" and event.code : "4625" and winlog.channel : "Security"` |
| Time range | Aug 10, 2026 @ 13:03 – Aug 25, 2026 @ 16:33 (about 2 weeks) |
| Result | 0 documents |

## Analysis

No failed logons were recorded in the Security log across that window. An empty result is only worth something if the query could have found a match, and there are two reasons to trust this one. The first is the 4625 trap from section 7: the unscoped query returned three documents, but they were Application-log EventSystem notices, and I found that out by checking `winlog.channel` and the message text. The second is that the Security channel is clearly being ingested, since Phase 5 counted 10 interactive 4624 logons in about two weeks of history.

The limit is the window. The time picker ended on Aug 25, and the simulation happened on Aug 29, so Aug 25–29 was not covered by this baseline. I didn't extend the query to the simulation time, so "no failed logons before the simulation" is only established up to Aug 25.

## Recommended Action

No action. Keep this as the baseline for the host. Any 4625 in the Security channel from now on is a change from normal and should be triaged against it. Extending the same query through Aug 29 would close the gap.

## Evidence Screenshots

The first three screenshots are the unscoped `event.code : "4625"` query. All three hits come from `system.application` (`winlog.channel: Application`, provider `Microsoft-Windows-EventSystem`), not the Security log, so none of them is a failed logon. The last screenshot is the corrected query scoped to `winlog.channel : "Security"` over the same range, which returns no results.

![Ticket 5 - unscoped 4625 query returning three Application-log hits](./images/day-06/day06-t5-4625-unscoped-01-results.png)

![Ticket 5 - EventSystem duplicate-suppression message](./images/day-06/day06-t5-4625-unscoped-02-eventsystem-message.png)

![Ticket 5 - Microsoft-Windows-EventSystem provider fields](./images/day-06/day06-t5-4625-unscoped-03-provider-fields.png)

![Ticket 5 - Security-channel 4625 query with no results](./images/day-06/day06-t5-4625-security-no-results.png)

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

Four failed logons for local user `Nikola` landed on `DESKTOP-BN86O9N` within 16 seconds. I produced them deliberately, from the lock screen, to get real 4625 evidence instead of a hypothetical. The Phase 3 CIS review had already shown no account-lockout policy is configured on this VM, which is what made the simulation safe to run.

## Evidence Reviewed

| Field | Value |
|---|---|
| Host | DESKTOP-BN86O9N |
| User | DESKTOP-BN86O9N\Nikola |
| Command / parent process | N/A, authentication event |
| Log source | Windows Security (`winlog.channel: Security`) |
| Event ID | 4625, Failed Logon (x4) |
| Timestamps | Aug 29, 2026 @ 23:34:59.447, 23:35:01.841, 23:35:10.145, 23:35:15.519 |
| Target account | `TargetUserName` Nikola, `TargetDomainName` DESKTOP-BN86O9N |
| Logon type | 2 (Interactive); logon process User32, authentication package Negotiate |
| Failure codes | Status 0xc000006d, SubStatus 0xc000006a (bad password); reason "Unknown user name or bad password" |
| Source | `source.ip` 127.0.0.1, port 0; reporting process C:\Windows\System32\svchost.exe (PID 1352) |
| Workstation | DESKTOP-BN86O9N |

## Analyst Assessment

Four straight failures against one account in a short window would normally prompt a brute-force or password-guessing question. The fields here point the other way. The logon type is Interactive, the keyboard-and-screen kind, and not a network, RDP, or service logon type (3, 10, 11). The source is the loopback address, and the workstation name is the machine itself. Together that is consistent with someone mistyping a password at the console, which is what happened.

I can only say "consistent with" because I ran this myself, so knowing the user and the intent is not a conclusion drawn from the logs. The exercise is about which fields to read. I also logged back in with the correct password afterward, but I haven't pulled the matching 4624 in Kibana, so the "followed by a successful logon" part rests on what I did at the keyboard and not on a log. A 4624 Interactive logon for Nikola shortly after 23:35:15.519 would close that.

The same four events would read very differently if the logon type were network or RDP, the source IP were external or unrecognized, the target account were privileged or unknown, or the attempts were spread across several usernames.

## Risk

Low as observed: known user, console logon, loopback source. It would be High if the logon type were network or RDP, the source IP were external, the target were privileged, or the attempts continued with no success afterward.

## Recommended L2 Actions

- Check `LogonType` on every 4625 before escalating. Interactive (2) from loopback is a very different finding from Network (3) or RemoteInteractive (10) from an external IP.
- Look for a matching 4624 for the same user right after the failures.
- If the logon type or source IP points to a remote origin, treat it as possible brute-force or password spraying and escalate.
- Set an alerting threshold (for example, more than 5 failures in under a minute) so every failed logon isn't triaged by hand.

## Evidence Screenshots

Kibana Discover, query `agent.name : "DESKTOP-BN86O9N" and event.code : "4625" and winlog.channel : "Security"` over the minute around the simulation: four `logon-failed` documents between 23:34:59 and 23:35:15 on Aug 29, 2026.

![Escalation 1 - four Security-log 4625 events](./images/day-06/day06-esc1-4625-01-four-results.png)

![Escalation 1 - event outcome, message, and svchost.exe process](./images/day-06/day06-esc1-4625-02-event-and-message.png)

![Escalation 1 - source IP, target user, logon type, and status codes](./images/day-06/day06-esc1-4625-03-source-and-target-fields.png)

![Escalation 1 - failure reason and Interactive logon type](./images/day-06/day06-esc1-4625-04-failure-reason-and-logon-type.png)

---

# 15. Escalation Summary 2 - curl.exe Launched from PowerShell

## Summary

A local user ran `curl.exe` from PowerShell against `https://github.com` on `DESKTOP-BN86O9N`. It deserves a review because command-line web requests cover everything from routine administration to downloading files, reaching external infrastructure, or moving data out.

## Evidence Reviewed

| Field | Value |
|---|---|
| Host | DESKTOP-BN86O9N |
| User | DESKTOP-BN86O9N\Nikola |
| Command | "C:\Windows\system32\curl.exe" https://github.com |
| Parent process | C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe |
| Log source / event | Microsoft-Windows-Sysmon/Operational, Sysmon Event ID 1 (Process Creation) |
| PID / Parent PID | 1444 / 4576 |
| SHA256 | 3345339164cf384eff527b6c3160fea8d849a4231ec6ca80513e3a739e505168 |
| Timestamp | Aug 28, 2026 @ 21:15:13.858 |
| DNS cross-check | Event ID 22, same process GUID: `github.com` to 140.82.114.4, status SUCCESS |

## Analyst Assessment

This is Sysmon Event ID 1 for `curl.exe` started from PowerShell with `https://github.com` as the argument. It matters because tools like this can pull down scripts or payloads, contact external infrastructure, or move data. It isn't malicious by default, but it should be reviewed if it is unexpected, repeated, aimed at unknown domains, or followed by file creation or execution. In this case the DNS event ties the same process to a successful lookup of `github.com`. I haven't checked for downloaded files or follow-on execution, so those remain open.

## Risk

Medium as observed: a recognizable destination, with no downloads or follow-on execution *seen*. High if the command downloaded files, contacted an unrecognized or malicious domain, or was followed by a new binary running.

## Recommended L2 Actions

- Verify the user was authorized to use `curl.exe`, and check how many times it ran in the surrounding window.
- Check the destination domain and IP reputation.
- Look for downloaded files (Sysmon Event ID 11, File Created) and follow-on process execution after the curl command.
- Correlate with Sysmon Event ID 22 to confirm what was actually resolved, since Event 1 alone doesn't show the destination.

---

# 16. Escalation Summary 3 - Local Administrators Group Enumeration

## Summary

A local user ran a command to list the members of the local Administrators group on `DESKTOP-BN86O9N`, which reveals which accounts hold local administrator rights on the endpoint.

## Evidence Reviewed

| Field | Value |
|---|---|
| Host | DESKTOP-BN86O9N |
| User | DESKTOP-BN86O9N\Nikola |
| Command | net1.exe, child of "C:\Windows\system32\net.exe" localgroup administrators |
| Parent process | net.exe |
| Log source / event | Microsoft-Windows-Sysmon/Operational, Sysmon Event ID 1 (Process Creation) |
| PID / Parent PID | 2328 / 8984 |
| SHA256 (net1.exe) | e62071aa18768dd88acaf97fa7b1f2fec9fcce89736c1ee9a800699328d196ea |
| Timestamp | Aug 28, 2026 @ 21:15:20.236 |

## Analyst Assessment

Sysmon recorded `net.exe localgroup administrators` handing off to `net1.exe`, which is normal Windows behavior. The command doesn't change anything on its own, but it is classic privilege discovery: attackers use it after getting in to see whether they already have elevated access and which accounts are worth targeting. I did not search for account creation or group changes around this event in Phase 6.

## Risk

Medium by default: privilege discovery with no system modification observed. High if followed by new user creation (4720), a user added to Administrators (4732), a suspicious successful logon, or other discovery commands in sequence.

## Recommended L2 Actions

- Verify the user was authorized to enumerate local administrators, and check how many times the command ran.
- Check Windows Security events for user creation (4720) or group membership changes (4732) in the surrounding window.
- Review nearby successful logons and PowerShell activity for more discovery commands.

---

# 17. Shift Handoff Note 1 - End-of-Shift Summary

## Shift Summary

Five tickets were written this shift from Elastic/Kibana Sysmon and Windows Security telemetry: PowerShell user discovery, local administrator group enumeration, a command-line web request, DNS lookup activity, and a baseline check of the Security log for failed logons. One escalation summary came from a live, simulated failed-logon scenario.

## Environment

SIEM is Elastic/Kibana at 192.168.56.112. The endpoint is DESKTOP-BN86O9N at 192.168.56.114, user DESKTOP-BN86O9N\Nikola. Log sources were Microsoft-Windows-Sysmon/Operational and Windows Security.

## Tickets and Escalations

| Item | Outcome |
|---|---|
| Ticket 1: PowerShell whoami | Closed as benign lab activity |
| Ticket 2: Local Administrators group enumeration | Closed as benign lab activity |
| Ticket 3: curl.exe to GitHub | Closed as benign lab activity |
| Ticket 4: nslookup to microsoft.com | Closed as benign lab activity |
| Ticket 5: No failed logons, Security-log baseline | Closed; baseline recorded for Aug 10–25 |
| Escalation 1: Repeated failed logons (simulated) | Assessed low risk (Interactive logon, loopback source); high-risk criteria documented for comparison |

## Findings

No malicious activity was identified. Everything reviewed was lab-generated or normal Windows behavior. Four items were suspicious by technique and benign by context: PowerShell `whoami`, `net localgroup administrators`, `curl.exe` to GitHub, and `nslookup` to a Microsoft domain. The failed-logon simulation showed the environment logs 4625 with the fields that matter for triage (logon type, status and sub-status, failure reason, source IP).

## Open Items

No incident is open, but several checks were not run and would tighten these tickets. Follow-on activity (file creation, 4720/4732) wasn't searched for around Tickets 1–3. Ticket 1's `whoami` is probably my own manual command and not a loop event, which hasn't been confirmed. The 4624 that should follow the simulated failures wasn't pulled. The 4625 baseline only runs through Aug 25. And the `user.id` of `S-1-5-18` alongside `user.name` Nikola is still unexplained.

## Recommended Follow-Up

Practice the same write-up on higher-risk events: new user creation, a user added to Administrators, remote or network-based failed logons, and LSASS access. And carry the logon-type and source-IP reading from Escalation 1 into future 4625 triage, since that, more than the number of failures, is what separates a mistyped password from an attack.

---

# 18. Shift Handoff Note 2 - Next Analyst Handoff

## Summary for Next Analyst

Phase 6 was documentation practice on events from the Phase 5 loop, plus one failed-logon scenario I generated live. The activity itself was benign, but most of it maps to techniques that matter: discovery, privilege discovery, command-line web requests, and authentication failure.

## Reviewed Activity

| Activity | What was concluded |
|---|---|
| PowerShell `whoami` | User discovery. Closed as benign lab activity; probably my own manual command. |
| `net localgroup administrators` (net.exe to net1.exe) | Local admin enumeration. Closed as benign lab activity. |
| `curl.exe` to github.com | Command-line web request. Destination resolved (140.82.114.4, status SUCCESS) per the Event 22 for the same process. Closed as benign lab activity. |
| `nslookup microsoft.com` | DNS lookup. No Event 22 for this tool, a visibility gap carried over from Phase 5. Closed as benign lab activity. |
| 4625 baseline | Zero failed logons in the Security log for Aug 10–25. Recorded as a clean baseline, not a broken query. |
| 4625 simulation | Four failed attempts against a known account, Interactive logon, source 127.0.0.1. Assessed low risk; used for Escalation Summary 1. |

## Watch Items

In a production environment, a few things should raise severity on this kind of activity: an unknown user, repeated attempts, a privileged account being targeted, a network or RemoteInteractive logon type instead of Interactive, a source IP other than loopback, an unknown or newly registered domain, a payload download, follow-on process execution, a new account (4720), a user added to Administrators (4732), or a remote login after a run of failures.

## Recommended Next Steps

Move on to the next roadmap phase. When practicing again, use higher-risk alerts (new account creation, privilege escalation, remote authentication failures) and write escalation summaries for cases where escalating is actually the right call.

---

# 19. Lessons Learned

Event IDs mean nothing on their own. A bare `event.code : "4625"` pulled three Application-log messages that had nothing to do with logons, because the same number can appear in different channels from different providers. Checking `winlog.channel` or `event.dataset` before trusting a match caught it, and that check now goes with every event-ID query.

What a document contains depends on which event type it is, and the event type depends on the tool. The `curl.exe` DNS document had no command line because Event 22 doesn't carry one, and the same tool never produces an Event 3 here. `nslookup.exe` behaves differently again. When a field I expected is missing, the first question is whether I pulled the right event type, not whether data is missing. Alongside that, the command and its parent answer different questions: `whoami.exe` and `curl.exe` were launched by PowerShell, `net1.exe` by `net.exe`. The command tells me what ran; the parent tells me what launched it. And Security-log events and Sysmon events are separate pipelines, with their own queries, channels, and field sets.

Context sets severity, not the event type. Four failed logons look alarming by count, but an Interactive logon type and a loopback source made them local keyboard activity. The same four events with a network logon type and an external IP would be High. An empty result can be real evidence too, as long as the query is scoped to the right channel and the window is stated honestly.

The last lesson is about my own write-ups. Re-reading the screenshots turned up four transcription errors in values I had already put in tickets, and the Ticket 1 origin claim didn't hold up against its timestamp. Several "nothing followed" statements in my first draft were really "I didn't look." A ticket should say what was checked and what wasn't, and hashes and GUIDs should be compared against the source, not retyped from memory.

---

# 20. Interview Translation

> In Phase 6 I turned real SIEM evidence from my Elastic/Kibana lab into SOC tickets, escalation summaries, and shift handoff notes. Every value came straight from Kibana Discover: process IDs, parent chains, GUIDs, and file hashes for five tickets covering PowerShell discovery, local admin enumeration, a command-line web request, a DNS lookup, and Windows authentication events.
>
> Two things stand out. First, an unscoped event-ID query pulled in Application-log noise that looked like failed logons, and I caught it by checking the log channel, which is now a standing habit. Second, I ran a safe, reversible failed-logon simulation to get real 4625 data, then used the logon type and source IP to show why the same alert can be low risk in one context and high risk in another. When I re-checked my own tickets against the screenshots, I also found and fixed a few transcription errors and several claims that went further than what I had actually searched for. Writing down what I did and didn't check is the part of the job I take most seriously.

---

# 21. Phase 6 Completion Checklist

| Deliverable | Status |
|---|---|
| SOC ticket template applied | Done |
| SOC tickets from real Kibana evidence | 5 of 5 |
| Severity reasoning written per ticket | Done |
| Escalation summaries | 3 of 3 (1 from a live simulation, 2 from ticket evidence) |
| Shift handoff notes | 2 of 2 |
| Evidence matched to each alert | Done; values re-checked against screenshots |
| Windows Security vs Sysmon distinction | Practiced and reconfirmed |
| Query mis-scoping (Application vs Security) | Caught and corrected |
| curl/nslookup Sysmon coverage gaps from Phase 5 | Carried forward and partly reconfirmed (curl yes; nslookup not re-run) |
| Open follow-up checks | Listed in handoff note 1 |
| Environment identity confirmed live on both VMs | Done (DESKTOP-BN86O9N / Nikola / .112 / .114) |

## Final Status

**Phase 6 complete.**
