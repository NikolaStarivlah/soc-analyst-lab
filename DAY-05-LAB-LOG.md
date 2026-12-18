# Day 05 Lab Log — Phase 5 Complete

## Scripted Alert Loop, High-Volume SOC Triage, Escalation Notes, and Shift Handoff

**Status:** Phase 5 Complete
**Focus:** SOC Analyst L1 first-look triage, alert classification, false-positive decisions, escalation notes, shift handoff documentation, and hands-on Sysmon visibility-gap discovery.

---

## 1. Phase Overview

Phases 1–4 built and validated the telemetry foundation: Elastic SIEM, Suricata IDS, Wazuh XDR, and a working reference for Windows, Linux, and network log fundamentals. Phase 5 put that foundation to work as a simulated SOC alert queue. A scripted PowerShell loop generated high-volume, safe endpoint activity on the Windows 10 victim, and the resulting events were triaged in Kibana Discover with the same "verify before concluding" habit from Phase 4.

The workflow practiced:

```text
Event appears -> Identify source -> Review user/process/parent/destination -> Determine context -> Decide benign/suspicious/escalate -> Document clearly
```

Two kinds of result came out of it. The first was a set of triage verdicts on expected activity, following the "suspicious by technique, benign by context" mindset. The second was a Sysmon visibility gap that turned up through hands-on checking rather than anything planned going in, which makes it a stronger portfolio finding than a scripted example would be.

---

## 2. Lab Environment

| Component | Role | Verified detail |
|---|---|---|
| Ubuntu-SIEM VM | Elastic/Kibana SIEM, Fleet Server, Elasticsearch data store, Suricata IDS | Host-only IP `192.168.56.112`, confirmed live with `ip a`. Services involved: `elasticsearch`, `kibana`, `elastic-agent` (Fleet Server) |
| Windows 10 victim VM | Monitored endpoint; ran the Phase 5 loop; ships logs to Elastic via Elastic Agent | Host-only IP `192.168.56.114`, confirmed live with `ipconfig`. Hostname `DESKTOP-BN86O9N` and user `DESKTOP-BN86O9N\Nikola`, both confirmed from live Sysmon telemetry rather than assumed |
| Wazuh Server VM | Not needed for Elastic/Kibana triage | Powered off for the whole phase to save host resources, same approach as Phase 4 |

The victim's telemetry sources were Windows Security logs, Windows System logs, Sysmon logs, and Elastic Agent/Fleet log shipping.

---

## 3. Learning Objectives

The phase was about running a repeatable, safe activity loop and then working through high-volume Sysmon data in Kibana Discover with targeted `process.name` queries instead of broad wildcards. Along the way that meant separating user activity from SYSTEM and service noise, reading parent-process fields to see where something came from, and classifying each event as benign, false positive, suspicious, or escalation-worthy. The written side covered SOC-style triage notes, escalation notes, and a shift handoff summary. Two extras came up on the way: troubleshooting a real Elasticsearch/Kibana authentication problem, and documenting a Sysmon event-coverage gap by checking it directly instead of assuming it.

---

## 4. Key SOC Mindset

### Suspicious by technique, benign by context

`whoami`, `hostname`, `ipconfig`, `net user`, `net localgroup administrators`, `nslookup`, `curl`, and PowerShell or cmd invocations are used by administrators and attackers alike. None of them is automatically malicious. They matter because attackers lean on them for discovery, privilege checks, environment awareness, connectivity testing, and payload retrieval.

```text
The behavior may be suspicious by technique, but the final verdict depends on context.
```

Context here means user, host, command line, parent process, process path, destination, timing, and the events surrounding it.

---

## 5. Pre-Phase Issue: Kibana Login Failure (Not a Service Outage)

### Problem

Both Elasticsearch and Kibana showed `active (running)` in `systemctl status`, so no service was down. The actual symptom was a Kibana login rejection: "Username or password is incorrect."

![Kibana login rejecting the elastic account with 'Username or password is incorrect'](images/day-05/01-kibana-login-failure.png)

### Troubleshooting

The first step was to look at the authentication path itself rather than reach for an unrelated fix:

```bash
sudo grep -i "authenticat" /var/log/elasticsearch/elasticsearch.log | tail -n 20
```

The output turned up `ApiKeyAuthenticator` warnings, but they belonged to Fleet Server's own internal API key. They had nothing to do with the `elastic` superuser login and weren't the cause. With the services healthy, the credential was the only unverified variable, so a plain password reset made more sense than touching any service configuration:

```bash
sudo /usr/share/elasticsearch/bin/elasticsearch-reset-password -u elastic
```

### Result

The new `elastic` password worked in Kibana on the first attempt.

![Kibana home page after the password reset, login working on the first attempt](images/day-05/02-kibana-welcome-home.png)

### Lesson Learned

A login failure isn't always a service outage, and the loudest warning in the logs isn't always the cause. The `ApiKeyAuthenticator` warning looked relevant but came from a different component entirely. Diagnosing the specific failure path first also meant skipping the Phase-4-adjacent "reset file permissions" playbook, since the services were already healthy, which avoided a configuration change on a system that wasn't broken.

---

## 6. Scripted Activity Loop

### Script Location

```text
C:\SOC-Lab\Phase5\phase5-loop.ps1
```

### Script Content

```powershell
Write-Host "Starting Phase 5 SOC alert generation loop..."

for ($i = 1; $i -le 10; $i++) {

    Write-Host "Iteration $i"

    whoami
    hostname
    ipconfig

    nslookup google.com
    nslookup github.com
    nslookup microsoft.com

    curl.exe https://example.com
    curl.exe https://github.com

    Start-Process notepad.exe
    Start-Sleep -Seconds 2
    Start-Process calc.exe
    Start-Sleep -Seconds 2

    echo "Phase 5 test file $i" > "C:\Users\Public\phase5-test-$i.txt"
    Start-Sleep -Seconds 2
    Remove-Item "C:\Users\Public\phase5-test-$i.txt" -Force

    net user
    net localgroup administrators

    powershell.exe -Command "Get-Process | Select-Object -First 5"

    Start-Sleep -Seconds 10
}

Write-Host "Phase 5 loop complete."
```

![phase5-loop script saved in C:\SOC-Lab\Phase5 on the Windows victim](images/day-05/03-phase5-script-created.png)

### Execution

```powershell
Set-ExecutionPolicy Bypass -Scope Process -Force
C:\SOC-Lab\Phase5\phase5-loop.ps1
```

The loop ran through all 10 iterations and ended with the `"Phase 5 loop complete."` console message. It produced process creation events, PowerShell activity, DNS lookups, command-line web requests, GUI application launches, file create/delete activity, and local account/group enumeration, and 3,700+ documents landed in `logs-*` during the run window.

![PowerShell console showing the last loop iteration and the 'Phase 5 loop complete.' message](images/day-05/04-loop-complete-powershell.png)

![Discover on logs-* with no filter, Last 15 minutes, 3,732 documents ingested from the loop run](images/day-05/05-logs-unfiltered-last-15-min.png)

---

## 7. Kibana Queries Used During Triage

```kql
agent.name : "DESKTOP-BN86O9N"

agent.name : "DESKTOP-BN86O9N" and winlog.channel : "Microsoft-Windows-Sysmon/Operational" and event.code : "1"

agent.name : "DESKTOP-BN86O9N" and process.name : "whoami.exe"

agent.name : "DESKTOP-BN86O9N" and (process.name : "net.exe" or process.name : "net1.exe")

agent.name : "DESKTOP-BN86O9N" and process.name : "curl.exe"

agent.name : "DESKTOP-BN86O9N" and process.name : "nslookup.exe"

agent.name : "DESKTOP-BN86O9N" and event.code : "22"

agent.name : "DESKTOP-BN86O9N" and event.code : "4624"

agent.name : "DESKTOP-BN86O9N" and event.code : "4624" and winlog.logon.type : "Interactive" and user.name : "Nikola"
```

Narrowing worked the usual way: filter to the host, then to Sysmon event code 1, then add the triage columns.

![Discover filtered to agent.name DESKTOP-BN86O9N, 2,291 documents](images/day-05/06-agent-name-filter.png)

![Sysmon process creation filter (event.code 1) narrowing the view to 292 documents](images/day-05/07-sysmon-event-code-1-filter.png)

![Triage columns added to Discover with the sort menu open, 294 documents](images/day-05/08-columns-added-sorted.png)

One lesson carried over from Phase 4. A quoted phrase search against `process.command_line` (for example `"net localgroup administrators"`) can silently return zero results because of field tokenization, and it did exactly that here. Querying `process.name` directly is the reliable route.

![Phrase search on process.command_line returning no results because of field tokenization](images/day-05/11-command-line-phrase-no-results.png)

---

## 8. Parent Process vs Command Process

Every triaged event this phase showed the same pairing:

```text
Command/process: C:\Windows\system32\whoami.exe (or net.exe, curl.exe, etc.)
Parent process:  C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
```

The whole loop runs inside one `.ps1` script, so every utility shares the same lineage, with PowerShell launching each one in turn. That made parent review easy this time, but the underlying point still holds. The command says what ran, the parent says where it came from, and an unexpected parent (an Office app spawning PowerShell, say) is a stronger signal than the command by itself.

---

## 9. Completed Triage Examples

### Example 1 — PowerShell `whoami`

| Field | Value |
|---|---|
| Event | Sysmon Event ID 1, Process Creation |
| User | `Nikola` |
| Command | `"C:\Windows\system32\whoami.exe"` |
| Parent | `powershell.exe` |
| Why SOC cares | Attackers commonly run `whoami` immediately post-access to confirm user context and privilege level |
| **Decision** | **Benign by context / suspicious by technique** |
| Reasoning | Expected script-driven activity under a known interactive account, not an unexplained discovery command |

There were 10 occurrences in total, one per loop iteration, all with the same pattern. One representative event was verified in full detail instead of opening all ten.

![process.name whoami.exe query returning 10 documents, one per loop iteration](images/day-05/09-whoami-query-10-docs.png)

![whoami.exe event flyout showing powershell.exe as the parent process and user Nikola](images/day-05/10-whoami-event-detail.png)

### Example 2 — `net localgroup administrators`

| Field | Value |
|---|---|
| Event | Sysmon Event ID 1, Process Creation |
| Command | `net.exe localgroup administrators` |
| User | `Nikola` |
| Parent | `powershell.exe` |
| Why SOC cares | Attackers use this for local privilege-group discovery post-compromise |
| **Decision** | **Benign by context / suspicious by technique** |
| Reasoning | Script-driven lab activity; in production this event would warrant a check for nearby account/group-change activity before closing |

![net.exe and net1.exe query, 32 documents](images/day-05/12-net-and-net1-query.png)

![net.exe event flyout with process.args localgroup administrators under Nikola](images/day-05/13-net-localgroup-event-detail.png)

One detail worth remembering for interviews: `net.exe` and `net1.exe` both fired for the same logical command, because `net.exe` is a thin wrapper that hands execution off to `net1.exe`. That is expected Windows internals, not a duplicate-logging bug.

### Example 3 — `curl.exe` to GitHub

| Field | Value |
|---|---|
| Event | Sysmon Event ID 1, Process Creation |
| Command | `"C:\Windows\system32\curl.exe" https://github.com` |
| User | `Nikola` |
| Parent | `powershell.exe` |
| Why SOC cares | Command-line web tools can download payloads or beacon to attacker infrastructure |
| **Decision** | **Benign in lab / investigate if unexpected or followed by execution** |
| Reasoning | Known destination (github.com), script-driven, no follow-on execution of a downloaded artifact observed |

The same pattern held for `curl.exe https://example.com`.

![curl.exe query results, 40 documents, with the https://github.com event open in the flyout](images/day-05/14-curl-process-creation-results.png)

![curl.exe Sysmon process creation event for https://github.com, parent powershell.exe](images/day-05/15-curl-github-event-detail.png)

### Example 4 — Sysmon DNS/Network Visibility Gap (original finding)

The plan was to triage `curl.exe`'s network connections through Sysmon Event ID 3, expecting port 443 traffic. A `process.name : "curl.exe" and event.code : "3"` query returned **zero results**, and it stayed empty across both a 15-minute window and a full 24-hour window. Since `curl.exe` process-creation events clearly existed in the same window, this looked like a real visibility question rather than a typo in the query, so the Phase 4 method applied: bare query, full time range, no assumptions.

The event 3 query on its own was telling. Every one of the 79 documents came from `nslookup.exe`, going to `10.0.2.3:53`.

![Sysmon event.code 3 query, 79 documents, every one from nslookup.exe to 10.0.2.3 port 53](images/day-05/16-sysmon-event-3-all-nslookup.png)

![curl.exe combined with event.code 3 returning no results](images/day-05/17-curl-event-3-no-results.png)

Checking each tool directly gave the following.

| Tool | Process Creation (Event 1) | DNS Query (Event 22) | Network Connection (Event 3) |
|---|---|---|---|
| `curl.exe` | Yes | Yes | Never |
| `nslookup.exe` | Yes | Never | Yes, to VirtualBox's internal NAT DNS proxy at `10.0.2.3:53` |

![curl.exe over Last 24 hours, 40 documents, first document open as a Sysmon Event 1 process creation](images/day-05/18-curl-24h-event-1-detail.png)

![curl.exe Sysmon Event 22 DNS query document in the flyout](images/day-05/19-curl-event-22-dns-detail.png)

![Sysmon event.code 22 across the host with dns.question.name, showing curl.exe resolving example.com and github.com](images/day-05/20-event-22-dns-question-names.png)

![nslookup.exe query, 118 documents, process creation (event 1) and network connection (event 3) rows to 10.0.2.3 port 53](images/day-05/21-nslookup-events-1-and-3.png)

One explanation fits what was seen, though it isn't confirmed. Sysmon's DNS Query event (22) appears to fire only for processes that resolve names through the standard OS resolver API. `nslookup.exe` does its own resolution outside that path, so it shows up only as a raw socket to port 53. `curl.exe` does go through the OS resolver, which would explain Event 22, but its outbound HTTPS connection isn't captured as a Network Connection event in this Sysmon configuration. Reviewing the Sysmon configuration's network-connection rules, and testing a third tool, would settle whether this is a config choice or a resolver-path behavior.

The practical takeaway is that visibility into "DNS activity" or "network activity" depends on the tool in this environment, not on a fixed mapping from activity type to event code. An investigation tying a suspicious `curl.exe` call to its destination would have to lean on DNS Query logs (which domain was resolved), while the reverse is true for `nslookup.exe`. This is worth carrying into later phases, such as Phase 9 Detection Engineering and Phase 18 Network Traffic Analysis.

### Example 5 — Windows 4624 Logons

| Metric | Result |
|---|---|
| Service logons (24h) | 44, all `SYSTEM`/`services.exe` — expected background service activity |
| Interactive logons (24h) | 0 — no fresh login occurred inside the review window |
| Interactive logons (full history) | 10 over ~2 weeks, all `svchost.exe` under `Nikola`, paired per boot/session |
| **Decision** | **Benign / close as expected baseline** |
| Reasoning | Consistent with the Phase 4 finding that this environment's real interactive logon presents via `svchost.exe` rather than a typical `winlogon.exe`-driven session; no anomalous logon type or unexpected account observed |

![Event 4624 over Last 24 hours, 44 documents, services.exe under SYSTEM](images/day-05/22-4624-service-logons-24h.png)

![Event 4624 excluding the Service logon type across about three weeks, 50 documents](images/day-05/23-4624-not-service-three-weeks.png)

![Interactive 4624 logons for Nikola, 10 documents, svchost.exe paired per session](images/day-05/24-4624-interactive-nikola.png)

![Same interactive 4624 query over Last 24 hours returning no results](images/day-05/25-4624-interactive-24h-no-results.png)

The zero-result 24-hour view above was a trap worth noting. Kibana silently widens the time range when a narrow window returns nothing (the "Search entire time range" prompt), so the displayed range in the date picker needs a look before any hit count is trusted.

---

## 10. False Positive / Benign Activity List

| # | Activity | Verdict |
|---|---|---|
| 1 | PowerShell `whoami` | Benign by context, suspicious by technique |
| 2 | `net user` | Benign, automated inventory/script activity |
| 3 | `net localgroup administrators` | Benign by context, suspicious by technique |
| 4 | `curl.exe https://github.com` | Benign, known destination |
| 5 | `curl.exe https://example.com` | Benign, known destination |
| 6 | `nslookup google.com` / `github.com` / `microsoft.com` | Benign, expected DNS lookups |
| 7 | `notepad.exe` / `calc.exe` process creation | Benign, script-triggered GUI launches |
| 8 | `net.exe` / `net1.exe` dual firing | Benign, expected Windows internals (wrapper behavior) |
| 9 | Windows 4624 Service logons (`SYSTEM`) | Benign, background service activity |
| 10 | Windows 4624 Interactive logons (`Nikola` via `svchost.exe`) | Benign, legitimate session starts |

---

## 11. Escalation-Style Notes

| Note | What was seen | Decision |
|---|---|---|
| 1 — PowerShell user discovery | `whoami` executed under PowerShell on `DESKTOP-BN86O9N` by `Nikola`. Could indicate post-compromise discovery if the account, timing, or parent process were unexpected | Benign in lab / investigate in production if unexpected |
| 2 — Local administrator group enumeration | `net localgroup administrators` reveals accounts with local admin rights, a common attacker privilege-discovery step | Benign by context / suspicious by technique |
| 3 — Command-line web request | `curl.exe` to GitHub; command-line web tools can retrieve payloads or scripts | Benign in lab / investigate if unexpected or followed by execution of a downloaded file |
| 4 — Sysmon visibility gap (curl/nslookup DNS asymmetry) | Not an incident, but an escalation-relevant detection gap: neither `curl.exe`'s network connections nor `nslookup.exe`'s DNS query activity are fully captured by a single Sysmon event type | Document as a known monitoring gap; don't assume network-connection or DNS-query logs alone are complete for either tool |
| 5 — Successful service/interactive logons (4624) | Service logons (type 5, `SYSTEM`) and the recurring `svchost.exe`/`Nikola` interactive-logon pattern are both consistent, expected baselines | Benign/tune unless an unexpected account or logon type appears |

---

## 12. Shift Handoff Summary

**Analyst:** Nikola

**Environment:** Elastic/Kibana SIEM (`192.168.56.112`) with Windows 10 victim endpoint `DESKTOP-BN86O9N` (`192.168.56.114`) running Sysmon and Elastic Agent. Wazuh server powered off for the shift.

### Shift Summary

A scripted Phase 5 loop ran on the Windows 10 victim to produce high-volume endpoint telemetry for triage practice: process creation, PowerShell execution, DNS lookups, command-line web requests, local account/group enumeration, file create/delete activity, and GUI process launches.

Kibana login failed at the start with an authentication error even though Elasticsearch and Kibana were both running healthy. The built-in `elasticsearch-reset-password` tool fixed it, since no service was actually down.

The events reviewed and triaged were PowerShell `whoami`, `net localgroup administrators` and `net user` (with the `net.exe`→`net1.exe` handoff noted), `curl.exe` web requests, `nslookup` DNS activity, and Windows 4624 logons, both service and interactive.

### Findings

No malicious activity was identified. Everything reviewed was script-generated or normal Windows background/service activity, classified with suspicious-by-technique/benign-by-context reasoning.

The notable non-incident finding is the Sysmon visibility gap. `curl.exe` and `nslookup.exe` each surface their DNS/network activity through only some of Process Creation, DNS Query, and Network Connection, and the visible event types don't line up between the two tools. That should shape detection logic from Phase 9 onward: one event type can't be assumed to give complete network/DNS visibility across all tools.

### Escalation Status

```text
No events required escalation in the lab environment.
```

### Recommended Follow-Up

Next up is turning the strongest triage examples into formal SOC tickets in Phase 6. The curl/nslookup visibility gap should travel into Phase 9 (Detection Engineering) and Phase 18 (Network Traffic Analysis) as a known monitoring limitation, and it is still unresolved whether the cause is the Sysmon configuration or the resolver path. Checking the Sysmon network-connection rules would close that. Targeted `process.name` queries should stay the default over broad wildcard or phrase searches, and the displayed time range should be confirmed before drawing conclusions from a result count.

---

## 13. Lessons Learned

A running service is not the same as a working login. The authentication failure needed its own diagnostic path, not the nearest-looking earlier fix. Field tokenization can silently break phrase-based command-line searches, and targeted `process.name` queries held up better, which reconfirmed the Phase 4 lesson.

Event-type coverage turned out to be tool-specific rather than activity-specific. Two tools doing conceptually similar work (DNS resolution) produced completely non-overlapping Sysmon event types. Kibana's habit of silently widening the time range on empty results meant the displayed range needed checking before concluding "no data."

Parent-process context carried most of the analysis this phase, because nearly every event shared the same script-driven PowerShell lineage, so the account and the command mattered more than the process name alone. And the unexpected DNS/network gap is worth more in a portfolio than another confirmed expectation, which is a good reason to dig into discrepancies instead of smoothing them over.

---

## 14. Interview Translation

> In Phase 5, I practiced SOC Analyst first-look triage using my Elastic/Kibana SIEM and Windows 10 victim endpoint. I generated high-volume, safe endpoint activity with a PowerShell loop and reviewed the resulting Sysmon and Windows events in Kibana Discover, building queries from broad to targeted and checking field names and event codes against raw documents instead of assuming them.
>
> I triaged PowerShell discovery commands, local administrator group enumeration, command-line web requests, DNS lookups, and Windows logon events, classifying each with a suspicious-by-technique/benign-by-context framework. Along the way I found and verified a real detection gap: two command-line tools generating DNS/network activity (`curl.exe` and `nslookup.exe`) surface through different, non-overlapping Sysmon event types, so a single event-type filter would miss one or the other in a real investigation.
>
> I also resolved a Kibana authentication failure by working out whether the cause was a service outage or a credential problem, checking Elasticsearch's own logs before applying a fix, and resetting the account password with Elasticsearch's built-in tooling instead of changing working service configuration.
>
> The phase reinforced the real SOC workflow: review alerts, check assumptions against live data, document expected and unexpected findings clearly, and hand off a shift summary the next analyst can act on.

---

## 15. Completion Checklist

| Item | Status |
|---|---|
| Phase 5 activity loop created and executed to completion | Done |
| High-volume endpoint events generated and confirmed ingesting into `logs-*` | Done |
| Kibana authentication issue diagnosed and resolved (password reset, not a service fix) | Done |
| Sysmon process creation triage practiced (`whoami`, `net localgroup administrators`, `curl.exe`) | Done |
| `net.exe`/`net1.exe` wrapper behavior identified and documented | Done |
| Sysmon DNS/network visibility gap identified, verified across time ranges, and documented | Done |
| Windows 4624 service and interactive logons reviewed and verified across time ranges | Done |
| False positive/benign list created from verified data | Done |
| Escalation-style notes created from verified data | Done |
| Shift handoff summary created | Done |
| SOC-style decision language practiced throughout | Done |
| GitHub-ready writeup created with verified environment identity (hostname, user, IPs) | Done |

## Final Status

**Phase 5 complete.**
