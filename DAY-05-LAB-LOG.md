# Day 05 Lab Log — Phase 5 Complete

## Scripted Alert Loop, High-Volume SOC Triage, Escalation Notes, and Shift Handoff

**Status:** Phase 5 Complete
**Focus:** SOC Analyst L1 first-look triage, alert classification, false-positive decisions, escalation notes, shift handoff documentation, and hands-on Sysmon visibility-gap discovery.

---

## 1. Phase Overview

Phases 1–4 built and validated the lab's telemetry foundation: Elastic SIEM,
Suricata IDS, Wazuh XDR, and a working reference for Windows, Linux, and
network log fundamentals. This phase put that foundation to work as a
simulated SOC alert queue. A scripted PowerShell loop generated high-volume,
safe endpoint activity on the Windows 10 victim, and the resulting events got
triaged in Kibana Discover with the same "verify before concluding" discipline
from Phase 4.

The workflow I practiced:

```text
Event appears -> Identify source -> Review user/process/parent/destination -> Determine context -> Decide benign/suspicious/escalate -> Document clearly
```

Two kinds of results came out of it. The first was triage verdicts on expected
activity, using the SOC mindset of "suspicious by technique, benign by
context." The second was a genuine Sysmon visibility gap I found hands-on,
which went beyond anything I expected going in and makes a stronger portfolio
finding than a scripted example would.

---

## 2. Lab Environment

### Ubuntu-SIEM VM

Role: Elastic/Kibana SIEM server, Fleet Server, Elasticsearch data store, Suricata IDS.

Host-only IP (confirmed live via `ip a`, not assumed from notes):

```text
192.168.56.112
```

Services involved: `elasticsearch`, `kibana`, `elastic-agent` (Fleet Server).

### Windows 10 Victim VM

Role: endpoint monitored throughout the phase; generated the Phase 5 activity loop; shipped logs to Elastic via Elastic Agent.

Host-only IP (confirmed live via `ipconfig`):

```text
192.168.56.114
```

Hostname (confirmed from live Sysmon telemetry, not assumed):

```text
DESKTOP-BN86O9N
```

User:

```text
DESKTOP-BN86O9N\Nikola
```

Telemetry sources: Windows Security logs, Windows System logs, Sysmon logs, Elastic Agent/Fleet log shipping.

### Wazuh Server VM

The Wazuh server stayed powered off for the whole phase. It wasn't needed for
Elastic/Kibana-focused triage, and keeping it off saved host resources, the
same approach as Phase 4.

---

## 3. Learning Objectives

The phase had two halves. The first was generating repeatable, safe activity in
the lab and reviewing the high-volume Sysmon logs it produced in Kibana
Discover: searching for specific commands and processes with targeted
`process.name` queries instead of broad wildcards, separating real user
activity from SYSTEM and service noise, and reading parent-process fields to
work out execution lineage.

The second was judgment and writing: classifying each event as benign, false
positive, suspicious, or escalation-worthy, and writing SOC-style triage notes,
escalation notes, and a shift handoff summary. Along the way, two objectives
came from real problems rather than the plan: troubleshooting an actual
Elasticsearch/Kibana authentication issue, and finding and documenting a
genuine Sysmon event-coverage gap through direct verification instead of
assumption.

---

## 4. Key SOC Mindset

### Suspicious by technique, benign by context

Commands like `whoami`, `hostname`, `ipconfig`, `net user`,
`net localgroup administrators`, `nslookup`, `curl`, and PowerShell/cmd
invocations get used by administrators and attackers alike. None of them is
automatically malicious. They matter because attackers lean on them for
discovery, privilege checks, environment awareness, connectivity testing, and
payload retrieval.

```text
The behavior may be suspicious by technique, but the final verdict depends on context.
```

Context means the user, host, command line, parent process, process path,
destination, timing, and surrounding events.

---

## 5. Pre-Phase Issue: Kibana Login Failure (Not a Service Outage)

### Problem

Nothing was actually down. `systemctl status` showed both Elasticsearch and
Kibana `active (running)`, yet Kibana rejected the login with "Username or
password is incorrect."

### Troubleshooting

Instead of reaching for an unrelated fix, I checked the authentication path
itself first:

```bash
sudo grep -i "authenticat" /var/log/elasticsearch/elasticsearch.log | tail -n 20
```

That turned up `ApiKeyAuthenticator` warnings, but they belonged to Fleet
Server's own internal API key, had nothing to do with the `elastic` superuser
login, and weren't the cause. With the services healthy, the credential itself
was the only unverified piece, so a simple password reset made more sense than
touching any service configuration:

```bash
sudo /usr/share/elasticsearch/bin/elasticsearch-reset-password -u elastic
```

### Result

The new `elastic` password worked in Kibana on the first try.

### Lesson Learned

Not every login failure is a service outage, and not every red flag in the logs
is the cause. The `ApiKeyAuthenticator` warning looked relevant but belonged to
a completely different component (Fleet Server). Diagnosing the specific
failure path before fixing anything, and deliberately *not* reusing the
"reset file permissions" fix from around Phase 4, since the services were
already healthy, avoided an unnecessary configuration change to a system that
wasn't actually broken.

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

### Execution

```powershell
Set-ExecutionPolicy Bypass -Scope Process -Force
C:\SOC-Lab\Phase5\phase5-loop.ps1
```

All 10 iterations ran to completion, confirmed by the `"Phase 5 loop complete."`
console output. The loop generated process creation events, PowerShell
activity, DNS lookups, command-line web requests, GUI application launches,
file create/delete activity, and local account and group enumeration: 3,700+
documents ingested into `logs-*` in the run window.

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

One lesson carried over from Phase 4: quoted phrase searches against
`process.command_line` (like `"net localgroup administrators"`) can silently
return zero results because of field tokenization. Querying `process.name`
directly is the reliable approach.

---

## 8. Parent Process vs Command Process

Every event triaged this phase followed the same pattern:

```text
Command/process: C:\Windows\system32\whoami.exe (or net.exe, curl.exe, etc.)
Parent process:  C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
```

The whole loop runs inside a `.ps1` script, so every command it generates has
the same parent lineage: PowerShell launching each utility in turn. That made
parent-process review easy this time, but the underlying lesson still holds.
The command tells you what ran, the parent tells you where it came from, and an
unexpected parent (like an Office app spawning PowerShell) is a stronger
indicator than the command itself.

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

There were 10 occurrences in total, one per loop iteration, all with the same
pattern. I verified one representative event in full detail instead of opening
all ten.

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

Worth knowing for interviews: both `net.exe` and `net1.exe` fired for the same
logical command. `net.exe` is a thin wrapper that hands execution off to
`net1.exe`, so this is expected Windows internals, not a duplicate-logging bug.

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

`curl.exe https://example.com` showed the same pattern.

### Example 4 — Sysmon DNS/Network Visibility Gap (original finding)

This one started as a simple check. I wanted to triage `curl.exe`'s network
connections (Sysmon Event ID 3, expecting port 443 traffic), but
`process.name : "curl.exe" and event.code : "3"` returned **zero results**,
across both a 15-minute window and a full 24-hour window. `curl.exe`
process-creation events clearly existed in the same window, so I treated it as
a real visibility question instead of a query error, using the Phase 4 "bare
query, full time range, no assumptions" method.

| Tool | Event 1 (Process Creation) | Event 22 (DNS Query) | Event 3 (Network Connection) |
|---|---|---|---|
| `curl.exe` | Yes | Yes | **Never** |
| `nslookup.exe` | Yes | **Never** | Yes — to VirtualBox's internal NAT DNS proxy at `10.0.2.3:53` |

My interpretation is that Sysmon's DNS Query event (22) seems to fire only for
processes that resolve names through the standard OS resolver API.
`nslookup.exe` does its own resolution outside that path, so it only shows up
as a raw network socket to port 53, not as a DNS Query event. `curl.exe` goes
through the OS resolver (hence Event 22), but its actual outbound HTTPS
connection isn't captured as a separate Network Connection event in this
Sysmon configuration.

The practical upshot: in this environment, visibility into "DNS activity" or
"network activity" depends on the tool, not on a fixed mapping from activity
type to event code. A real investigation tracing a suspicious `curl.exe` call to
its destination would have to rely on DNS Query logs (which domain got
resolved), not Network Connection logs, and the reverse is true for
`nslookup.exe`. It's a genuine, hands-on-confirmed detection gap worth carrying
into later phases like Phase 9 (Detection Engineering) and Phase 18 (Network
Traffic Analysis).

### Example 5 — Windows 4624 Logons

| Metric | Result |
|---|---|
| Service logons (24h) | 44, all `SYSTEM`/`services.exe` — expected background service activity |
| Interactive logons (24h) | 0 — no fresh login occurred inside the review window |
| Interactive logons (full history) | 10 over ~2 weeks, all `svchost.exe` under `Nikola`, paired per boot/session |
| **Decision** | **Benign / close as expected baseline** |
| Reasoning | Consistent with the Phase 4 finding that this environment's real interactive logon presents via `svchost.exe` rather than a typical `winlogon.exe`-driven session; no anomalous logon type or unexpected account observed |

Kibana caught me out here: when a narrow window returns zero results, it
silently widens the time range (the "Search entire time range" prompt). Always
check the range actually shown in the date picker before drawing conclusions
from a hit count, instead of assuming the original window still applies.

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

### Note 1 — PowerShell User Discovery

`whoami` ran under PowerShell on `DESKTOP-BN86O9N` as `Nikola`. It could point
to post-compromise discovery if the account, timing, or parent process were
unexpected. **Decision: benign in lab / investigate in production if
unexpected.**

### Note 2 — Local Administrator Group Enumeration

`net localgroup administrators` reveals which accounts have local admin rights,
a common attacker privilege-discovery step. **Decision: benign by context /
suspicious by technique.**

### Note 3 — Command-Line Web Request

`curl.exe` to GitHub. Command-line web tools can retrieve payloads or scripts.
**Decision: benign in lab / investigate if unexpected or followed by execution
of a downloaded file.**

### Note 4 — Sysmon Visibility Gap (curl/nslookup DNS asymmetry)

Not an incident, but a detection gap that matters for escalation: no single
Sysmon event type fully captures either `curl.exe`'s network connections or
`nslookup.exe`'s DNS query activity. **Decision: document as a known monitoring
gap; do not assume network-connection or DNS-query logs alone are complete for
either tool.**

### Note 5 — Successful Service/Interactive Logons (4624)

Service logons (type 5, `SYSTEM`) and the recurring `svchost.exe`/`Nikola`
interactive-logon pattern are both consistent, expected baselines.
**Decision: benign/tune unless an unexpected account or logon type appears.**

---

## 12. Shift Handoff Summary

### Analyst

Nikola

### Environment

Elastic/Kibana SIEM (`192.168.56.112`) with Windows 10 victim endpoint `DESKTOP-BN86O9N` (`192.168.56.114`) running Sysmon and Elastic Agent. Wazuh server powered off for the shift.

### Shift Summary

The scripted Phase 5 activity loop ran on the Windows 10 victim to generate
high-volume endpoint telemetry for triage practice: process creation,
PowerShell execution, DNS lookups, command-line web requests, local account and
group enumeration, file create/delete activity, and GUI process launches.

The Kibana login failed at first with an authentication error, even though
Elasticsearch and Kibana were both running healthy. Since no service was
actually down, the built-in `elasticsearch-reset-password` tool fixed it instead
of a service-level change.

Events reviewed and triaged: PowerShell `whoami`,
`net localgroup administrators` / `net user` (with the `net.exe`→`net1.exe`
handoff noted), `curl.exe` web requests, `nslookup` DNS activity, and Windows
4624 logons (service and interactive).

### Findings

No malicious activity was found. Every event reviewed was script-generated or
normal Windows background or service activity, and was classified with
suspicious-by-technique/benign-by-context reasoning.

**Notable non-incident finding:** a real Sysmon visibility gap was found and
verified. Beyond Process Creation, `curl.exe` and `nslookup.exe` each surface
their DNS/network activity through only one of {DNS Query, Network Connection},
and the two tools' visible event types don't overlap. That should shape
detection logic from Phase 9 onward: don't assume one event type gives complete
network or DNS visibility across all tools.

### Escalation Status

```text
No events required escalation in the lab environment.
```

### Recommended Follow-Up

The strongest triage examples should become formal SOC tickets in Phase 6. The
curl/nslookup visibility gap should carry into Phase 9 (Detection Engineering)
and Phase 18 (Network Traffic Analysis) as a known monitoring limitation. And
two habits need to stick: targeted `process.name` queries instead of broad
wildcard or phrase searches, and checking time-range assumptions before drawing
conclusions from result counts.

---

## 13. Lessons Learned

A running service isn't the same as a working login. Authentication failures
need their own diagnostic path, not whatever earlier fix looks closest.

Searching needs care in two ways. Field tokenization can silently break
phrase-based command-line searches, so targeted `process.name` queries are more
reliable (reconfirmed from Phase 4). And Kibana silently widens the time range
on empty results, so the range actually displayed has to be checked before
concluding there's "no data."

Event-type coverage depends on the tool, not the activity. Two tools doing
conceptually the same thing (DNS resolution) can produce completely
non-overlapping Sysmon event types.

Parent-process context did the most analytical work this phase. Since nearly
every event shared the same script-driven PowerShell lineage, the account and
command mattered more than the process name alone.

Finally, a verified, unexpected finding like the DNS/network visibility gap is
worth more in a portfolio than confirming an expected one. Discrepancies are
worth chasing down instead of smoothing over.

---

## 14. Interview Translation

> In Phase 5, I practiced SOC Analyst first-look triage with my Elastic/Kibana
> SIEM and Windows 10 victim endpoint. A PowerShell loop generated high-volume,
> safe endpoint activity, and I reviewed the resulting Sysmon and Windows events
> in Kibana Discover, working from broad queries down to targeted ones and
> checking field names and event codes against raw documents instead of
> assuming them.
>
> The triage covered PowerShell discovery commands, local administrator group
> enumeration, command-line web requests, DNS lookups, and Windows logon events,
> each classified as suspicious by technique or benign by context. Along the way
> I found and verified a real detection gap: two command-line tools that both
> generate DNS/network activity (`curl.exe` and `nslookup.exe`) show up through
> completely different, non-overlapping Sysmon event types, so a single
> event-type filter would miss one or the other in a real investigation.
>
> There was also a Kibana authentication failure to sort out. I worked out
> whether it was a service outage or a credential problem by checking
> Elasticsearch's own logs first, then reset the account password with
> Elasticsearch's built-in tooling instead of changing service configuration
> that was already working.
>
> The phase reinforced the real SOC workflow: review alerts, verify assumptions
> against live data, document both expected and unexpected findings clearly,
> and leave a shift handoff the next analyst can act on.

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
| Website/GitHub-ready writeup created with environment identity confirmed live (hostname, user, IPs) | Done |

## Final Status

**Phase 5 complete.**
