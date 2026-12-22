# Sherlock 03 - Campfire-1 (Hack The Box)

**Completed December 21, 2026**

**Platform:** Hack The Box Sherlocks - Campfire-1, Very Easy

**Evidence:** Security log from `DC01.forela.local` (293 events), PowerShell
Operational log from `Forela-Wkstn001.forela.local` (42 events), and 212
prefetch files from the same workstation

## The Short Version

Someone using `alonzo.spire`'s session on `172.17.79.129` Kerberoasted the
`MSSQLService` account at **2024-05-21 03:18:09 UTC**. They loaded PowerView
about a minute and a half earlier, after getting around the PowerShell
execution policy, and then ran Rubeus once. The domain controller issued the
RC4 ticket one second after Rubeus started. The DC log shows what was
requested, and the workstation evidence shows what most likely requested it,
which is the part I couldn't get to in Sherlock 02.

| | Finding |
|---|---|
| Target account | `MSSQLService` (SID ending `-1105`) |
| Account used | `alonzo.spire` |
| Source | `172.17.79.129`, `Forela-Wkstn001` |
| Enumeration | `C:\Users\alonzo.spire\Downloads\powerview.ps1`, 03:16:32 UTC |
| Attack tool | `C:\Users\alonzo.spire\Downloads\Rubeus.exe`, 03:18:08 UTC |
| Ticket | 4769, record 6672, RC4 (`0x17`), 03:18:09 UTC |

## Why I Picked It

On Day 11 I gave `svc_web` an SPN and requested one RC4 ticket for it with
`klist get`. That showed the request from the DC's side, but there was no
attack tool involved. Campfire-1 is the attacker's side of the same weakness,
and it can be followed from PowerView and Rubeus on the workstation through to
the ticket request on the domain controller.

![Scenario and evidence list](images/sherlock-03/01-scenario.png)

---

## 1. My Predictions Before Opening the Evidence

The scenario already says Kerberoasting, so I made one prediction for each
evidence source and one for the order.

| # | First answer | Revised to |
|---|---|---|
| P1 (DC log) | 4768 with `PreAuthType 0` and `0x17` from a non-DC address | 4769 with `0x17`, where the service name is the target and the account name is the requester |
| P2 (PowerShell) | An AD search for accounts with pre-auth disabled | An AD search for user accounts with an SPN (`servicePrincipalName=*`) |
| P3 (prefetch) | Gives hashes and proves which tool ran, because the DC only sees network traffic | Shows that a tool ran, but doesn't give a file hash |
| P4 (order) | No answer at first | AD search, then tool runs, then ticket requested |

P1 and P2 were both wrong the first time because I described AS-REP roasting
from Sherlock 02. I only changed them after review feedback pointed out the
mix-up. P1 was revised before anything was opened, and P2 before the PowerShell
log was opened.

The difference is where the attack happens. AS-REP roasting goes after an
account that skips pre-auth, so no login is needed. Kerberoasting uses a normal
login to ask for a service ticket, so pre-auth looks completely ordinary and
`PreAuthType` doesn't help.

---

## 2. What Was in the Archive

| Source | File |
|---|---|
| Domain controller | `SECURITY-DC.evtx` (1,092 KB) |
| Workstation | `Powershell-Operational.evtx` (2,116 KB) |
| Workstation | `2024-05-21T033012_triage_asset\C\Windows\prefetch` |

![Triage folders](images/sherlock-03/02-archive-triage-folders.png)

![Domain controller log](images/sherlock-03/03-archive-dc-log.png)

![Workstation evidence](images/sherlock-03/04-archive-workstation.png)

The DC log runs from 03:05:08 to 03:21:25 UTC on May 21. Event Viewer showed
that as 11:05 to 11:21 PM on May 20, because it uses Toronto time (UTC-4 in
May). The conversion crosses midnight here, so the date changes too.

![DC log, 293 events](images/sherlock-03/05-dc-log-293-events-last.png)

![First event in the DC log](images/sherlock-03/06-dc-log-first-event.png)

---

## 3. Finding the Roast in the DC Log

Filtering on 4769 left 16 service ticket requests, and one of them stands out.

![Sixteen 4769 events](images/sherlock-03/07-filter-4769-sixteen-events.png)

| # | Time (local) | Account | Service | Client Address | Enc. | Options |
|---|---|---|---|---|---|---|
| 1 | 11:20:24 PM | DC01$ | DC01$ | ::1 | 0x12 | 0x40800000 |
| 2 | 11:18:51 PM | Administrator | DC01$ | ::1 | 0x12 | 0x40810000 |
| **3** | **11:18:09 PM** | **alonzo.spire** | **MSSQLService** | **172.17.79.129 : 58107** | **0x17** | **0x40800000** |
| 4 | 11:15:12 PM | DC01$ | DC01$ | ::1 | 0x12 | 0x40810000 |
| 5 | 11:13:02 PM | alonzo.spire | DC01$ | 172.17.79.129 : 57822 | 0x12 | 0x40810000 |
| 6 | 11:12:05 PM | alonzo.spire | DC01$ | 172.17.79.129 : 57648 | 0x12 | 0x40800000 |
| 7 | 11:12:05 PM | alonzo.spire | FORELA-WKSTN001$ | 172.17.79.129 : 57641 | 0x12 | 0x40810000 |
| 8 | 11:06:15 PM | DC01$ | DC01$ | ::1 | 0x12 | 0x40810000 |
| 9 | 11:06:15 PM | DC01$ | DC01$ | ::1 | 0x12 | 0x40800000 |
| 10-16 | 11:05:54 PM | DC01$ | DC01$ (6), krbtgt (1) | ::1 | 0x12 | mixed |

Row 3 is the only RC4 ticket, and the only one for a service that isn't a
computer account or `krbtgt`. That matters because computer accounts have long
random passwords that aren't practical to crack, while a service running under
a user account might have a weak one.

The client address was enough to stand out in Sherlock 02, however here three
normal requests came from the same workstation. The ticket options don't help
either, because `0x40800000` also shows up on routine requests.

![The roast: alonzo.spire requesting MSSQLService with RC4](images/sherlock-03/08-roast-mssqlservice-4769.png)

```xml
<EventID>4769</EventID>
<TimeCreated SystemTime="2024-05-21T03:18:09.4596820Z" />
<EventRecordID>6672</EventRecordID>
<Computer>DC01.forela.local</Computer>
<Data Name="TargetUserName">alonzo.spire@FORELA.LOCAL</Data>
<Data Name="ServiceName">MSSQLService</Data>
<Data Name="ServiceSid">S-1-5-21-3239415629-1862073780-2394361899-1105</Data>
<Data Name="TicketOptions">0x40800000</Data>
<Data Name="TicketEncryptionType">0x17</Data>
<Data Name="IpAddress">::ffff:172.17.79.129</Data>
<Data Name="IpPort">58107</Data>
<Data Name="Status">0x0</Data>
```

---

## 4. What Else Came From That Workstation

The next question was whether the same machine did anything else, so I pivoted
on its IP. Event Viewer crashed on the filter, so I ran it in PowerShell:

```powershell
$log = "$env:USERPROFILE\Downloads\campfire-1\campfire-1\Triage\Domain Controller\SECURITY-DC.evtx"
$x = "*[EventData[Data[@Name='IpAddress']='::ffff:172.17.79.129']]"
$e = Get-WinEvent -Path $log -FilterXPath $x
```

![IP pivot results](images/sherlock-03/09-ip-pivot-powershell.png)

| Event | Count | What it was |
|---|---|---|
| 4771 | 177 | All `FORELA-WKSTN001$`, failure code `0x18` |
| 4769 | 4 | Three normal requests and the roast |
| 4768 | 2 | Both `alonzo.spire`, pre-auth type 2, AES |

177 failures from the attacking machine could easily have been a password
spray, so I grouped them by account and code before calling them noise. Every
one is the workstation's own computer account. That's consistent with its
stored password being out of sync with AD, but I didn't confirm the cause.

---

## 5. What Ran in PowerShell

The PowerShell log ends 44 seconds before the roast, and it shows the
preparation. Script block logging (4104) records the code that ran, and 4100
records an error.

| UTC | Record | Event | Activity |
|---|---|---|---|
| 03:16:11 | 134 | 4100 | `powerview.ps1` blocked, running scripts is disabled |
| 03:16:29 | 135 | 4104 | `powershell -ep bypass` |
| 03:16:32 | 139-158 | 4104 | `powerview.ps1` loaded, logged in 20 parts |
| 03:17:25 | 165-166 | 4104 | PowerView code processing LDAP results |

So the execution policy stopped PowerView once, and 18 seconds later someone
started a session that ignored it. The 4100 event names the user as
`FORELA\alonzo.spire`.

PowerView is an AD enumeration tool, and the LDAP blocks are consistent with a
search that returned results. The command that started the search isn't in the
log though, so I can't say it was looking for SPNs.

---

## 6. The Tool That Requested the Ticket

Nothing so far explained what asked for the ticket. `RUBEUS.EXE-5873E24B.pf`
stood out in the prefetch folder because Rubeus is a Kerberos attack tool, but
the filename alone doesn't say when it ran. PECmd reads the run times:

```powershell
$pe = "$env:USERPROFILE\Downloads\PECmd.exe"
& $pe -f "$pf\RUBEUS.EXE-5873E24B.pf"
& $pe -f "$pf\PSEXEC64.EXE-BE2659AF.pf"
```

| | Rubeus | PsExec64 |
|---|---|---|
| Run count | 1 | 11 |
| Last run (UTC) | **2024-05-21 03:18:08** | 2023-09-07 12:05:25 |
| Path under `alonzo.spire` | `Downloads\Rubeus.exe` | `Downloads\PsTools\PsExec64.exe` |

Rubeus started one second before the DC logged the RC4 ticket, on the same
workstation and from the same user's folder. That's strong evidence that it
made the request, although prefetch doesn't record the command line.

PsExec is often used for lateral movement, so I checked it too. Its last run
was more than eight months earlier, so it isn't part of this.

![PECmd output for Rubeus](images/sherlock-03/10-pecmd-rubeus.png)

![PECmd output for PsExec](images/sherlock-03/11-pecmd-psexec.png)

---

## 7. How the Predictions Held Up

| # | Result | What the evidence showed |
|---|---|---|
| P1 | **Wrong at first, revision right** | Record 6672 is a 4769 with `0x17`, and the service name is the target |
| P2 | **Mostly confirmed after revision** | PowerView loaded and processed LDAP results. The SPN filter wasn't observed, and I hadn't named 4104 as the event to look for |
| P3 | **Right idea, wrong detail** | Prefetch named the tool, its path and its run time. It has no file hash, because the hex in a prefetch name is mostly based on the path |
| P4 | **Confirmed** | 03:16:32, then 03:18:08, then 03:18:09 |

---

## 8. Timeline (UTC, May 21, 2024)

| Time | Source | Activity |
|---|---|---|
| 03:12:05 | DC01, 4768/4769 | `alonzo.spire` gets normal tickets from 172.17.79.129 |
| 03:16:11 | Workstation, 4100 | PowerView blocked by execution policy |
| 03:16:29 | Workstation, 4104 | `powershell -ep bypass` |
| 03:16:32 | Workstation, 4104 | PowerView loaded |
| 03:17:25 | Workstation, 4104 | LDAP results processed |
| **03:18:08** | **Workstation, prefetch** | **Rubeus runs** |
| **03:18:09** | **DC01, 4769** | **RC4 ticket issued for MSSQLService** |

---

## 9. ATT&CK Mapping

| Technique | Evidence |
|---|---|
| T1558.003 Kerberoasting | Record 6672, plus Rubeus one second earlier |
| T1059.001 PowerShell | `powershell -ep bypass`, then `powerview.ps1` |
| T1087.002 Domain Account Discovery | PowerView loaded and LDAP results processed. Consistent with, exact query not logged |
| T1078.002 Domain Accounts | `alonzo.spire`'s session was used. Who was using it isn't confirmed |
| Possible, not observed: T1110.002 Password Cracking | Happens offline and leaves nothing in these logs |

---

## 10. HTB Task Answers

| Task | Question | Answer |
|---|---|---|
| 1 | When the Kerberoasting occurred (UTC) | 2024-05-21 03:18:09 |
| 2 | Targeted service name | MSSQLService |
| 3 | Workstation IP | 172.17.79.129 |
| 4 | File used to enumerate AD | powerview.ps1 |
| 5 | When the script was executed (UTC) | 2024-05-21 03:16:32 |
| 6 | Full path of the attack tool | C:\Users\Alonzo.spire\Downloads\Rubeus.exe |
| 7 | When the tool was executed (UTC) | 2024-05-21 03:18:08 |

![Tasks 1 to 4](images/sherlock-03/12-tasks-1-4.png)

![Tasks 5 to 7](images/sherlock-03/13-tasks-5-7.png)

---

## 11. What It Doesn't Prove, and Production Follow-Up

| Question | What's known | Evidence that would close it |
|---|---|---|
| Did Alonzo run it? | His session was used, and he's also the one who reported the strange files | Logon events on the workstation, plus how the files got into Downloads |
| Was the password cracked? | An RC4 ticket was issued | Any later `MSSQLService` logon from an unexpected source |
| What was typed into Rubeus? | It ran once at 03:18:08 | Sysmon Event 1, or 4688 with command lines |
| Is it linked to Campfire-2? | Same domain and IP, eight days earlier, different account | DHCP and asset records, because an IP can be reassigned |

In production I'd isolate the workstation first, then reset Alonzo's
credentials, end his active sessions and find out whether someone else was using
them. `powerview.ps1` and `Rubeus.exe` should be removed from Downloads, but only
after they've been hashed and copied as evidence.

The `MSSQLService` password should be treated as exposed. I'd enforce AES on the
account and reset the password to a random one of at least 25 characters, or
ideally move it to a gMSA. The reset has to be coordinated with whoever owns the
database, because otherwise the service could stop.

For detection, I'd raise a high-severity alert on any single 4769 that meets all
three conditions:

| Field | Condition |
|---|---|
| Ticket Encryption Type | `0x17` (RC4) |
| Service Name | not `krbtgt` |
| Service Name | doesn't end in `$` |

Day 11 already suggested looking for bursts of requests, but this attack was a
single ticket and a burst rule would have missed it. Older services that still
use RC4 would trigger this too, so it needs a baseline first.

`KMS_VL_ALL_AIO.EXE`, an unofficial Windows/Office activator, was also in
prefetch. Nothing ties it to the attack, but I'd raise it as a separate policy
issue.

---

## 12. Issues Hit

Event Viewer crashed with a `NullReferenceException` in
`ExecuteFilterAction()` when I applied the XPath filter. The same query worked
in `Get-WinEvent`, so the fault was in the viewer and not in the log.

![Event Viewer crash](images/sherlock-03/14-event-viewer-crash.png)

PECmd took two tries. The first command looked in `Downloads\PECmd`, but the
exe was directly in `Downloads`, so the path came back empty. I had also
double-clicked it before checking its signature, and it should have been the
other way around. The signature came back `Valid`, signed by ZimTech LLC.

---

## 13. Lessons

Both of my wrong predictions came from remembering the last case, and the same
thing happened in Sherlock 02 with 4771. Before settling on an event ID I should
map out what the attacker already has and what they're asking the KDC to return.
Here they already had a TGT and wanted a service ticket, which is 4769. In
AS-REP roasting they have nothing and want the TGT reply, which is 4768.

Another thing is that finding a tool's name in prefetch is only part of the
evidence. Rubeus and PsExec both looked suspicious in the folder, but the run
times ruled out PsExec (2023-09-07) and put Rubeus one second before the ticket.

---

## 14. How I'd Explain It in an Interview

> An attacker using Alonzo Spire's account carried out a Kerberoasting attack
> against the MSSQLService service account. Among 16 service-ticket requests
> (Event ID 4769), one stood out: it requested weak RC4 encryption (0x17)
> instead of standard AES and targeted a non-machine account, MSSQLService,
> rather than a computer account ending in $.
>
> At first, I thought this was AS-REP roasting (Event ID 4768), which targets
> accounts that don't require Kerberos pre-authentication. But
> pre-authentication isn't relevant to Kerberoasting (Event ID 4769): the
> attacker already has valid domain credentials and uses an authenticated
> session to request a service ticket for the account.
>
> Windows Prefetch showed that RUBEUS.EXE ran once from Alonzo's Downloads
> folder at 03:18:08 UTC, just one second before the Domain Controller received
> the MSSQLService ticket request at 03:18:09 UTC. However, these logs only show
> that the commands ran in Alonzo's user session. They don't establish whether
> Alonzo was a malicious insider or whether an external attacker had taken
> control of his workstation.
