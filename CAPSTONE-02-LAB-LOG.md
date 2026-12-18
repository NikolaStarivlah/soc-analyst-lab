# Capstone 02 Lab Log - Endpoint and Identity Investigation

## Status

**Passed - November 22, 2026**

**Track 3 - Endpoint and Identity Investigation** (track-end capstone)

## Completion Summary

Capstone 02 tested identity-focused SOC work on an **unfamiliar** compromise:
the OTRF Security-Datasets **APT29 emulation, Day 1** (196,071 Windows Security,
Sysmon and PowerShell events from four hosts in `dmevals.local`). The dataset
was loaded into a dedicated Splunk index and investigated cold, without
reading the dataset's write-up or emulation plan.

I reconstructed the full intrusion from evidence: RTLO-disguised initial
access, C2, a registry-hijack UAC bypass, steganography loader, certificate
private-key theft, lsass credential dumping on two hosts, lateral movement
over WinRM and PsExec, encrypted collection, secure deletion, likely
exfiltration, and two persistence mechanisms (a Startup-folder shortcut and a
LocalSystem service), both of which ran after a reboot. I then
wrote a Critical ticket, a containment plan, an identity hardening report and
a tested detection, and defended the findings in an interview.

### Results by Section

| Section | Result |
|---|---|
| 1. Knowledge review | Passed on retake (closed-book, own words) |
| 2. Timed triage | Passed - 30-second first looks on rare-process hunt results |
| 3. Hands-on investigation | Passed - 22-step UTC timeline, every step evidence-linked |
| 4. Documentation | Passed - ticket, containment, identity hardening report (with review corrections) |
| 5. Detection & tuning | Passed - CAP02-DET-01, tested: 4 hits |
| 6. Interview defense | Passed 5/5 (Q1-Q2 redone without tools) |

**Honest note on process:** several written sections were first drafted with
an outside AI tool. Those drafts contained errors the investigation itself
had already disproved (SCRANTON called a DC; `sdclt` spawning PowerShell
directly; `hostui.exe` tied to the elevation; an untested detection that
would have returned 0 hits). Sections 1 and 6 were redone in my own words.
Lesson: every claim in a ticket must trace to an event I looked at.

**Found after grading:** while collecting screenshots for this log, the
SCRANTON System log showed a 7045 service install at 03:04:16 that the graded
investigation had missed. Following it up showed a second persistence
mechanism: an attacker script installed `javamtsup.exe` as an auto-start
LocalSystem service, and it ran after the reboot and launched `rundll32.exe`
with no arguments. It is now in the timeline, IOCs and containment. I hunted
processes, files and registry changes but never checked service installs
(System 7045 / Security 4697), and that is where this one was hiding.

---

# 1. Setup

## 1.1 Why an External Dataset

The capstone tests unfamiliar-case triage. A scenario I built myself in the
home lab would not be unfamiliar. A published dataset of real attack
telemetry is genuinely unknown, needs no attack activity in the lab, and
uses the same Splunk/Sysmon skills from Phases 8-12.

## 1.2 Dataset Selection

- Repo: OTRF/Security-Datasets -> `datasets/compound/apt29/day1/`
- File: `apt29_evals_day1_manual.zip` (13.3 MB zipped, 376 MB JSON)
- Not used: `pcaps/`, `zeek/` (network evidence - Phase 18), `emulationplans/`
  (answer key - deliberately not opened), README files (spoilers)

![apt29_evals_day1_manual.zip on GitHub](images/capstone-02/01-dataset-zip.png)
*The dataset file in OTRF/Security-Datasets: `apt29/day1/apt29_evals_day1_manual.zip`, 13.3 MB.*

![Extracted JSON 376,303 KB](images/capstone-02/02-dataset-json-size.png)
*Extracted: one JSON file, 376,303 KB.*

## 1.3 Splunk Preparation

| Step | Detail |
|---|---|
| Snapshot | `Pre-Capstone02` on splunk-soc |
| Licence | 60-day Enterprise trial had **expired** (login blocked). Switched to **Free licence** (500 MB/day, no login, no scheduled alerts) and restarted |
| Index | `capstone02` (separate from lab data) |
| Source type | `capstone02_json`, saved from `_json` with four timestamp fixes |
| Host | `apt29_day1` (not `splunk-soc`) - real hostnames are in `Hostname` |
| Result | **196,071 events**, 2020-05-02 02:55:26 - 03:28:20 UTC |

![Splunk login failed, license expired](images/capstone-02/03-splunk-licence-expired.png)
*The first blocker: "Login failed. Your license is expired."*

![Change license group](images/capstone-02/04-change-licence-group.png)
*Change license group, with Free license as the way out of the expired trial.*

![Free license group active](images/capstone-02/05-free-licence-active.png)
*After the restart: Free license group, 500 MB/day, no licensing alerts.*

![New index capstone02](images/capstone-02/06-new-index-capstone02.png)
*A separate `capstone02` index so the dataset stays out of the lab data.*

### Timestamp fixes (the PaloAltoRCE @timestamp lesson, from the other side)

| Setting | Value | Why |
|---|---|---|
| `TIMESTAMP_FIELDS` | `@timestamp` | Default `_json` used the upload time |
| `TIME_FORMAT` | `%Y-%m-%dT%H:%M:%S.%3NZ` | `%3Q` failed; Splunk milliseconds = `%3N` |
| `TZ` | `UTC` | Source is Zulu time |
| `MAX_DAYS_AGO` | `10951` | Default 2000 days rejected 2020 dates and fell back to file mtime |

![_time shows upload date](images/capstone-02/07-time-is-upload-time.png)
*Default `_json`: `_time` shows 11/22/26 (the upload) while `@timestamp` says 2020-05-02.*

![Timestamp outside acceptable window](images/capstone-02/08-max-days-ago-rejected.png)
*With `%3NZ` in place the timestamp parsed, but 2020 was outside the default window, so Splunk fell back to the file modification time.*

![_time matches @timestamp](images/capstone-02/09-timestamps-fixed.png)
*`MAX_DAYS_AGO` set to 10951: `_time` now reads 5/2/20 2:55:26.493 AM, matching `@timestamp`.*

![196,071 events with first and last](images/capstone-02/10-event-count-and-range.png)
*The loaded index: 196,071 events, 2020-05-02 02:55:26 to 03:28:20.*

---

# 2. Evidence Inventory and Asset Context

## 2.1 Hosts and Log Sources

| Host | Events | IP (derived) |
|---|---|---|
| SCRANTON | 131,086 | 10.0.1.4 |
| NASHUA | 29,054 | 10.0.1.6 |
| NEWYORK | 23,751 | 10.0.0.4 |
| UTICA | 11,971 | 10.0.1.5 |

Log sources: Sysmon (144K), Security (41K, split across `Security` and
`security` channel spellings), PowerShell Operational + Windows PowerShell,
System, WMI-Activity, TerminalServices (SCRANTON only), Firewall, BITS (1).

![Events by host](images/capstone-02/11-events-by-host.png)
*Events per host.*

![Events by channel](images/capstone-02/12-events-by-channel.png)
*Events per channel, including the `Security` / `security` split.*

## 2.2 Asset Table

| Host | Role (evidence-based) | Criticality | Evidence |
|---|---|---|---|
| NEWYORK | Domain controller | Critical | Only host issuing Kerberos tickets (42x 4768/4769) |
| SCRANTON | Server / admin host accessed via RDP (unconfirmed) | High | Only host with incoming RDP session logs; heaviest activity |
| NASHUA | Workstation (unconfirmed) | Medium | No DC/RDP indicators |
| UTICA | Workstation (unconfirmed) | Medium | No DC/RDP indicators |

IP mapping was derived by elimination from Sysmon Event 3 `SourceIp` values
per host (each list mixes the host's own IP with inbound peers).

![4768/4769 only on NEWYORK](images/capstone-02/13-kerberos-only-newyork.png)
*Only NEWYORK issues Kerberos tickets (42 events), which is what makes it the DC.*

![SourceIp values per host](images/capstone-02/14-sourceip-by-host.png)
*Sysmon Event 3 `SourceIp` values per host. 10.0.1.10 appears only in NEWYORK's list.*

---

# 3. Timeline (UTC, Sysmon times)

| Time | Host | Event | ATT&CK |
|---|---|---|---|
| 02:55:57 | SCRANTON | `explorer.exe` -> `C:\ProgramData\victim\<RLO>cod.3aka3.scr /S` as pbeesly (displays as `rcs.3aka3.doc`) | T1036.002 |
| 02:56:02 | SCRANTON | `.scr` -> **192.168.0.5:1234** | C2 #1 |
| 02:57:13 | SCRANTON | `.scr` -> cmd -> 02:57:16 powershell (attacker shell) | T1059.001 |
| 02:57:20 | SCRANTON | Creates `HKU\<SID>-1107_Classes\Folder\shell\open\command` (Event 12) | T1112 |
| 02:58:20 | SCRANTON | `(Default)` = hidden PowerShell loader for `monkey.png`; 02:58:32 `DelegateExecute` = "" | T1548.002 |
| 02:58:43 | SCRANTON | cmd -> `sdclt.exe` (**Medium**) -> consent.exe -> `sdclt` (**High**) -> `control.exe /name Microsoft.BackupAndRestoreCenter` (High) | T1548.002 |
| 02:58:46 | SCRANTON | `control.exe` -> powershell (**High**): decodes payload from `monkey.png` pixels -> `IEX` | T1027.003 |
| 02:58:47 | SCRANTON | powershell -> `csc.exe` / `cvtres.exe` (C# compiled on host) | T1027.004 |
| 02:58:48 | SCRANTON | elevated powershell -> **192.168.0.5:443** | C2 (privileged) |
| 02:59:16 | SCRANTON | Hijack key **deleted** (Event 12) - attacker cleanup | T1070 |
| 03:00:29 | SCRANTON | "SysinternalsSuite" bundle extracted to Downloads (`__MACOSX` = Mac-built zip); 03:00:37 includes `javamtsup.exe` (Sysmon 11) | T1105 |
| 03:04:15 | SCRANTON | `C:\Program Files\SysinternalsSuite\readme.ps1` as pbeesly: `Move-Item` `javamtsup.exe` -> `C:\Windows\System32\`, then `New-Service -Name javamtsup -DisplayName "Java(TM) Virtual Machine Support Service" -StartupType Automatic` (PowerShell 800/4103; services.exe writes `HKLM\...\Services\javamtsup`; Security 4697 by pbeesly, Logon ID 0x372E81; System 7045, LocalSystem) | T1543.003, T1036.004 |
| 03:04:24 | SCRANTON | `hostui.lnk` written to all-users StartUp folder | T1547.001 |
| 03:04:36 | SCRANTON | `accesschk.exe` (permission recon) | T1083 |
| 03:04:57 | SCRANTON | `Get-PrivateKeys` exports LocalMachine certs with private keys (password `saribas`); 03:04:58 `coyn5igj.3io.pfx` written | T1552.004 |
| 03:05:17 | SCRANTON | PowerShell PID 2976 opens lsass `0x1fffff` / `0x1f3fff`; CallTrace ends `UNKNOWN(...)` = in-memory code | T1003.001 |
| 03:09:24 | SCRANTON -> NASHUA | pbeesly 4624 Type 3 (03:10:24 from 10.0.1.4); 03:09:25 `wsmprovhost.exe` | T1021.006 |
| 03:09:31 | NASHUA | `wsmprovhost` opens lsass `0x1f3fff` | T1003.001 |
| 03:11:41 | NASHUA | `PSEXESVC.exe` -> `C:\Windows\Temp\python.exe` (x4); 4624 Type 2 | T1569.002 |
| 03:16:19 | NASHUA | `Rar.exe a -hpfGzq5yKw Desktop\working.zip Roaming\working.zip`; python.exe <-> **192.168.0.4:8443** | T1560.001 |
| 03:16:53-03:17:41 | NASHUA | `sdelete64` wipes Rar.exe and both working.zip copies | T1070.004 |
| 03:18:32 | SCRANTON | System 1074: `RuntimeBroker.exe` initiates a restart on behalf of DMEVALS\pbeesly ("Other (Unplanned)"); 03:19:23 event log stopped (6006); ~03:19:42 wininit/csrss -> lsass, services start = **reboot** | - |
| 03:19:35 | SCRANTON | After the reboot (Security 4688): services.exe -> `javamtsup.exe` as SYSTEM (System integrity) -> `rundll32.exe` with **no arguments**; javamtsup exits 0x0 at 03:19:35.517 | T1543.003 |
| 03:22:04 | SCRANTON | explorer -> `hostui.bat` -> `powershell Start-Process hostui.exe -verb runas` -> 03:22:07 `hostui.exe` (unsigned). cmd and PowerShell ran **Medium**, `hostui.exe` ran **High** | T1547.001 |

### Timeline evidence

![Non-SYSTEM process launches by host](images/capstone-02/15-rare-process-hunt.png)
*The hunt that opened it up: non-SYSTEM process launches by host and parent, with first-seen times.*

![RTLO .scr launch](images/capstone-02/16-rtlo-scr-launch.png)
*02:55:57: `explorer.exe` launches the RLO-named `.scr` from `C:\ProgramData\victim` as pbeesly.*

![SCRANTON process chain](images/capstone-02/17-scranton-process-chain.png)
*SCRANTON 02:57-02:58: `.scr` -> cmd -> powershell, then sdclt, consent, control.exe, the `monkey.png` loader and the csc compile. This query used `head 15`, one of the clipping traps noted in Section 4.*

![Folder shell open command hijack](images/capstone-02/18-registry-hijack.png)
*The hijack key: created 02:57:20, `(Default)` set to the hidden PowerShell loader at 02:58:20, `DelegateExecute` blanked at 02:58:32.*

![Integrity levels Medium to High](images/capstone-02/19-integrity-levels-uac-bypass.png)
*The proof of the UAC bypass: `sdclt.exe` at Medium, then High after consent, with everything below it running High.*

![SCRANTON outbound connections](images/capstone-02/20-scranton-network-c2.png)
*SCRANTON network: the `.scr` to 192.168.0.5:1234 at 02:56:02, then elevated PowerShell to 192.168.0.5:443 at 02:58:48.*

![Get-PrivateKeys script block](images/capstone-02/21-get-privatekeys.png)
*PowerShell 4104: `Get-PrivateKeys` exporting LocalMachine certificates with the password `saribas`.*

![pfx file created](images/capstone-02/22-pfx-written.png)
*Sysmon 11: `coyn5igj.3io.pfx` written to pbeesly's Downloads at 03:04:58.*

![lsass access with UNKNOWN CallTrace](images/capstone-02/23-lsass-calltrace-unknown.png)
*PowerShell PID 2976 opening lsass with `0x1fffff` / `0x1f3fff`. The CallTrace ends in `UNKNOWN(...)`, which is code running from memory.*

![lsass access by host and GrantedAccess](images/capstone-02/24-lsass-access-all-hosts.png)
*Every lsass access in the dataset: routine low-access reads from svchost and the Azure agents, the csrss/wininit full-access entries from the 03:19:42 reboot, and the two that matter (PowerShell on SCRANTON, `wsmprovhost` on NASHUA).*

![NASHUA 4624 logons](images/capstone-02/25-nashua-logons.png)
*NASHUA logons: pbeesly Type 3 from 03:09:24 (from 10.0.1.4 at 03:10:24), then Type 2 at 03:11:41.*

![NASHUA pbeesly processes](images/capstone-02/26-nashua-processes.png)
*NASHUA as pbeesly: `wsmprovhost`, `PSEXESVC` -> `python.exe`, then the password-protected `Rar.exe` archive at 03:16:19.*

![sdelete wiping working.zip](images/capstone-02/27-nashua-sdelete.png)
*Page 2: `sdelete64` wiping both `working.zip` copies at 03:17.*

![NASHUA python.exe to 8443](images/capstone-02/28-nashua-network-8443.png)
*NASHUA network: `python.exe` to 192.168.0.4:8443, 193 connections from 03:16:19.*

![SCRANTON System log](images/capstone-02/28a-scranton-reboot-system-log.png)
*SCRANTON System log: the 1074 restart at 03:18:32 on behalf of pbeesly, then 6006 and the shutdown sequence. The 7045 at 03:04:16 is the service install that was missed during grading.*

![javamtsup search](images/capstone-02/20a-javamtsup-search.png)
*Searching for `javamtsup`: the file written with the SysinternalsSuite bundle at 03:00:37, then the PowerShell burst at 03:04:15-16 that moved it into System32 and created the service.*

![hostui chain after reboot](images/capstone-02/29a-hostui-after-reboot.png)
*After the reboot: explorer -> `hostui.bat` (03:22:04) -> PowerShell `Start-Process ... -verb runas` (Medium) -> `hostui.exe` at **High** (03:22:07).*

---

# 4. Evidence Gaps and Defensible Non-Conclusions

| Question | Known | Cannot conclude | Evidence needed |
|---|---|---|---|
| What dumped lsass on SCRANTON? | In-memory code in PID 2976 (CallTrace `UNKNOWN`) | Tool identity; no 4104 script block covers 03:05:09-03:05:26 | Memory capture of that process |
| Was data exfiltrated? | Encrypted archive created while C2 to 192.168.0.4 active; archive wiped 80 s later | That working.zip was transferred | Byte counts (firewall/NetFlow/proxy) or PCAP |
| How did hostui.exe/bat reach System32? | They ran | Creation method - no Event 11 in System32 | Disk forensics / MFT |
| What did `javamtsup.exe` do after the reboot? | Ran as SYSTEM from services.exe and started `rundll32.exe` with no arguments, then exited 0x0 | What ran inside `rundll32.exe` (no-argument rundll32 from a service is consistent with process injection, not confirmed) | rundll32 PID 0xe00: Sysmon 3/10/1 activity, memory capture |
| How did `javamtsup.exe` get from Downloads to Program Files? | Written to `Downloads\SysinternalsSuite` 03:00:37; moved from `C:\Program Files\SysinternalsSuite` 03:04:15 | The copy in between | Sysmon 11 / PowerShell logs for `Program Files\SysinternalsSuite` |
| Was `runas` at 03:22:05 approved or bypassed? | hostui ran at **High** integrity from a Medium PowerShell, so elevation happened | Whether a consent prompt was approved or UAC was bypassed | `consent.exe` / UAC events around 03:22:05 |
| How did the `.scr` arrive? | Ran from `ProgramData\victim` | Delivery vector | Email gateway / proxy logs |
| 10.0.1.10 | Seen only by NEWYORK | Whether involved | Any logs from that host |
| NEWYORK / UTICA | No attacker activity observed | That they are clean | Full DC audit (DCSync 4662, NTDS access) |

Query traps caught along the way: `head 15` and a `_time>=` filter clipped
"first seen" values; filtering registry events on `User=` returned 0 because
Sysmon registry events have no User field; `stats ... by user` silently
drops rows where the field is empty.

---

# 5. Ruled Out (Routine)

- SearchIndexer/SearchProtocolHost as SYSTEM (Windows Search)
- svchost/services/Azure telemetry/antimalware opening lsass with `0x1000`/`0x1400`
- Microsoft cloud traffic on 443/80 (backgroundTaskHost, BackgroundTransferHost, WerFault)
- DC traffic to 10.0.0.4 (88/389/445/135/49667, dsregcmd)
- 4702 task updates: GroupPolicy and SoftwareProtectionPlatform (built-in)
- AppCompat/Amcache registry writes by svchost (Windows inventory - but useful: hostui.exe has empty Publisher/ProductName)

---

# 6. IOCs

| Type | Value | Context |
|---|---|---|
| IP | 192.168.0.5 (1234, 443) | C2 from SCRANTON |
| IP | 192.168.0.4 (8443) | C2 from NASHUA python.exe |
| File | `C:\ProgramData\victim\<RLO>cod.3aka3.scr` | Initial access |
| File | `C:\Users\pbeesly\Downloads\monkey.png` | Steganography payload carrier |
| File | `C:\Windows\System32\hostui.exe`, `hostui.bat` | Persistence payload (unsigned) |
| File | `...\StartUp\hostui.lnk` (ProgramData) | Persistence |
| File | `C:\Windows\System32\javamtsup.exe` | Persistence payload, runs as LocalSystem |
| File | `C:\Program Files\SysinternalsSuite\readme.ps1` | Script that installed the service |
| Service | `javamtsup` / "Java(TM) Virtual Machine Support Service" (auto start, LocalSystem) | Persistence (masquerades as Java) |
| File | `coyn5igj.3io.pfx` (pbeesly Downloads) | Exported cert + private key |
| File | `C:\Windows\Temp\python.exe`, `Rar.exe`, `sdelete64.exe` (NASHUA) | Tooling |
| Registry | `HKU\<SID>_Classes\Folder\shell\open\command` | UAC bypass (deleted 02:59:16) |
| Strings | `saribas` (pfx password), `fGzq5yKw` (archive password) | Attacker passwords |
| Account | DMEVALS\pbeesly | Confirmed attacker-used |

---

# 7. Ticket Summary

- **Severity:** Critical - two hosts compromised with privilege escalation,
  lsass dumped on both, machine-certificate private key stolen, persistence
  survived a reboot, exfiltration likely.
- **Status:** Escalated to IR.
- **Accounts:** pbeesly **confirmed** (seen used). Every account with a logon
  session on SCRANTON at 03:05:17 or NASHUA at 03:09:31 **presumed** (exposed,
  not seen used). SCRANTON$/NASHUA$ presumed. Confirm by enumerating 4624
  sessions without matching 4634/4647, then hunting those accounts'
  authentications (4624/4768/4769/4776) from the compromised hosts afterwards.
- **Not observed:** DC compromise (would escalate further: DCSync, NTDS.dit,
  KRBTGT).

## 7.1 Containment

0. **Capture memory** on SCRANTON and NASHUA first (only source for the lsass-dump tool and decoded payload).
1. Isolate SCRANTON and NASHUA (EDR/VLAN). Identify 10.0.1.10 before restricting it.
2. Block 192.168.0.5 and 192.168.0.4 inbound and outbound.
3. Restrict WinRM/SMB/RPC workstation-to-workstation and into the two hosts - not to the DC.
4. Reset pbeesly; revoke sessions; reset presumed-exposed accounts once enumerated; reset machine accounts (or rejoin after rebuild).
5. Identify the stolen certificate by thumbprint; revoke if CA-issued, replace and remove if self-signed.
6. KRBTGT double reset **only if** DC exposure is found.
7. **Reimage** SCRANTON and NASHUA. SCRANTON has two persistence mechanisms (`hostui.lnk` and the `javamtsup` service); use the IOC list to verify removal on anything kept and to hunt other hosts, including service installs (7045/4697).

## 7.2 Identity Hardening Report

| # | Finding | Evidence in this case | Recommendation |
|---|---|---|---|
| 1 | pbeesly had local admin on SCRANTON and NASHUA | UAC bypass worked (Medium -> High); WinRM/PsExec as pbeesly on NASHUA | Remove standard users from local Administrators; separate admin accounts. Why pbeesly was admin on NASHUA is an open item. (LAPS is good hygiene but would not have stopped this - domain creds were used) |
| 2 | lsass readable | `0x1fffff` from PowerShell 03:05:17; `0x1f3fff` from wsmprovhost 03:09:31 | Credential Guard; LSA Protection (RunAsPPL - bypassable with a kernel driver); ASR "Block credential stealing from lsass" |
| 3 | UAC bypass succeeded | sdclt Medium -> High with no user approval | Standard-user accounts; UAC "Always notify" |
| 4 | Machine cert private key exportable | `coyn5igj.3io.pfx` | Non-exportable keys in templates; TPM-backed keys (can't be stolen, can still be used locally by SYSTEM) |
| 5 | Remote management open workstation-to-workstation | WinRM 03:09, PsExec 03:11 SCRANTON -> NASHUA | Allow WinRM/SMB admin only from jump hosts / management ranges |

---

# 8. Detection - CAP02-DET-01

```spl
index=capstone02 EventID IN (12,13) TargetObject="*\\Folder\\shell\\open\\command*"
| stats count min(_time) as first_seen max(_time) as last_seen values(EventID) as event_ids values(Details) as payload values(Image) as process by Hostname TargetObject
| eval first_seen=strftime(first_seen,"%F %T"), last_seen=strftime(last_seen,"%F %T")
```

- **Catches:** T1548.002 - the Folder `shell\open\command` hijack used with `sdclt`/`control.exe`.
- **Validation:** 4 events on SCRANTON - create 02:57:20, `(Default)` 02:58:20, `DelegateExecute` 02:58:32, delete 02:59:16.

![CAP02-DET-01 test results](images/capstone-02/31-det01-test-4-events.png)
*CAP02-DET-01 run against the full index: 4 events in 3 rows (the key row holds both the 02:57:20 create and the 02:59:16 delete).*
- **False positives:** per-user installers registering context-menu handlers.
- **Tuning:** alert when the writing `Image` is a shell/script engine, or `Details` contains `powershell`, `cmd`, `mshta`, `-ep bypass`, `-window hidden`, `IEX`, `\Users\`, `\Temp\`.
- **Evasion and backup:** other UAC-bypass paths (fodhelper/`ms-settings`, COM hijack, DLL hijack). Add a behaviour rule: auto-elevating binary whose **child or grandchild** is a shell, with an integrity jump Medium -> High in the chain. (`consent.exe` still runs silently during auto-elevation, so "no consent" is not a usable condition.)

---

# 9. Troubleshooting

| Issue | Root cause | Fix |
|---|---|---|
| Splunk login: "license expired" | 60-day trial ended | Free licence group + restart |
| Add Data missing from Settings menu | New UI | Direct URL `/manager/search/adddata` |
| `_time` = upload time | `_json` didn't use `@timestamp` | `TIMESTAMP_FIELDS`, `TIME_FORMAT`, `TZ` |
| Still upload time | `%3Q` invalid | `%3N` |
| Still upload time | `MAX_DAYS_AGO` 2000 | 10951 |
| Submit failed "NoneType" | Uploaded staging file expired (~1.5 h) | Re-upload and submit in one pass |
| Re-upload showed warnings again | Default `_json` selected, not saved type | Select `capstone02_json` |
| Registry query 0 hits | `User=` filter on events without User | Remove filter; check fields per event type |

![Upload failed NoneType](images/capstone-02/29-upload-nonetype-error.png)
*The failed submit: "can only concatenate str (not NoneType) to str" after the staged upload expired.*

![Registry query with User filter returns 0](images/capstone-02/30-registry-user-filter-zero.png)
*The registry query filtered on `User`: 0 results, because Sysmon registry events have no User field.*

---

# 10. Lessons Learned

- Inventory scope and log sources before hunting; derive roles from evidence (Kerberos ticket issuing = DC).
- Rare processes, odd locations (Temp, ProgramData) and odd parent-child pairs find attacks fast; earliest in a list is not the same as malicious.
- Verify every inference: integrity levels proved the UAC bypass; registry events proved the hijack.
- `EventTime` here is local (EDT); use `_time`/`UtcTime`. Security 4688 and Sysmon differed by a constant ~46 s - pick one source for the timeline.
- Exposed vs abused: lsass read = presumed compromise; observed use = confirmed.
- Connection logs prove contact, not data volume.
- Clipped windows (`head`, `_time>=`) produce false "first seen" times.
- Untested detections are not detections - this one would have returned 0 hits before testing.
- Check service installs (System 7045, Security 4697) on every compromised host. Finding one persistence mechanism doesn't mean there is only one.
- Answers must be my own to be defensible.

---

# 11. Open Items

- Enumerate SCRANTON/NASHUA logon sessions at dump times; hunt their later use.
- ~~Confirm pbeesly's SID ends in -1107.~~ Confirmed: Security 4697 at 03:04:16 lists pbeesly as S-1-5-21-1830255721-3727074217-2423397540-1107.
- Check for 4624 Type 10 on SCRANTON (RDP role unverified).
- PCAP review of 192.168.0.4/0.5 traffic (Phase 18).
- Day 2 dataset (same saved source type) for further practice.
- Follow `rundll32.exe` (PID 0xe00) launched by `javamtsup.exe` at 03:19:35: network connections, child processes, and whether it was injected into.
- Use pbeesly's Logon ID 0x372E81 (from the 4697) to tie the service install to a specific logon session.
- Carried from Checkpoint 01 and Phase 13 (see context file).

---

# 12. Interview-Ready Summary

> For my Track 3 capstone I investigated an unfamiliar multi-host intrusion -
> the public APT29 emulation dataset - in Splunk. A user ran a file disguised
> as a Word document using a right-to-left override; it called back to C2,
> and the attacker used a registry hijack with sdclt to bypass UAC, which I
> proved from integrity levels going Medium to High. They stole a machine
> certificate's private key, dumped lsass using in-memory code, moved to a
> second host with WinRM and then PsExec, dumped lsass there too, created an
> encrypted archive, wiped it with SDelete, and planted a Startup-folder
> persistence that I saw fire after a reboot. I separated confirmed from
> presumed account compromise, documented what the logs could not prove -
> like exfiltration volume - and wrote a tested detection for the UAC bypass
> plus a behaviour-based backup rule.

---

# 13. Outcome

Capstone 02 passed. Track 3 - Endpoint and Identity Investigation is complete.

## Up Next

**Track 4 - Phase 14: Vulnerability Management + Patch Prioritization**
