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
exfiltration, and Startup-folder persistence that survived a reboot. I then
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

## 1.3 Splunk Preparation

| Step | Detail |
|---|---|
| Snapshot | `Pre-Capstone02` on splunk-soc |
| Licence | 60-day Enterprise trial had **expired** (login blocked). Switched to **Free licence** (500 MB/day, no login, no scheduled alerts) and restarted |
| Index | `capstone02` (separate from lab data) |
| Source type | `capstone02_json`, saved from `_json` with four timestamp fixes |
| Host | `apt29_day1` (not `splunk-soc`) - real hostnames are in `Hostname` |
| Result | **196,071 events**, 2020-05-02 02:55:26 - 03:28:20 UTC |

### Timestamp fixes (the PaloAltoRCE @timestamp lesson, from the other side)

| Setting | Value | Why |
|---|---|---|
| `TIMESTAMP_FIELDS` | `@timestamp` | Default `_json` used the upload time |
| `TIME_FORMAT` | `%Y-%m-%dT%H:%M:%S.%3NZ` | `%3Q` failed; Splunk milliseconds = `%3N` |
| `TZ` | `UTC` | Source is Zulu time |
| `MAX_DAYS_AGO` | `10951` | Default 2000 days rejected 2020 dates and fell back to file mtime |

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

## 2.2 Asset Table

| Host | Role (evidence-based) | Criticality | Evidence |
|---|---|---|---|
| NEWYORK | Domain controller | Critical | Only host issuing Kerberos tickets (42x 4768/4769) |
| SCRANTON | Server / admin host accessed via RDP (unconfirmed) | High | Only host with incoming RDP session logs; heaviest activity |
| NASHUA | Workstation (unconfirmed) | Medium | No DC/RDP indicators |
| UTICA | Workstation (unconfirmed) | Medium | No DC/RDP indicators |

IP mapping was derived by elimination from Sysmon Event 3 `SourceIp` values
per host (each list mixes the host's own IP with inbound peers).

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
| 03:00:29 | SCRANTON | "SysinternalsSuite" bundle extracted to Downloads (`__MACOSX` = Mac-built zip) | T1105 |
| 03:04:24 | SCRANTON | `hostui.lnk` written to all-users StartUp folder | T1547.001 |
| 03:04:36 | SCRANTON | `accesschk.exe` (permission recon) | T1083 |
| 03:04:57 | SCRANTON | `Get-PrivateKeys` exports LocalMachine certs with private keys (password `saribas`); 03:04:58 `coyn5igj.3io.pfx` written | T1552.004 |
| 03:05:17 | SCRANTON | PowerShell PID 2976 opens lsass `0x1fffff` / `0x1f3fff`; CallTrace ends `UNKNOWN(...)` = in-memory code | T1003.001 |
| 03:09:24 | SCRANTON -> NASHUA | pbeesly 4624 Type 3 (03:10:24 from 10.0.1.4); 03:09:25 `wsmprovhost.exe` | T1021.006 |
| 03:09:31 | NASHUA | `wsmprovhost` opens lsass `0x1f3fff` | T1003.001 |
| 03:11:41 | NASHUA | `PSEXESVC.exe` -> `C:\Windows\Temp\python.exe` (x4); 4624 Type 2 | T1569.002 |
| 03:16:19 | NASHUA | `Rar.exe a -hpfGzq5yKw Desktop\working.zip Roaming\working.zip`; python.exe <-> **192.168.0.4:8443** | T1560.001 |
| 03:16:53-03:17:41 | NASHUA | `sdelete64` wipes Rar.exe and both working.zip copies | T1070.004 |
| ~03:19:42 | SCRANTON | wininit/csrss -> lsass, services start = **reboot** | - |
| 03:22:04 | SCRANTON | explorer -> `hostui.bat` -> `powershell Start-Process hostui.exe -verb runas` -> 03:22:07 `hostui.exe` (unsigned) | T1547.001 |

---

# 4. Evidence Gaps and Defensible Non-Conclusions

| Question | Known | Cannot conclude | Evidence needed |
|---|---|---|---|
| What dumped lsass on SCRANTON? | In-memory code in PID 2976 (CallTrace `UNKNOWN`) | Tool identity; no 4104 script block covers 03:05:09-03:05:26 | Memory capture of that process |
| Was data exfiltrated? | Encrypted archive created while C2 to 192.168.0.4 active; archive wiped 80 s later | That working.zip was transferred | Byte counts (firewall/NetFlow/proxy) or PCAP |
| How did hostui.exe/bat reach System32? | They ran | Creation method - no Event 11 in System32 | Disk forensics / MFT |
| Was `runas` at 03:22:05 approved or bypassed? | hostui ran | Elevation path | UAC/consent events, integrity level of hostui |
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
7. **Reimage** SCRANTON and NASHUA. Use the IOC list to verify removal on anything kept and to hunt other hosts.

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
- Answers must be my own to be defensible.

---

# 11. Open Items

- Enumerate SCRANTON/NASHUA logon sessions at dump times; hunt their later use.
- Confirm pbeesly's SID ends in -1107.
- Check for 4624 Type 10 on SCRANTON (RDP role unverified).
- PCAP review of 192.168.0.4/0.5 traffic (Phase 18).
- Day 2 dataset (same saved source type) for further practice.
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
