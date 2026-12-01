# Phase 14 Detailed Lab Log - Vulnerability Management and Patch Prioritization

## Status

**Completed - November 30, 2026** (sessions Nov 28, 29, 30)

**Track 4 - Cybersecurity Analyst Operations**

## Completion Summary

Phase 14 ran a full vulnerability-management cycle against the lab's
domain-joined Windows 10 workstation (`DESKTOP-BN86O9N`) and added a
network-exposure scan of the domain controller (`DC01`):

```text
Pre-flight and re-verify earlier fixes
  -> Deploy scanner
  -> Uncredentialed scan (untrusted network, then corporate network)
  -> Credentialed scan (fix access path until patch checks run)
  -> Triage and prioritize (CVSS vs VPR vs EPSS vs CISA KEV vs asset criticality)
  -> Remediate what can be fixed; risk-accept what cannot
  -> Rescan to validate
  -> Roll back scan-only access
```

The workstation went from **22 findings above Info** (5 Critical, 14 High,
2 Medium, 1 Low) to **18** (4 Critical, 12 High, 1 Medium, 1 Low). The drop was
exactly the 4 findings targeted by the three real fixes. The remaining 17 patch
findings cannot be remediated through Windows Update because Windows 10 has
reached end of support; they are documented as a risk exception with
compensating controls.

Three results went beyond running a scanner:

1. **Scan visibility is a configuration problem.** The same host produced
   4 Info findings, then 10, then 22 real findings depending on firewall
   profile, firewall rules, credentials, and the Remote Registry service.
   "No vulnerabilities found" twice meant "the scanner could not see in."
2. **The lowest-rated finding was the root cause.** Nessus rated
   "Windows 10 22H2 SEoL" as **Low**, but it is the reason 12 OS cumulative
   updates (3 of them CISA known-exploited and overdue) cannot be installed.
3. **A previous phase's fix had never been applied.** Re-verifying the Phase 13
   remediations found IAM-11 recorded as done in the Day 13 log but never
   written to AD. Replication metadata proved it.

No production systems were involved. All scanning was authorized lab activity
against owned VMs.

### Final Deliverables

| Requirement | Result |
|---|---|
| Scanner deployment | Nessus Essentials 10.12.7 on `kali-lab`, licence and feed limits documented |
| Uncredentialed baseline | 2 runs on the workstation (Public vs Domain firewall profile) + 1 on DC01 |
| Credentialed scan | Working on run 3 after 3 access-path issues were diagnosed and fixed |
| Prioritized remediation | 22 findings collapsed into 3 vendor actions + 3 config/strategy items, ranked with CVSS, VPR, EPSS, CISA KEV, and asset criticality |
| Remediation | 3 real fixes (CVE-2013-3900, SMB signing by GPO, Splunk UF upgrade) |
| Risk acceptance | 17 OS/.NET findings under a Windows 10 end-of-support exception |
| Validation | Rescan confirmed all 4 targeted findings gone, nothing new |
| Change control | 5 changes + 1 service account, each with rollback; scan enablers rolled back and verified |

---

# 1. Lab Environment

| System | Role | Criticality | Address |
|---|---|---|---|
| `DESKTOP-BN86O9N` (windows10victim) | Domain-joined workstation (assigned role: finance workstation) | High | 192.168.56.114 |
| `DC01` | Windows Server 2022 domain controller, `nikola.local` | Critical | 192.168.56.10 (static) |
| `kali-lab` | Scanner (Nessus) | - | 192.168.56.115 |

**Host constraint:** the PC has 16 GB RAM. With DC01 and the workstation at
4 GB each plus the host, 2.9 GB was free. Running the scanner as a third VM
required temporarily resizing DC01 to **2 GB** and the workstation to **3 GB**
(1.8 GB free with all three running). Nessus was installed on the existing
Kali VM (raised to 4 GB, the Nessus minimum) instead of a new VM for the same
reason.

---

# 2. Pre-Flight

## 2.1 DC01 Evaluation Licence

`slmgr /dlv` showed **License Status: Notification, 0xC004F009 (grace time
expired)** with the "Windows License is expired" watermark - the same condition
that caused DC01's silent shutdowns in Phase 10.

`slmgr /rearm` + restart -> **Initial grace period, 14,397 minutes (10 days),
rearm count 4**. New expiry around **Dec 8, 2026, 8:34 PM**.

## 2.2 Re-Verifying Phase 13 Fixes

`soc.analyst1` logged on without the expected password-change prompt, so the
Phase 13 changes were re-checked before scanning.

| Phase 13 fix | Current state | Held? |
|---|---|---|
| Domain policy (min length 12, lockout 5, max age 42 d) | 12 / 5 / 42.00:00:00 | Yes |
| `svc_legacy` PNE False, pre-auth required | False / False | Yes |
| `svc_web` PNE False | False | Yes |
| `test.employee1` disabled | Enabled False | Yes |
| `Nikola` removed from local Administrators | Not a member | Yes |
| **IAM-11 `soc.analyst1` PNE False** | **PasswordNeverExpires True** | **No** |

Replication metadata decided whether the change had *reverted* or *never
landed*:

```powershell
'svc_legacy','svc_web','test.employee1','soc.analyst1' | % { $u=$_; Get-ADReplicationAttributeMetadata -Object (Get-ADUser $u).DistinguishedName -Server DC01 -Properties userAccountControl | Select @{n='Account';e={$u}},LastOriginatingChangeTime,Version }
```

| Account | `userAccountControl` last changed | Version |
|---|---|---|
| svc_legacy | 10/7/2026 10:34:33 PM | 6 |
| svc_web | 10/7/2026 10:32:45 PM | 4 |
| test.employee1 | 10/7/2026 10:35:21 PM | 5 |
| **soc.analyst1** | **9/29/2026 4:48:44 PM** (account creation) | **4** |

The fixes made in the same Phase 13 session all show Oct 7 writes; `soc.analyst1`
was never written after creation. A snapshot rollback would have reverted the
others too. **Conclusion: IAM-11 was recorded in the Day 13 log but never
applied.**

**Re-applied and validated:**

1. `Set-ADUser soc.analyst1 -PasswordNeverExpires $false` -> computed expiry
   11/10/2026 (already past), `PasswordExpired True`.
2. Password changed from the workstation (Ctrl-Alt-Del -> Change a password,
   12+ characters).
3. Validated four ways: Windows "Your password has been changed"; DC01
   **4723 Audit Success** at 9:10:27 PM; AD `PasswordLastSet` 11/28/2026
   9:10:27 PM, `PasswordExpired False`, expiry **1/9/2027**; `net user
   soc.analyst1 /domain` read from the DC.

An earlier check ran a few minutes before the change completed and still showed
the old values - validate after the event, not during it.

## 2.3 Kali Host-Only Adapter

`ip a` showed `eth1` up with **no IPv4 address**. `nmcli connection show`:

| Profile | Device |
|---|---|
| Wired connection 1 | **eth0** (should be eth1) |
| eth0-nat | **--** (inactive) |

This is the exact failure warned about in the Phase 1 notes: an unbound generic
profile moved onto the wrong interface.

**Fix - pin each profile to its interface:**

```bash
sudo nmcli connection modify "Wired connection 1" connection.interface-name eth1
sudo nmcli connection up "eth0-nat"
sudo nmcli connection up "Wired connection 1"
```

Result: eth0 10.0.2.15 (eth0-nat), eth1 192.168.56.115. The binding survived
the reboot used to raise Kali's RAM.

Snapshot: `Phase14-Pre-Scan` (DC01, windows10victim).

---

# 3. Scanner Deployment

Nessus Essentials **10.12.7 (#88)** installed from the vendor `.deb` with
`sudo apt install ./Nessus-*.deb`; `nessusd` enabled and running.

| Item | Value |
|---|---|
| Licence | Expires **Dec 29, 2026** (30 days) |
| Licensed hosts | **5 IPs** (older guides and the roadmap PDF say 16) |
| Plugin set | **Plugins are on a 30-day delay** (feed 202610302110) |
| Policy template | 202610211409 |
| Exports | **Not available in Essentials** (CSV/PDF blocked) |

**Free-tier limits that shaped the method:** targets were always single IPs
(never the /24) to protect the 5-host licence; findings were captured by
screenshot/filter because export is blocked; and the 30-day plugin delay means
anything disclosed in the last month is invisible to this scanner - a gap a real
team would cover with another source (EDR/agent inventory, CISA KEV feed).

Snapshot: `Phase14-Nessus-Installed` (kali-lab).

---

# 4. Uncredentialed Scans of the Workstation

## 4.1 P14-01 - Untrusted Network View

Nov 29, 5:50-5:59 PM. **4 Info findings, no open TCP ports, OS not identified.**

Cause, confirmed on the host:

```powershell
Get-NetConnectionProfile | Select InterfaceAlias,NetworkCategory
Get-NetFirewallProfile | Select Name,Enabled,DefaultInboundAction
```

Both adapters were **Public** (DC01 was off, so the domain network was not
recognized); every profile had `DefaultInboundAction NotConfigured` (default
block). The result is valid: it is the workstation's exposure on an untrusted
network (e.g. hotel Wi-Fi).

## 4.2 P14-02 - Corporate Network View

DC01 started (both adapters became **DomainAuthenticated**). Nov 29,
6:31-6:39 PM. **10 Info findings.**

- **135/tcp open** (SYN scanner). DCE Services Enumeration via the endpoint
  mapper listed remote RPC services including **Service Control Manager
  (49699)**, **Scheduler (`atsvc`)**, and `\pipe\lsass`, plus dynamic RPC ports
  49664-49667, 49670, 49671.
- **OS fingerprint wrong:** "Windows 10 Enterprise / Server 2019", confidence
  59. The host is Windows 10 Pro. Uncredentialed OS detection is a guess.

**Correction recorded:** I first read the DCE output's "445/tcp" entries as
port 445 being open. The SYN scanner reported only 135. The 445 entries were
services *advertising* SMB as a transport, learned through 135 - not proof 445
was reachable. Section 5.1 confirmed 445 was filtered.

**Attack-surface note:** the same workstation exposes RPC/SCM/Scheduler
interfaces on the corporate network but not off it - the interfaces PsExec and
remote scheduled tasks use (Capstone 02 lateral movement).

---

# 5. Credentialed Scan - Three Access-Path Issues

## 5.0 Scan Account

A dedicated least-privilege scan account was used instead of the built-in
Domain Admin (which would contradict Phase 13 finding IAM-01):

```powershell
# DC01
$pw = Read-Host "svc_nessus password" -AsSecureString
New-ADUser -Name "svc_nessus" -SamAccountName "svc_nessus" -UserPrincipalName "svc_nessus@nikola.local" -Path "OU=Users,OU=SOC-Lab,DC=nikola,DC=local" -AccountPassword $pw -Enabled $true -Description "Nessus credentialed scan account - Phase 14 - local admin on DESKTOP-BN86O9N only"
# DESKTOP-BN86O9N (runas NIKOLA\Administrator)
Add-LocalGroupMember -Group Administrators -Member 'NIKOLA\svc_nessus'
```

Validated: Enabled True, PasswordNeverExpires False, MemberOf empty; local
Administrators = Administrator (disabled), Domain Admins, svc_nessus.

Nessus credential: Windows / Password / `svc_nessus` / domain `NIKOLA`; never
send in the clear and no NTLMv1 kept on; **Start the Remote Registry service**
ticked; admin shares and Server service options left off.

## 5.1 Run 1 - Never Attempted to Log In (SMB Blocked)

Nov 29, 7:32-7:40 PM. **Auth Fail, same 10 Info findings, and neither plugin
117887 (success) nor 21745 (failure) present** - Nessus never got far enough to
try.

| Check | Result |
|---|---|
| `nmap -Pn -p 135,139,445 192.168.56.114` | 135 open, **139/445 filtered** |
| `Get-Service LanmanServer` | Running, Automatic |
| Firewall group "File and Printer Sharing" | **SMB-In disabled** in Domain, Private, Public |

Disabled inbound SMB on workstations is a **secure default**, not a weakness.
The fix was to allow SMB from the scanner only, not to enable the built-in rule
(which allows any address).

**Change P14-C01:**

```powershell
New-NetFirewallRule -DisplayName "P14 Nessus Scanner SMB-In (192.168.56.115)" -Direction Inbound -Protocol TCP -LocalPort 445 -RemoteAddress 192.168.56.115 -Profile Domain -Action Allow -Description "Phase 14: credentialed scans from kali-lab Nessus only. Remove after phase."
```

Validated: rule Enabled / Domain / Inbound / Allow / RemoteAddress
192.168.56.115 / TCP 445; nmap from Kali -> **445 open**.
**Negative test** from DC01 (`Test-NetConnection 192.168.56.114 -Port 445`) ->
**TcpTestSucceeded False** with ping succeeding - the rule is scanner-only.

## 5.2 Run 2 - Logged In, Patch Checks Failed (Remote Registry)

Nov 29, 7:52-8:02 PM. 18 findings.

| Plugin | Output |
|---|---|
| Target Credential Status - **Valid Credentials Provided** | Login worked |
| 35705 SMB Registry: Starting the Registry Service failed | "Failed to start the remote registry service." |
| 21745 OS Security Patch Assessment Failed | Could not connect to `\winreg`; KB `SMB/Registry/Enumerated` missing; systemroot share not identified |
| 57608 **SMB Signing not required** | First real finding (Medium, CVSS 5.3) |

`Get-Service RemoteRegistry` -> **Stopped, Disabled** (Windows 10 default).
Nessus can start a stopped service but not a disabled one. The "systemroot share
not identified" line followed from the registry failure; admin shares were
present (`ADMIN$`, `C$`, `IPC$`).

**Change P14-C02:** `Set-Service RemoteRegistry -StartupType Manual` (left
Stopped; Nessus starts and stops it per scan).

## 5.3 Run 3 - Full Credentialed View

Nov 29, 8:22-8:35 PM. **Auth Pass**, **117887 OS Security Patch Assessment
Available**, OS now correctly **Windows 10 Pro Build 19045**.

**5 Critical, 14 High, 2 Medium, 1 Low, ~108 Info.**

The three runs of the same scan tell the story: **blocked -> logged in but
blind -> full view.**

---

# 6. Findings (Run 3, Severity Above Info, Groups Disabled)

| Sev | CVSS | VPR | EPSS | Finding |
|---|---:|---:|---:|---|
| Critical | 9.8 | 9.5 | 0.0981 | KB5126657 Windows 10 security update (Oct 2026) |
| Critical | 9.8 | 9.5 | 0.0280 | KB5122878 (Sep 2026) |
| Critical | 9.8 | 9.4 | 0.0353 | KB5099539 (Jul 2026) |
| Critical | 9.8 | 6.9 | 0.0402 | .NET Framework security updates (Jul 2026) |
| Critical | 9.8 | 6.9 | 0.0103 | Splunk Universal Forwarder 9.4.0 < 9.4.14 / 10.4.0 < 10.4.2 ... |
| High | 8.8 | 9.5 | 0.0629 | KB5068781 (Nov 2025) |
| High | 8.8 | 8.0 | 0.0143 | .NET Framework (Oct 2026) |
| High | 8.8 | 7.6 | 0.4465 | WinVerifyTrust CVE-2013-3900 (EnableCertPaddingCheck) |
| High | 8.8 | 4.9 | 0.0084 | .NET Framework (Sep 2026) |
| High | 8.1 | 9.5 | 0.0857 | KB5120249 (Aug 2026) |
| High | 7.8 | 9.5 | 0.5659 | KB5094127 (Jun 2026) |
| High | 7.8 | 9.2 | **0.7705** | KB5082200 (Apr 2026) |
| High | 7.8 | 8.9 | 0.1978 | KB5073724 (Jan 2026) |
| High | 7.8 | 4.9 | 0.0078 | .NET Framework (Aug 2026) |
| High | 7.5 | 9.4 | 0.0250 | KB5071546 (Dec 2025) |
| High | 7.3 | 4.5 | 0.0064 | .NET Framework (May 2026) |
| High | 7.0 | 9.5 | 0.6124 | KB5075912 (Feb 2026) |
| High | 7.0 | 8.0 | 0.0267 | KB5087544 (May 2026) |
| High | - | - | - | Splunk Universal Forwarder 9.4.0 < 9.4.13 / 10.4.0 < 10.4.1 ... |
| Medium | 5.3 | - | - | SMB Signing not required |
| Medium | 4.8 | 7.9 | 0.0485 | KB5078885 (Mar 2026) |
| Low | - | - | - | Microsoft Windows 10 22H2 SEoL |

**Nessus Remediations tab (3 actions):** .NET Framework Oct 2026 updates
(43 vulns); Install KB5126657 (12); upgrade Splunk Universal Forwarder.

## 6.1 Exploit and KEV Detail (Top Items)

| Finding | CVSS | VPR | EPSS | Exploit | CISA KEV due | Overdue by (Nov 29) |
|---|---|---|---|---|---|---|
| KB5126657 (plugin 365467) | **9.8** network, no auth | **9.5** (threat recency 0-7 days, intensity Very High) | 0.098 | Yes, High maturity | **2026-10-16** | ~6 weeks |
| KB5082200 (plugin 306450) | 7.8 (local) | 9.2 | **0.77** | Yes, Functional | **2026-05-12, 2026-08-21** | 3-6 months |
| CVE-2013-3900 (plugin 166555) | 8.8 | 7.6 | 0.45 | Yes, High | **2022-07-10** | ~4.5 years |

Lessons from the scores:

- **KEV outranks CVSS.** KB5082200 is CVSS 7.8 and local, but it is known
  exploited and has the host's highest EPSS - it ranks above unexploited 9.8s.
- **Scores disagree.** KB5082200's VPR drivers list "Threat Sources: No recorded
  events" while its EPSS is 0.77. No single score is enough.
- **CVE-2013-3900 is a 2013 bug on KEV since 2022** that stays open because
  Microsoft made the fix an opt-in registry setting; patching never closes it.

## 6.2 Patch Level and Root Cause

Both CU findings reported `ntoskrnl.exe` at 10.0.19041.6456. On the host:

```powershell
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' | Select ProductName,DisplayVersion,CurrentBuild,UBR
```

`Windows 10 Pro, 22H2, 19045, UBR 6466`. Build 19045.6466 is **KB5071959, the
November 11, 2025 out-of-band update** - the OS has received no cumulative
update since Nov 2025.

- **Windows Update UI:** "Your version of Windows has reached the end of
  support ... Your device is missing important security and quality fixes",
  and "Your PC doesn't currently meet the minimum system requirements to run
  Windows 11."
- **Update search without installing** (Windows Update Agent COM API):
  **0 updates available**, `ResultCode 2` (succeeded), default service
  **Windows Update** (no WSUS), `www.catalog.update.microsoft.com:443`
  **reachable**. "0" is real, not an offline result.
- **`Get-HotFix` InstalledOn dates (Aug-Sep 2026) are when this VM installed
  updates during the lab build, not Microsoft release dates.** An install date
  says nothing about how current a host is.

**Root cause:** the Low-rated "Windows 10 22H2 SEoL" finding. The 2026 CUs are
Extended Security Update releases this host cannot receive.

---

# 7. Prioritization and Decisions

Asset: **High-criticality finance workstation.**

| Priority | Action | Findings | Basis | Decision |
|---|---|---|---|---|
| 1 | Windows CU (KB5126657, cumulative) | 12 OS (3 Critical, 8 High, 1 Medium) | VPR up to 9.5, EPSS up to 0.77, 3 CISA KEV overdue | **Not installable - risk exception (Section 9)** |
| 2 | .NET Framework Oct 2026 | 5 (1 Critical, 4 High) | High CVSS, EPSS <= 0.04 | **Not offered - risk exception** |
| 2 | CVE-2013-3900 registry mitigation | 1 High | KEV, EPSS 0.45, low effort | **Fixed - P14-C03** |
| 3 | Require SMB signing | 1 Medium | NTLM relay; belongs at domain level | **Fixed - P14-C04 (GPO)** |
| 3 | Splunk UF upgrade to 10.4.2+ | 1 Critical, 1 High | CVSS 9.8, EPSS 0.01; own SIEM agent, needs testing | **Fixed - P14-C05** |
| Strategic | Windows 10 end of support | 1 Low | Root cause of 12 findings | **Recommend Windows 11 migration or paid ESU** |

---

# 8. Remediation

Snapshot before any fix: `Phase14-Pre-Remediation` (windows10victim).

## 8.1 P14-C03 - CVE-2013-3900 (EnableCertPaddingCheck)

Set as **REG_DWORD 1** (Microsoft's later clarification; the original advisory
showed a string):

```powershell
$paths = 'HKLM:\Software\Microsoft\Cryptography\Wintrust\Config','HKLM:\Software\Wow6432Node\Microsoft\Cryptography\Wintrust\Config'
foreach ($p in $paths) { if (!(Test-Path $p)) { New-Item -Path $p -Force | Out-Null }; New-ItemProperty -Path $p -Name EnableCertPaddingCheck -Value 1 -PropertyType DWord -Force | Out-Null }
```

Validated: both paths Value 1, Type DWord. Side effect accepted: binaries with
non-conforming (padded) Authenticode signatures show as unsigned.

## 8.2 P14-C04 - SMB Signing by GPO

Changed where the setting is controlled (Phase 13 lesson), scoped to
workstations only; DCs already require signing by default.

```powershell
$gpo = "P14 - Workstation SMB Signing Required"
New-GPO -Name $gpo -Comment "Phase 14: remediates Nessus 57608 SMB Signing not required on DESKTOP-BN86O9N"
Set-GPRegistryValue -Name $gpo -Key "HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" -ValueName RequireSecuritySignature -Type DWord -Value 1
Set-GPRegistryValue -Name $gpo -Key "HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" -ValueName EnableSecuritySignature -Type DWord -Value 1
New-GPLink -Name $gpo -Target "OU=Workstations,OU=SOC-Lab,DC=nikola,DC=local"
```

| Layer | Evidence |
|---|---|
| Source (DC01) | Link Enabled True, Enforced False; both values DWord 1, PolicyState Set |
| Effective (workstation) | `gpresult /r` lists the GPO; `Get-SmbServerConfiguration` RequireSecuritySignature **True** |

## 8.3 P14-C05 - Splunk Universal Forwarder 10.4.0 -> 10.4.6

- Installed: **10.4.0 (build f798d4d49089)**.
- Config backed up first (`C:\SOC-Lab\Phase14\UF-backup-<timestamp>`: inputs,
  outputs, server, authentication .conf) - the Phase 9/12 `current_only` and
  Sysmon settings live there.
- Version choice: the download page defaulted to **10.6.2.5**; chose
  **10.4.6** from Previous Releases to stay on the Splunk server's 10.4 line.
- **Integrity:** vendor `.sha512` file compared programmatically ->
  **True** (`c80ae1b0...`).
- In-place upgrade:

```powershell
$msi = 'C:\SOC-Lab\Phase14\splunkforwarder-10.4.6-9074c80013a8-windows-x64.msi'
$p = Start-Process msiexec.exe -ArgumentList "/i `"$msi`" AGREETOLICENSE=Yes /quiet /L*v `"C:\SOC-Lab\Phase14\uf-upgrade-10.4.6.log`"" -Wait -PassThru
```

| Check | Result |
|---|---|
| Exit code | 0 |
| Version | 10.4.6 (build 9074c80013a8) |
| Service | Running, Automatic |
| inputs.conf / outputs.conf / authentication.conf | identical to backup |
| server.conf | one line **added** by the upgrade: `allowed_unarchive_commands`; nothing removed or changed |

Not verified this phase: events arriving in Splunk after the upgrade
(splunk-soc was not running). Tracked as an open item.

---

# 9. Risk Exception - Windows 10 End of Support

| Field | Entry |
|---|---|
| Asset | DESKTOP-BN86O9N (High criticality) |
| Findings covered | 12 Windows CU findings (incl. 3 CISA KEV overdue) + 5 .NET Framework findings |
| Reason not remediated | OS at 19045.6466 (Nov 2025); Windows Update offers 0 updates (verified online); hardware/VM does not meet Windows 11 requirements |
| Compensating controls | Host firewall blocks inbound on untrusted networks (P14-01: nothing exposed); on the domain network only RPC 135 + dynamic RPC (SMB filtered after rollback); SMB signing required (C04); Sysmon + Wazuh + Splunk endpoint telemetry; least privilege (Phase 13: no named local admin); isolated host-only lab network |
| Residual risk | High - remote code execution CVEs with public exploits remain on the OS |
| Recommended path | Windows 11 migration (VM with TPM 2.0/Secure Boot) or paid ESU |
| Owner / review | Lab owner; review before Capstone 03 |

---

# 10. Validation Rescan

Nov 30, 8:16-8:30 PM - P14-03 run 4, **Auth Pass**.

| Finding | Run 3 | Run 4 | Result |
|---|---|---|---|
| WinVerifyTrust CVE-2013-3900 (High, KEV) | Present | **Gone** | C03 confirmed |
| SMB Signing not required (Medium) | Present | **Gone** | C04 confirmed |
| Splunk UF (Critical + High) | 2 | **Gone** | C05 confirmed |
| Windows CU (12) + .NET (5) | 17 | 17 | Exception, as expected |
| Windows 10 22H2 SEoL (Low) | 1 | 1 | Root cause, as expected |
| **Total above Info** | **22** (5C / 14H / 2M / 1L) | **18** (4C / 12H / 1M / 1L) | **-4, exactly as predicted** |

Remediations tab: 3 -> 2 actions (Splunk gone).

**Observation (not chased):** the .NET remediation's vulnerability count dropped
from 43 to 25 with no .NET change. Most likely a background plugin-feed update
between runs (the same update that caused the "API Disabled" UI issue,
Section 12.4). It does not change any conclusion.

---

# 11. DC01 Network Exposure (P14-04)

Nov 30, 8:44-8:59 PM, uncredentialed. Pre-check with nmap: 53, 88, 135, 389,
445, 636, 3268 open; **3389 filtered**.

**30 findings, all Info.** SYN scanner reported 12 open ports - a normal DC
profile (DNS, Kerberos, RPC, LDAP/LDAPS, Global Catalog, SMB, NTP, WinRM).

| Observation | Meaning |
|---|---|
| No "SMB Signing not required" | DCs require signing by default - the setting C04 brought to the workstation |
| **LLMNR detected** (also on the workstation in P14-03) | Hardening recommendation for both hosts: disable LLMNR domain-wide by GPO (name-poisoning / hash-capture risk) |
| WS-Management (WinRM) reachable | Expected for management; restrict to admin hosts (WinRM was a Capstone 02 lateral-movement path) |
| LDAP crafted search, Kerberos, NetBIOS/SMB info disclosure | DCs publish domain info by design - Info |
| OS Security Patch Assessment Not Available | **"No vulnerabilities" does not mean patched.** Patch level unknown; DC01 is an evaluation ISO |

A credentialed DC scan would need DC-administrator rights - out of scope by
design (contradicts Phase 13 least privilege); documented as a follow-up.

## 11.1 What the Scanner Looked Like to the SOC

DC01 Security log, 8:44-9:00 PM, events referencing 192.168.56.115:

| Event | Count |
|---|---|
| 4624 (successful logon) | 41 |
| 4625 (failed logon) | 19 |

Breakdown by event, `TargetUserName`, logon type, authentication package, and
`SubStatus` (parsed from each event's XML):

| Count | Event | TargetUserName | Logon type | Auth | SubStatus |
|---:|---|---|---|---|---|
| 41 | 4624 | `ANONYMOUS LOGON` | 3 (network) | NTLM | - |
| 18 | 4625 | `$` | 3 | NTLM | `0xc0000064` (user name does not exist) |
| 1 | 4625 | `${jndi:ldap://log4shell-smb-...w.nessus.org/nessus}` | 3 | NTLM | `0xc0000064` |

- **41 successful logons were all anonymous (null) sessions** - not credential
  use. Nessus enumerating what SMB/RPC reveals without an account.
- **18 failed logons used a junk username (`$`)** - account probing that fails
  as "no such user".
- **1 failed logon carried a Log4Shell (CVE-2021-44228) JNDI payload as the
  username**, with an out-of-band callback domain under `nessus.org`. Nessus
  plants the string in a field it expects to be *logged*, then watches for a
  callback from any vulnerable Java/Log4j component that processes the log.
  The target of this check is the **log pipeline**, not the DC itself. DC01's
  Security log - and anything that ingests it - now contains a JNDI string.

One 15-minute **uncredentialed** scan therefore produced, on the domain
controller, anonymous logons, failed-logon probing, and what any SIEM rule
would read as a **Log4Shell exploitation attempt**. Without context this is a
textbook escalation. The context that closes it: source is the authorized
scanner (192.168.56.115), timing matches the documented scan window, and the
callback domain is the vendor's own. Real teams maintain a **scanner IP
allowlist and scan schedule** so these alerts can be suppressed or
auto-closed with that evidence, rather than ignoring the detections themselves
(ties to Phase 9 detection engineering).

---

# 12. Troubleshooting and Investigation Notes

## 12.1 IAM-11 Recorded but Never Applied

See Section 2.2. Diagnosed with replication metadata by comparing the account's
last `userAccountControl` write with accounts changed in the same session.
**Day 13 log Section 7.5 needs an erratum.**

## 12.2 Kali Host-Only Profile on the Wrong Interface

See Section 2.3. Phase 1 caveat recurred; permanently fixed by binding the
profile to `eth1`.

## 12.3 Credentialed Scan Failures

See Section 5: SMB filtered (scanner-only rule), Remote Registry disabled
(set to Manual), and the 445 misread corrected against the SYN scanner output.

## 12.4 "API Disabled" in the Nessus UI

After Nessus updated in the background while Kali was off, the browser served
a stale cached copy of the UI and the backend rejected it. Resolved by a hard
refresh / clearing Firefox's cached files (cookies kept). No service restart
needed.

## 12.5 "0 Updates" Verified, Not Assumed

The Windows Update search returned almost instantly, so its result code,
service source, and Microsoft reachability were checked before treating "0"
as evidence (Section 6.2).

---

# 13. Change Log

| ID | Change | Where | Type | Rollback | Status |
|---|---|---|---|---|---|
| (setup) | `svc_nessus` domain account + local admin on workstation | DC01 / workstation | Scan enabler | Remove from local Administrators; `Disable-ADAccount svc_nessus` | **Rolled back** |
| P14-C01 | Firewall: TCP 445 inbound from 192.168.56.115 only (Domain profile) | Workstation | Scan enabler | `Remove-NetFirewallRule -DisplayName "P14 Nessus Scanner SMB-In (192.168.56.115)"` | **Rolled back** |
| P14-C02 | RemoteRegistry Disabled -> Manual | Workstation | Scan enabler | `Set-Service RemoteRegistry -StartupType Disabled` | **Rolled back** |
| P14-C03 | EnableCertPaddingCheck = 1 (DWORD), both paths | Workstation | Fix | `Remove-ItemProperty` both paths | **Kept** |
| P14-C04 | GPO "P14 - Workstation SMB Signing Required" | DC01 -> SOC-Lab\Workstations | Fix | `Remove-GPLink` | **Kept** |
| P14-C05 | Splunk UF 10.4.0 -> 10.4.6 | Workstation | Fix | Restore `Phase14-Mid-Remediation` snapshot | **Kept** |
| (pre-flight) | IAM-11 re-applied; `soc.analyst1` password changed | DC01 | Fix (Phase 13 carry-over) | - | **Kept** |

**Rollback verification (Nov 30):**

| Check | Result |
|---|---|
| P14 firewall rules | Count 0 |
| RemoteRegistry | Stopped, Disabled |
| Workstation local Administrators | Administrator, Domain Admins |
| svc_nessus | Enabled False (disabled, not deleted - SID stays resolvable) |
| 445 from Kali | filtered |
| C03 / C04 / C05 | 1 / True / 10.4.6 |

Snapshots: `Phase14-Pre-Scan`, `Phase14-Nessus-Installed`,
`Phase14-Pre-Remediation`, `Phase14-Mid-Remediation`,
`Phase14-SMB-Signing-GPO`, `Phase14-Scans-Complete`, `Phase14-Complete`.

---

# 14. Open Items

- DC01 evaluation licence: rearm before ~Dec 8, 2026 8:34 PM (4 rearms left).
- Nessus Essentials licence expires Dec 29, 2026 (2 of 5 hosts used).
- Confirm workstation events still reach Splunk after the UF 10.4.6 upgrade.
- splunk-soc (Splunk Enterprise 10.4.0) likely affected by the same Splunk
  advisories - not scanned; candidate for a Linux credentialed scan.
- DC01 credentialed scan - needs a DC-admin design decision.
- Recommend: disable LLMNR by GPO; restrict WinRM; scanner allowlist in SIEM.
- Windows 10 end-of-support exception - review before Capstone 03.
- Add an erratum to DAY-13 Section 7.5 (IAM-11).
- Restore DC01 and workstation RAM to 4 GB (done at closeout).
- Carried: Phase 13 controlled-change items (IAM-01/02/05/08, Domain Admins on
  endpoint), Phase 12 logging gaps, forwarder bookmark defect, Checkpoint 01 and
  Capstone 02 open items.

---

# 15. Skills Demonstrated

- Nessus deployment, licence/feed limitations, scan design within a 5-IP cap.
- Uncredentialed vs credentialed scanning, and diagnosing why a scan is blind
  (firewall profile, SMB-In, Remote Registry, credential status plugins).
- Least-privilege scan account and scanner-scoped firewall access with a
  negative test.
- Prioritization with CVSS, VPR, EPSS, CISA KEV, exploit maturity, and asset
  criticality.
- Patch-level verification (UBR/build mapping, Windows Update Agent API search,
  `Get-HotFix` caveats).
- Remediation by registry, Group Policy (two-layer validation), and vendor
  upgrade with hash verification and config preservation.
- Risk exception with compensating controls for unpatchable findings.
- Validation rescanning and before/after comparison.
- Change control with rollback, and verifying the rollback.
- Seeing the scanner from the SOC's side: parsing 4624/4625 XML fields to
  separate anonymous sessions, username probing, and a Log4Shell test payload.

---

# 16. Interview-Ready Summary

> In Phase 14 I ran a full vulnerability-management cycle on a domain-joined
> Windows 10 workstation in my lab using Nessus. The first two scans found
> almost nothing - not because the host was clean, but because the firewall
> blocked the scanner. I worked through it step by step: a least-privilege scan
> account instead of Domain Admin, an SMB rule scoped to the scanner's IP only
> (with a negative test proving other hosts were still blocked), and enabling
> Remote Registry so patch checks could run. The credentialed scan then found
> 22 real issues.
>
> I prioritized them with CISA KEV, EPSS, and VPR, not just CVSS - a CVSS 7.8
> local bug outranked several 9.8s because it was known exploited with a 77%
> EPSS. Then I found the real root cause was a finding Nessus rated Low:
> Windows 10 end of support. Twelve OS updates, three of them on the KEV list,
> simply weren't installable, which I verified with the Windows Update API
> rather than assuming.
>
> I fixed what could be fixed - a 13-year-old KEV that only closes with a
> registry setting, SMB signing via a GPO scoped to workstations, and a
> vulnerable Splunk forwarder upgraded after verifying the vendor hash and
> proving the config survived - documented the rest as a risk exception with
> compensating controls, rescanned to confirm exactly the four targeted
> findings disappeared, and rolled back the scan-only access.

---

# 17. Phase 14 Outcome

Phase 14 is complete.

I can now:

- Deploy a scanner and plan scans around licence and feed limits.
- Tell an uncredentialed "nothing found" from a clean host, and fix the access
  path to a credentialed scan without weakening the target.
- Prioritize findings on exploitation evidence and asset value, not CVSS alone.
- Verify patch level and update availability directly.
- Remediate through the right control point and validate at both layers.
- Write a risk exception when patching is not possible.
- Prove remediation with a rescan and roll back temporary access.

## Up Next

**Phase 15 - Threat Intelligence + IOC Enrichment**
