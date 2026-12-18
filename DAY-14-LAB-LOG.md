# Phase 14 Lab Log - Vulnerability Management and Patch Prioritization

**Completed November 30, 2026** (sessions Nov 28, 29, 30)
**Track 4 - Cybersecurity Analyst Operations**

## The Short Version

This was my first full vulnerability-management cycle: install a scanner, find
out why it can't see anything, get a proper credentialed scan running, rank what
it finds, fix what can be fixed, write up what can't, and rescan to prove it.
The target was my domain-joined Windows 10 workstation (`DESKTOP-BN86O9N`), and
the domain controller got an outside-in scan at the end.

Findings above Info went from 22 (5 Critical, 14 High, 2 Medium, 1 Low) down to
18 (4 Critical, 12 High, 1 Medium, 1 Low). The four that disappeared were
exactly the four I targeted. Everything left is stuck behind Windows 10's end of
support, since Windows Update has nothing more to give this machine.

Three things surprised me. The same host showed 4, then 10, then 22 real
findings depending on the firewall profile, firewall rules, credentials, and one
Windows service, so "no vulnerabilities found" twice really meant "the scanner
couldn't see in." The finding behind most of the trouble, Windows 10 end of
support, was one Nessus rated only **Low**. And a routine re-check of Phase 13
turned up a fix that had been written up as done but never actually applied.

All scanning here was authorized and limited to my own VMs. No production
systems were involved.

| What the phase needed | What I did |
|---|---|
| Scanner deployment | Nessus Essentials 10.12.7 on `kali-lab`, with its licence and feed limits documented |
| Uncredentialed baseline | Two workstation scans (Public vs Domain firewall profile) plus one on DC01 |
| Credentialed scan | Working on the third run, after fixing three access problems |
| Prioritized remediation | 22 findings grouped into 3 vendor actions plus 3 config or strategy items, ranked with CVSS, VPR, EPSS, CISA KEV and asset criticality |
| Remediation | Three real fixes: CVE-2013-3900, SMB signing by GPO, and a Splunk Universal Forwarder upgrade |
| Risk acceptance | 17 OS and .NET findings under a Windows 10 end-of-support exception |
| Validation | Rescan confirmed all 4 targeted findings were gone and nothing new appeared |
| Change control | 5 changes plus 1 service account, each with a rollback; scan-only access rolled back and checked |

---

## 1. The Lab for This Phase

| System | Role | Criticality | Address |
|---|---|---|---|
| `DESKTOP-BN86O9N` (windows10victim) | Domain-joined workstation, playing a finance workstation | High | 192.168.56.114 |
| `DC01` | Windows Server 2022 domain controller for `nikola.local` | Critical | 192.168.56.10 (static) |
| `kali-lab` | Scanner (Nessus) | - | 192.168.56.115 |

RAM was the real constraint. My PC has 16 GB, and with DC01 and the workstation
at 4 GB each, only 2.9 GB was left, not enough for a third VM. Rather than build
a new scanner VM, Nessus went onto the existing Kali VM, raised to the 4 GB
Nessus minimum. Whenever all three machines had to run, DC01 dropped to 2 GB and
the workstation to 3 GB, which left about 1.8 GB free and held up fine.

![Host RAM with just DC01 and the workstation running: 13.1 of 15.9 GB used, 2.9 GB available](images/day14/05-host-ram-two-vms.png)
*Host RAM with just DC01 and the workstation running: 13.1 of 15.9 GB used, 2.9 GB available*

---

## 2. Before Scanning

### 2.1 DC01's licence had expired again

The watermark gave it away before `slmgr /dlv` confirmed it:
`License Status: Notification, 0xC004F009 (grace time expired)`. That's the same
condition that made DC01 shut itself down in Phase 10, so it came first.
`slmgr /rearm` plus a restart bought a fresh 10-day grace period (14,397
minutes, 4 rearms left), good until around Dec 8 at 8:34 PM.

![DC01 before the rearm: grace time expired, 0xC004F009 (licence IDs redacted)](images/day14/01-dc01-licence-expired.png)
*DC01 before the rearm: grace time expired, 0xC004F009 (licence IDs redacted)*

![After slmgr /rearm and a restart: initial grace period, 14,397 minutes, 4 rearms left](images/day14/02-dc01-licence-rearmed.png)
*After slmgr /rearm and a restart: initial grace period, 14,397 minutes, 4 rearms left*

### 2.2 One Phase 13 fix had never been applied

Logging on as `soc.analyst1` should have triggered a password-change prompt.
Phase 13 had supposedly removed that account's non-expiring password, and the
resulting expiry date was already in the past. No prompt appeared. Before
scanning anything, every Phase 13 fix got re-checked against the live state.

| Phase 13 fix | What I found | Still in place? |
|---|---|---|
| Domain policy (min length 12, lockout 5, max age 42 days) | 12 / 5 / 42.00:00:00 | Yes |
| `svc_legacy` PNE False, pre-auth required | False / False | Yes |
| `svc_web` PNE False | False | Yes |
| `test.employee1` disabled | Enabled False | Yes |
| `Nikola` removed from local Administrators | Not a member | Yes |
| **IAM-11: `soc.analyst1` PNE False** | **PasswordNeverExpires True** | **No** |

That left one question: had the change been reverted, or had it never landed?
Replication metadata answers it, because AD records when each attribute was last
written:

```powershell
'svc_legacy','svc_web','test.employee1','soc.analyst1' | % { $u=$_; Get-ADReplicationAttributeMetadata -Object (Get-ADUser $u).DistinguishedName -Server DC01 -Properties userAccountControl | Select @{n='Account';e={$u}},LastOriginatingChangeTime,Version }
```

| Account | `userAccountControl` last changed | Version |
|---|---|---|
| svc_legacy | 10/7/2026 10:34:33 PM | 6 |
| svc_web | 10/7/2026 10:32:45 PM | 4 |
| test.employee1 | 10/7/2026 10:35:21 PM | 5 |
| **soc.analyst1** | **9/29/2026 4:48:44 PM** (when the account was created) | **4** |

Every account changed that night in Phase 13 shows an Oct 7 write except
`soc.analyst1`, which hasn't been touched since it was created. A snapshot
rollback would have undone the others too, so that's off the table. IAM-11 made
it into the Day 13 log but never into AD.

Re-applying it took one command, `Set-ADUser soc.analyst1 -PasswordNeverExpires
$false`. The computed expiry came back as 11/10/2026, already past, so the
account immediately showed `PasswordExpired True`. After a password change from
the workstation (Ctrl-Alt-Del, Change a password, 12+ characters), four separate
checks agreed. Windows said "Your password has been changed." DC01 logged a 4723
Audit Success at 9:10:27 PM. AD showed `PasswordLastSet` 11/28/2026 9:10:27 PM,
`PasswordExpired False`, and a new expiry of 1/9/2027. And
`net user soc.analyst1 /domain` read the same values straight from the DC.

![Changing the soc.analyst1 password from the workstation after re-applying IAM-11](images/day14/03-soc-analyst1-password-change.png)
*Changing the soc.analyst1 password from the workstation after re-applying IAM-11*

![Windows confirming the change; DC01 logged the matching 4723](images/day14/04-soc-analyst1-password-changed.png)
*Windows confirming the change; DC01 logged the matching 4723*

One small lesson came out of this. My first check ran a few minutes before the
change finished and still showed the old values. Validate after the event, not
during it. The Day 13 log now carries an erratum pointing back here.

### 2.3 Kali's host-only adapter had no IP

`ip a` showed `eth1` up but with no IPv4 address, and `nmcli connection show`
explained why:

| Profile | Device |
|---|---|
| Wired connection 1 | **eth0** (should be eth1) |
| eth0-nat | **--** (inactive) |

My Phase 1 notes warned about exactly this. A generic profile that isn't tied to
an interface can drift onto the wrong one. Pinning it to `eth1` fixed it for
good:

```bash
sudo nmcli connection modify "Wired connection 1" connection.interface-name eth1
sudo nmcli connection up "eth0-nat"
sudo nmcli connection up "Wired connection 1"
```

Afterward eth0 had 10.0.2.15 and eth1 had 192.168.56.115, and the binding
survived the reboot for Kali's RAM increase. DC01 and the workstation got a
`Phase14-Pre-Scan` snapshot before going further.

---

## 3. Setting Up Nessus

Installation was uneventful: Nessus Essentials 10.12.7 (#88) from the vendor
`.deb` with `sudo apt install ./Nessus-*.deb`, then a check that `nessusd` was
enabled and running. The free tier's limits mattered more than the install:

| Item | Value |
|---|---|
| Licence | Expires **Dec 29, 2026** |
| Licensed hosts | **5 IPs** (the roadmap PDF says 16) |
| Plugin set | **On a 30-day delay** (feed 202610302110) |
| Policy template | 202610211409 |
| Exports | **Not available** (CSV and PDF are blocked) |

![Nessus About page: 10.12.7, 0 of 5 hosts used, licence to Dec 29, plugins on a 30-day delay (activation code redacted)](images/day14/06-nessus-about-licence.png)
*Nessus About page: 10.12.7, 0 of 5 hosts used, licence to Dec 29, plugins on a 30-day delay (activation code redacted)*

Each limit shaped the method. With a 5-IP cap, every scan targeted a single IP,
never the whole /24. With exports blocked, findings were captured with filters
and screenshots. The 30-day plugin delay is the one that matters in real life:
anything disclosed in the last month is invisible to this scanner, and a real
team would cover that gap with another source, like an EDR inventory or the CISA
KEV feed. Kali got a `Phase14-Nessus-Installed` snapshot.

![Exports are blocked in Essentials, so findings were captured with filters and screenshots](images/day14/07-nessus-exports-blocked.png)
*Exports are blocked in Essentials, so findings were captured with filters and screenshots*

---

## 4. The First Two Scans Saw Almost Nothing

### 4.1 P14-01, the untrusted-network view

Nov 29, 5:50-5:59 PM: 4 Info findings, no open TCP ports, no OS identified.
The workstation showed why:

```powershell
Get-NetConnectionProfile | Select InterfaceAlias,NetworkCategory
Get-NetFirewallProfile | Select Name,Enabled,DefaultInboundAction
```

Both adapters were on the **Public** profile, because with DC01 off Windows
couldn't recognize the domain network, and every profile blocked inbound by
default. So the result wasn't wrong. It's an honest picture of this laptop on
hotel Wi-Fi, and "nothing" is exactly what you want there.

![P14-01 on the Public profile: 4 Info findings, Auth Fail, nothing open](images/day14/08-p14-01-untrusted-network.png)
*P14-01 on the Public profile: 4 Info findings, Auth Fail, nothing open*

### 4.2 P14-02, the corporate-network view

Once DC01 was up, both adapters switched to **DomainAuthenticated**, and the
6:31-6:39 PM scan found 10 Info findings. Port 135 was open, and the endpoint
mapper listed remote RPC services, including the Service Control Manager on
49699, the Task Scheduler (`atsvc`), `\pipe\lsass`, and dynamic RPC ports
49664-49667, 49670 and 49671. The OS guess, "Windows 10 Enterprise / Server
2019" at 59% confidence, was wrong. It's Windows 10 Pro, a good reminder that
uncredentialed OS detection is only a guess.

![P14-02 on the domain network: 10 Info findings and a wrong OS guess (Windows 10 Enterprise / Server 2019)](images/day14/09-p14-02-corporate-network.png)
*P14-02 on the domain network: 10 Info findings and a wrong OS guess (Windows 10 Enterprise / Server 2019)*

My mistake on this scan: the DCE output listed "445/tcp" entries, and I read
them as port 445 being open. The SYN scanner only ever reported 135. Those
entries were services advertising SMB as a transport, learned through port 135,
which says nothing about whether 445 was reachable. An nmap check in the next
section showed it was filtered.

![The SYN scanner only ever found 135/tcp open, which corrected my reading of the DCE output](images/day14/10-p14-02-syn-scanner-135.png)
*The SYN scanner only ever found 135/tcp open, which corrected my reading of the DCE output*

Put side by side, the two scans say something useful. On the corporate network
the workstation exposes the RPC, Service Control Manager and Scheduler
interfaces; off it, nothing. Those are the interfaces PsExec and remote
scheduled tasks rely on, which is how the attacker moved laterally in
Capstone 02.

---

## 5. Getting a Credentialed Scan to Work

### 5.1 A scan account instead of Domain Admin

Handing Nessus the built-in domain Administrator would have been the easy route.
Phase 13 flagged that exact account as over-used (IAM-01), though, so I created a
dedicated account that is local admin on the one workstation and nothing else:

```powershell
# DC01
$pw = Read-Host "svc_nessus password" -AsSecureString
New-ADUser -Name "svc_nessus" -SamAccountName "svc_nessus" -UserPrincipalName "svc_nessus@nikola.local" -Path "OU=Users,OU=SOC-Lab,DC=nikola,DC=local" -AccountPassword $pw -Enabled $true -Description "Nessus credentialed scan account - Phase 14 - local admin on DESKTOP-BN86O9N only"
# DESKTOP-BN86O9N (runas NIKOLA\Administrator)
Add-LocalGroupMember -Group Administrators -Member 'NIKOLA\svc_nessus'
```

The account came out enabled, with an expiring password and no domain group
memberships. The workstation's local Administrators group was now the disabled
local Administrator, Domain Admins, and `svc_nessus`. Nessus got it as a Windows
password credential for domain `NIKOLA`. "Never send in the clear" stayed on,
NTLMv1 stayed off, and "Start the Remote Registry service" was ticked. The
admin-share and Server-service options were left off.

![Workstation domain profile confirmed, then svc_nessus added as a local admin through a runas shell](images/day14/11-svc-nessus-local-admin.png)
*Workstation domain profile confirmed, then svc_nessus added as a local admin through a runas shell*

![The Nessus Windows credential: svc_nessus / NIKOLA, cleartext and NTLMv1 off, Remote Registry start ticked](images/day14/12-nessus-windows-credential.png)
*The Nessus Windows credential: svc_nessus / NIKOLA, cleartext and NTLMv1 off, Remote Registry start ticked*

### 5.2 Run 1: Nessus never even tried to log in

The 7:32-7:40 PM run came back Auth Fail with the same 10 Info findings. What
was missing told the story. Neither plugin 117887 (patch checks worked) nor
21745 (patch checks failed) appeared, so Nessus never got far enough to attempt
a login.

![Run 1: Auth Fail and the same 10 Info findings, with no credential-status plugins at all](images/day14/13-run1-auth-fail.png)
*Run 1: Auth Fail and the same 10 Info findings, with no credential-status plugins at all*

| Check | Result |
|---|---|
| `nmap -Pn -p 135,139,445 192.168.56.114` | 135 open, **139/445 filtered** |
| `Get-Service LanmanServer` | Running, Automatic |
| Firewall group "File and Printer Sharing" | **SMB-In disabled** in Domain, Private and Public |

SMB-In being disabled on a workstation is a secure default, not a weakness.
Turning on the built-in rule would have opened SMB to any address, so I wrote a
narrower one instead: the scanner's IP only, Domain profile only (change
**P14-C01**):

```powershell
New-NetFirewallRule -DisplayName "P14 Nessus Scanner SMB-In (192.168.56.115)" -Direction Inbound -Protocol TCP -LocalPort 445 -RemoteAddress 192.168.56.115 -Profile Domain -Action Allow -Description "Phase 14: credentialed scans from kali-lab Nessus only. Remove after phase."
```

From Kali, nmap now showed 445 open. A negative test proved the rule really was
scanner-only: from DC01, `Test-NetConnection 192.168.56.114 -Port 445` returned
`TcpTestSucceeded False`, even though ping worked.

### 5.3 Run 2: logged in, but blind

Progress at 7:52-8:02 PM, but not enough. Nessus could now log in but still
couldn't run patch checks:

| Plugin | Output |
|---|---|
| Target Credential Status - **Valid Credentials Provided** | Login worked |
| 35705 SMB Registry: Starting the Registry Service failed | "Failed to start the remote registry service." |
| 21745 OS Security Patch Assessment Failed | Could not connect to `\winreg`; KB `SMB/Registry/Enumerated` missing; systemroot share not identified |
| 57608 **SMB Signing not required** | First real finding (Medium, CVSS 5.3) |

`Get-Service RemoteRegistry` showed Stopped and **Disabled**, the Windows 10
default. Nessus can start a stopped service but not a disabled one. The
"systemroot share not identified" line was just a side effect of the registry
failure, since `ADMIN$`, `C$` and `IPC$` were all present. Setting the service
to Manual and leaving it stopped let Nessus start and stop it per scan (change
**P14-C02**): `Set-Service RemoteRegistry -StartupType Manual`.

![Run 2: 18 findings, Valid Credentials Provided, SMB signing flagged, patch assessment failed](images/day14/14-run2-logged-in-blind.png)
*Run 2: 18 findings, Valid Credentials Provided, SMB signing flagged, patch assessment failed*

![Plugin 21745: could not connect to \winreg, so no patch checks ran](images/day14/15-run2-plugin-21745.png)
*Plugin 21745: could not connect to \winreg, so no patch checks ran*

![Plugin 35705: Nessus could not start the disabled Remote Registry service](images/day14/16-run2-plugin-35705.png)
*Plugin 35705: Nessus could not start the disabled Remote Registry service*

### 5.4 Run 3: the full picture

The 8:22-8:35 PM run finally passed authentication. Plugin 117887 reported
patch assessment available, and the OS was identified correctly as Windows 10
Pro build 19045. The count was 5 Critical, 14 High, 2 Medium, 1 Low and about
108 Info. Across three runs of the same scan: blocked, then logged in but blind,
then a full view.

![Run 3: Auth Pass with 5 Critical, 14 High, 2 Medium, 1 Low and about 108 Info](images/day14/17-run3-auth-pass.png)
*Run 3: Auth Pass with 5 Critical, 14 High, 2 Medium, 1 Low and about 108 Info*

---

## 6. What It Found

Run 3's findings above Info, with groups disabled so each plugin shows on its own:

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

![Run 3 filtered to severity above Info, groups disabled](images/day14/18-run3-findings-above-info.png)
*Run 3 filtered to severity above Info, groups disabled*

The Remediations tab boiled all of that down to three actions: the October 2026
.NET Framework updates (43 vulnerabilities), installing KB5126657 (12), and
upgrading the Splunk Universal Forwarder.

![The Remediations tab: three actions covering .NET, KB5126657 and the Splunk forwarder](images/day14/19-run3-remediations.png)
*The Remediations tab: three actions covering .NET, KB5126657 and the Splunk forwarder*

### 6.1 Looking closer at the top items

| Finding | CVSS | VPR | EPSS | Exploit | CISA KEV due | Overdue by (Nov 29) |
|---|---|---|---|---|---|---|
| KB5126657 (plugin 365467) | **9.8** network, no auth | **9.5** (threat seen in last 7 days, Very High intensity) | 0.098 | Yes, High maturity | **2026-10-16** | about 6 weeks |
| KB5082200 (plugin 306450) | 7.8 (local) | 9.2 | **0.77** | Yes, Functional | **2026-05-12, 2026-08-21** | 3-6 months |
| CVE-2013-3900 (plugin 166555) | 8.8 | 7.6 | 0.45 | Yes, High | **2022-07-10** | about 4.5 years |

Ranking by CVSS alone would have misled me here. KB5082200 is only a 7.8, and a
local bug at that, but it sits on CISA's known-exploited list with the highest
exploitation probability on the host (0.77). That puts it ahead of several 9.8s
nobody has been seen exploiting. The scoring systems don't always agree, either.
VPR's notes for that same update say "Threat Sources: No recorded events," while
EPSS puts it at 77%, so no single number is enough on its own.

My favourite oddity is CVE-2013-3900: a 2013 bug, on KEV since 2022, that stays
open on fully patched machines. Microsoft made the fix an opt-in registry
setting instead of shipping it in an update, so patching alone never closes it.

### 6.2 Why the patches were missing

Both cumulative-update findings reported `ntoskrnl.exe` at 10.0.19041.6456. The
registry holds the real build:

```powershell
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' | Select ProductName,DisplayVersion,CurrentBuild,UBR
```

Windows 10 Pro, 22H2, build 19045, UBR 6466. My first guess from the file
version was 6456, which was wrong. Build 19045.6466 is KB5071959, the November
11, 2025 out-of-band update. A year without a cumulative update.

Windows Update itself gave the reason: "Your version of Windows has reached the
end of support," and "Your PC doesn't currently meet the minimum system
requirements to run Windows 11." Taking "nothing available" on faith felt too
easy, so I searched for updates through the Windows Update Agent API without
installing anything. It returned 0 updates with `ResultCode 2` (succeeded),
straight from Windows Update (no WSUS), with
`www.catalog.update.microsoft.com:443` reachable. The zero was real, not an
offline result.

![Windows Update on the workstation: end of support, missing security fixes, and no Windows 11 path](images/day14/20-windows-update-end-of-support.png)
*Windows Update on the workstation: end of support, missing security fixes, and no Windows 11 path*

`Get-HotFix` nearly fooled me. Its install dates in August and September 2026
look recent, but they're when this VM installed updates during the lab build,
not when Microsoft released them. An install date says nothing about how
current a machine is.

That makes the root cause of 12 findings the one Nessus rated **Low**: "Windows
10 22H2 SEoL." The 2026 updates are Extended Security Update releases this
machine can't receive.

---

## 7. Deciding What to Do

On a high-criticality finance workstation, the ranking came out like this:

| Priority | Action | Findings | Why | Decision |
|---|---|---|---|---|
| 1 | Windows cumulative update (KB5126657) | 12 OS (3 Critical, 8 High, 1 Medium) | VPR up to 9.5, EPSS up to 0.77, 3 CISA KEV overdue | **Can't be installed. Risk exception (Section 9)** |
| 2 | .NET Framework Oct 2026 | 5 (1 Critical, 4 High) | High CVSS, but EPSS 0.04 or lower | **Not offered. Risk exception** |
| 2 | CVE-2013-3900 registry fix | 1 High | KEV, EPSS 0.45, low effort | **Fixed (P14-C03)** |
| 3 | Require SMB signing | 1 Medium | NTLM relay risk; belongs at domain level | **Fixed by GPO (P14-C04)** |
| 3 | Splunk UF upgrade to 10.4.2+ | 1 Critical, 1 High | CVSS 9.8, EPSS 0.01; it's my own SIEM agent, so it needs testing | **Fixed (P14-C05)** |
| Strategic | Windows 10 end of support | 1 Low | Root cause of 12 findings | **Recommend Windows 11 migration or paid ESU** |

---

## 8. The Fixes

Nothing got touched until the workstation had a `Phase14-Pre-Remediation`
snapshot.

### 8.1 P14-C03: CVE-2013-3900

Two registry paths, one value. Microsoft's original advisory showed it as a
string, but their later clarification says it must be a **REG_DWORD**:

```powershell
$paths = 'HKLM:\Software\Microsoft\Cryptography\Wintrust\Config','HKLM:\Software\Wow6432Node\Microsoft\Cryptography\Wintrust\Config'
foreach ($p in $paths) { if (!(Test-Path $p)) { New-Item -Path $p -Force | Out-Null }; New-ItemProperty -Path $p -Name EnableCertPaddingCheck -Value 1 -PropertyType DWord -Force | Out-Null }
```

Both paths read back as value 1, type DWord. The accepted side effect: binaries
with non-standard padded signatures now show as unsigned.

### 8.2 P14-C04: SMB signing through Group Policy

Phase 13 taught me to change a setting where it's actually controlled, so a
manual change on the workstation was out. A new GPO went onto the Workstations OU
only, since domain controllers already require signing by default:

```powershell
$gpo = "P14 - Workstation SMB Signing Required"
New-GPO -Name $gpo -Comment "Phase 14: remediates Nessus 57608 SMB Signing not required on DESKTOP-BN86O9N"
Set-GPRegistryValue -Name $gpo -Key "HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" -ValueName RequireSecuritySignature -Type DWord -Value 1
Set-GPRegistryValue -Name $gpo -Key "HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" -ValueName EnableSecuritySignature -Type DWord -Value 1
New-GPLink -Name $gpo -Target "OU=Workstations,OU=SOC-Lab,DC=nikola,DC=local"
```

Both ends checked out:

| Layer | Evidence |
|---|---|
| Source (DC01) | Link Enabled True, Enforced False; both values DWord 1, PolicyState Set |
| Effective (workstation) | `gpresult /r` lists the GPO; `Get-SmbServerConfiguration` shows RequireSecuritySignature **True** |

### 8.3 P14-C05: Splunk Universal Forwarder 10.4.0 to 10.4.6

This agent carries my Phase 9 and Phase 12 tuning, like `current_only` and the
Sysmon settings, so the config went into a backup first:
`C:\SOC-Lab\Phase14\UF-backup-<timestamp>` (inputs, outputs, server and
authentication .conf). The installed version was 10.4.0 (build f798d4d49089).

Splunk's download page defaulted to 10.6.2.5. I went to Previous Releases and
picked 10.4.6 instead, to stay on the same 10.4 line as my Splunk server. Before
installing, PowerShell compared the installer against the vendor's `.sha512`
file, and it matched (`c80ae1b0...`). Then came the in-place upgrade:

```powershell
$msi = 'C:\SOC-Lab\Phase14\splunkforwarder-10.4.6-9074c80013a8-windows-x64.msi'
$p = Start-Process msiexec.exe -ArgumentList "/i `"$msi`" AGREETOLICENSE=Yes /quiet /L*v `"C:\SOC-Lab\Phase14\uf-upgrade-10.4.6.log`"" -Wait -PassThru
```

| Check | Result |
|---|---|
| Exit code | 0 |
| Version | 10.4.6 (build 9074c80013a8) |
| Service | Running, Automatic |
| inputs.conf / outputs.conf / authentication.conf | Identical to backup |
| server.conf | One line **added** by the upgrade (`allowed_unarchive_commands`); nothing removed or changed |

![Splunk's download page defaulted to 10.6.2.5](images/day14/21-uf-download-default-10-6.png)
*Splunk's download page defaulted to 10.6.2.5*

![10.4.6 from Previous Releases, with the SHA-512 file used to verify the installer](images/day14/22-uf-10-4-6-sha512.png)
*10.4.6 from Previous Releases, with the SHA-512 file used to verify the installer*

Still unverified: that events reach Splunk after the upgrade. `splunk-soc`
wasn't running, so that check is on the open-items list.

---

## 9. The Risk Exception

Seventeen findings couldn't be patched, so they got the write-up a real
workplace would expect:

| Field | Entry |
|---|---|
| Asset | DESKTOP-BN86O9N (High criticality) |
| Findings covered | 12 Windows cumulative-update findings (including 3 overdue CISA KEV) + 5 .NET Framework findings |
| Why not fixed | OS at 19045.6466 (Nov 2025); Windows Update offers 0 updates (checked online); the VM doesn't meet Windows 11 requirements |
| Compensating controls | Firewall blocks inbound on untrusted networks (P14-01 found nothing exposed); on the domain network only RPC 135 and dynamic RPC are open (SMB filtered again after rollback); SMB signing required (C04); Sysmon, Wazuh and Splunk endpoint telemetry; least privilege (no named local admin since Phase 13); isolated host-only lab network |
| Residual risk | High. Remote code execution bugs with public exploits remain on the OS |
| Recommended path | Migrate to Windows 11 (a VM with TPM 2.0 and Secure Boot) or buy ESU |
| Owner / review | Me, as lab owner; review before Capstone 03 |

---

## 10. Proving It Worked

Run 4 went out on Nov 30, 8:16-8:30 PM, and authentication passed again:

| Finding | Run 3 | Run 4 | Result |
|---|---|---|---|
| WinVerifyTrust CVE-2013-3900 (High, KEV) | Present | **Gone** | C03 confirmed |
| SMB Signing not required (Medium) | Present | **Gone** | C04 confirmed |
| Splunk UF (Critical + High) | 2 | **Gone** | C05 confirmed |
| Windows CU (12) + .NET (5) | 17 | 17 | Covered by exception, as expected |
| Windows 10 22H2 SEoL (Low) | 1 | 1 | Root cause, as expected |
| **Total above Info** | **22** (5C / 14H / 2M / 1L) | **18** (4C / 12H / 1M / 1L) | **Down 4, exactly as predicted** |

![Run 4: Auth Pass, now 4 Critical and 12 High](images/day14/23-run4-auth-pass.png)
*Run 4: Auth Pass, now 4 Critical and 12 High*

![Run 4 above Info: 18 findings, with CVE-2013-3900, SMB signing and both Splunk items gone](images/day14/24-run4-findings-above-info.png)
*Run 4 above Info: 18 findings, with CVE-2013-3900, SMB signing and both Splunk items gone*

![Remediations down from three actions to two](images/day14/25-run4-remediations.png)
*Remediations down from three actions to two*

The Remediations tab dropped from three actions to two, with Splunk gone. Oddly,
the .NET item's vulnerability count fell from 43 to 25 without any .NET change.
A background plugin update between runs is the likely cause (the same update
behind the "API Disabled" issue in Section 12). It doesn't change any
conclusion, so I left it alone.

---

## 11. Scanning the Domain Controller

DC01 got an uncredentialed scan to finish (P14-04, Nov 30, 8:44-8:59 PM). A
quick nmap beforehand showed 53, 88, 135, 389, 445, 636 and 3268 open and 3389
filtered. Nessus reported 30 findings, all Info, across 12 open ports: DNS,
Kerberos, RPC, LDAP and LDAPS, Global Catalog, SMB, NTP and WinRM. A normal DC
footprint.

![P14-04 against DC01: 30 findings, all Info, Auth Fail by design](images/day14/26-p14-04-dc01-hosts.png)
*P14-04 against DC01: 30 findings, all Info, Auth Fail by design*

![DC01 findings, including LLMNR, LDAP, Kerberos and SMB information disclosure](images/day14/27-p14-04-dc01-findings.png)
*DC01 findings, including LLMNR, LDAP, Kerberos and SMB information disclosure*

| What I saw | What it means |
|---|---|
| No "SMB Signing not required" | DCs require signing by default, which is what C04 brought to the workstation |
| **LLMNR detected** (on the workstation too) | Worth disabling domain-wide by GPO, because it's open to name poisoning and hash capture |
| WinRM reachable | Normal for management, but it should be limited to admin hosts (it was a lateral-movement path in Capstone 02) |
| LDAP, Kerberos, NetBIOS/SMB info disclosure | DCs publish domain information by design, so Info is right |
| OS Security Patch Assessment Not Available | **"No vulnerabilities" here does not mean patched.** The patch level is simply unknown |

A credentialed DC scan would mean giving the scan account DC admin rights, which
cuts against the whole point of Phase 13. That's a design decision for later,
not something to do casually.

### 11.1 What the scan looked like from the SOC's side

This turned out to be the most interesting part of the phase. DC01's Security
log for the scan window held 41 successful logons (4624) and 19 failed ones
(4625) from the scanner's IP (192.168.56.115). Parsing each event's XML for user
name, logon type, authentication package and failure reason gave this:

| Count | Event | TargetUserName | Logon type | Auth | SubStatus |
|---:|---|---|---|---|---|
| 41 | 4624 | `ANONYMOUS LOGON` | 3 (network) | NTLM | - |
| 18 | 4625 | `$` | 3 | NTLM | `0xc0000064` (user name does not exist) |
| 1 | 4625 | `${jndi:ldap://log4shell-smb-...w.nessus.org/nessus}` | 3 | NTLM | `0xc0000064` |

None of the 41 "successful logons" used credentials. All were anonymous null
sessions, Nessus seeing what SMB and RPC reveal without an account. The 18
failures were probes with a junk user name (`$`) that failed as "no such user."
And one failed logon had a Log4Shell (CVE-2021-44228) JNDI string as its user
name, with a callback address under `nessus.org`.

That last one is clever. Nessus plants the string somewhere it expects to be
logged, then waits to see whether any vulnerable Java/Log4j component downstream
processes the log and calls home. The real target isn't the DC, it's the log
pipeline. DC01's Security log, and anything that ingests it, now contains a JNDI
string.

So a single 15-minute **uncredentialed** scan left anonymous logons, user-name
probing, and what any SIEM rule would read as a Log4Shell exploitation attempt
on the domain controller. Without context, that's a textbook escalation. What
closes it is the context: the source is the authorized scanner, the timing
matches the documented scan window, and the callback domain belongs to the
vendor. That's why real teams keep a scanner IP allowlist and a published scan
schedule. The goal is to auto-close these alerts with that evidence, not to
switch the detections off, which ties back to my Phase 9 detection work.

---

## 12. Things That Went Wrong Along the Way

**IAM-11 recorded but never applied** (Section 2.2). A password prompt that
never appeared was the clue. Replication metadata was the proof: that account's
last write predated every other change made the same night.

**Kali's host-only profile on the wrong interface** (Section 2.3). The Phase 1
caveat came true. Binding the profile to `eth1` fixed it permanently.

**Credentialed scan failures** (Section 5). Three problems, in order: SMB
filtered (a scanner-only firewall rule fixed it), Remote Registry disabled (set
to Manual), and my misreading of the DCE output as showing 445 open (corrected
against the SYN scanner results).

**"API Disabled" in the Nessus web UI.** Nessus had updated itself in the
background while Kali was off, and Firefox kept serving an old cached copy of the
interface that the new backend rejected. A hard refresh plus clearing Firefox's
cached files (cookies kept) fixed it without restarting the service.

![The API Disabled notice that a hard refresh and cache clear fixed](images/day14/28-nessus-api-disabled.png)
*The API Disabled notice that a hard refresh and cache clear fixed*

**The "0 updates" result.** An update search that finishes almost instantly is
suspicious, so the result code, the update source, and reachability to
Microsoft's catalog all got checked before I trusted it (Section 6.2).

---

## 13. Change Log and Rollback

| ID | Change | Where | Type | Rollback | Status |
|---|---|---|---|---|---|
| (setup) | `svc_nessus` domain account + local admin on workstation | DC01 / workstation | Scan enabler | Remove from local Administrators; `Disable-ADAccount svc_nessus` | **Rolled back** |
| P14-C01 | Firewall: TCP 445 inbound from 192.168.56.115 only (Domain profile) | Workstation | Scan enabler | `Remove-NetFirewallRule -DisplayName "P14 Nessus Scanner SMB-In (192.168.56.115)"` | **Rolled back** |
| P14-C02 | RemoteRegistry Disabled -> Manual | Workstation | Scan enabler | `Set-Service RemoteRegistry -StartupType Disabled` | **Rolled back** |
| P14-C03 | EnableCertPaddingCheck = 1 (DWORD), both paths | Workstation | Fix | `Remove-ItemProperty` on both paths | **Kept** |
| P14-C04 | GPO "P14 - Workstation SMB Signing Required" | DC01 -> SOC-Lab\Workstations | Fix | `Remove-GPLink` | **Kept** |
| P14-C05 | Splunk UF 10.4.0 -> 10.4.6 | Workstation | Fix | Restore `Phase14-Mid-Remediation` snapshot | **Kept** |
| (pre-flight) | IAM-11 re-applied; `soc.analyst1` password changed | DC01 | Fix (Phase 13 carry-over) | - | **Kept** |

Everything that existed only to let Nessus in came back out once scanning was
done, and each removal was checked:

| Check | Result |
|---|---|
| P14 firewall rules | Count 0 |
| RemoteRegistry | Stopped, Disabled |
| Workstation local Administrators | Administrator, Domain Admins |
| svc_nessus | Enabled False (disabled rather than deleted so its SID still resolves) |
| 445 from Kali | Filtered |
| C03 / C04 / C05 | 1 / True / 10.4.6 |

Snapshots from this phase: `Phase14-Pre-Scan`, `Phase14-Nessus-Installed`,
`Phase14-Pre-Remediation`, `Phase14-Mid-Remediation`,
`Phase14-SMB-Signing-GPO`, `Phase14-Scans-Complete`, and `Phase14-Complete`.

---

## 14. Still Open

Two clocks are running. DC01 needs another rearm before about Dec 8 at 8:34 PM
(4 rearms left), and the Nessus licence expires Dec 29 (2 of 5 hosts used).

On the Splunk side, events from the workstation still need confirming after the
forwarder upgrade. `splunk-soc` itself runs Splunk Enterprise 10.4.0, is probably
affected by the same advisories, and hasn't been scanned, which makes it a good
candidate for a Linux credentialed scan.

A credentialed DC scan is waiting on a decision about DC-admin scan rights. On
the hardening list: disable LLMNR by GPO, restrict WinRM to admin hosts, and add
a scanner allowlist in the SIEM. The Windows 10 exception gets reviewed before
Capstone 03, and DC01 and the workstation go back to 4 GB of RAM at closeout.
Everything carried over from Phase 13, Phase 12, Checkpoint 01 and Capstone 02 is
still open as well.

---

## 15. What I Can Do Now

Planning scans around licence and feed limits is now routine, and so is telling
a scan that found nothing because the host is clean from one that found nothing
because it couldn't see in. Fixing that access path without weakening the target
takes a scoped rule and a negative test, not a wide-open firewall. Findings get
ranked on exploitation evidence and asset value rather than CVSS alone, and
patch level gets verified directly instead of trusted from install dates. Fixes
go in where the setting is actually controlled, with both the source and the
result checked. When something can't be patched, it gets a proper risk
exception. A rescan proves the fix, and temporary access comes back out. And
having seen what my own scanner looks like in the SIEM, I'd recognize it from
the SOC side too.

---

## 16. How I'd Explain It in an Interview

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

## Up Next

**Phase 15 - Threat Intelligence + IOC Enrichment**
