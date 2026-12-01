# Phase 14 Lab Log - Vulnerability Management and Patch Prioritization

**Completed November 30, 2026** (sessions Nov 28, 29, 30)
**Track 4 - Cybersecurity Analyst Operations**

## The Short Version

This phase was my first full vulnerability-management cycle. I installed Nessus
on my Kali VM, scanned my domain-joined Windows 10 workstation
(`DESKTOP-BN86O9N`), worked out why the first scans couldn't see anything, got a
proper credentialed scan running, and ranked what it found. Then I fixed what I
could, wrote a risk exception for what I couldn't, and rescanned to prove the
fixes worked. At the end I also scanned the domain controller from the outside.

The workstation went from 22 findings above Info (5 Critical, 14 High,
2 Medium, 1 Low) down to 18 (4 Critical, 12 High, 1 Medium, 1 Low). The four
that disappeared were exactly the four I targeted. The rest can't be patched,
because Windows 10 is out of support and Windows Update has nothing left to
offer this machine.

Three things surprised me. The same host showed 4, then 10, then 22 real
findings depending on the firewall profile, firewall rules, credentials and
one Windows service. "No vulnerabilities found" twice really meant "the scanner
couldn't see in." The finding that explained most of the problems, Windows 10
end of support, was one Nessus rated only **Low**. And while checking my Phase
13 work before scanning, I found that one of those fixes had been written up as
done but had never actually been applied.

Everything here was authorized scanning of my own VMs. No production systems
were involved.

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

My PC has 16 GB of RAM, which was the real constraint. With DC01 and the
workstation at 4 GB each, only 2.9 GB was left free, not enough for a third VM.
So I put Nessus on the Kali VM I already had instead of building a new one,
raised Kali to 4 GB (the Nessus minimum), and temporarily cut DC01 to 2 GB and
the workstation to 3 GB whenever all three needed to run. That left about
1.8 GB free, which held up fine.

---

## 2. Before Scanning

### 2.1 DC01's licence had expired again

`slmgr /dlv` on DC01 showed `License Status: Notification, 0xC004F009 (grace
time expired)` and the "Windows License is expired" watermark. That's the same
condition that made DC01 shut itself down in Phase 10, so I fixed it first.
`slmgr /rearm` and a restart gave me a fresh 10-day grace period (14,397
minutes, 4 rearms left), good until around Dec 8 at 8:34 PM.

### 2.2 One Phase 13 fix had never been applied

When I logged on as `soc.analyst1`, I expected Windows to ask for a password
change, because Phase 13 removed that account's non-expiring password and the
expiry date had already passed. It didn't ask. So before scanning anything, I
re-checked every Phase 13 fix against the live state.

| Phase 13 fix | What I found | Still in place? |
|---|---|---|
| Domain policy (min length 12, lockout 5, max age 42 days) | 12 / 5 / 42.00:00:00 | Yes |
| `svc_legacy` PNE False, pre-auth required | False / False | Yes |
| `svc_web` PNE False | False | Yes |
| `test.employee1` disabled | Enabled False | Yes |
| `Nikola` removed from local Administrators | Not a member | Yes |
| **IAM-11: `soc.analyst1` PNE False** | **PasswordNeverExpires True** | **No** |

The question was whether the change had been reverted or had simply never
landed. Replication metadata answers that, because it records when each
attribute was last written:

```powershell
'svc_legacy','svc_web','test.employee1','soc.analyst1' | % { $u=$_; Get-ADReplicationAttributeMetadata -Object (Get-ADUser $u).DistinguishedName -Server DC01 -Properties userAccountControl | Select @{n='Account';e={$u}},LastOriginatingChangeTime,Version }
```

| Account | `userAccountControl` last changed | Version |
|---|---|---|
| svc_legacy | 10/7/2026 10:34:33 PM | 6 |
| svc_web | 10/7/2026 10:32:45 PM | 4 |
| test.employee1 | 10/7/2026 10:35:21 PM | 5 |
| **soc.analyst1** | **9/29/2026 4:48:44 PM** (when the account was created) | **4** |

Every account I changed that night in Phase 13 shows an Oct 7 write except
`soc.analyst1`, which was never touched after it was created. A snapshot
rollback would have undone the others too, so that's ruled out. IAM-11 was
written up in the Day 13 log, but the change never actually happened.

I re-applied it with `Set-ADUser soc.analyst1 -PasswordNeverExpires $false`.
The computed expiry came back as 11/10/2026, already in the past, so the
account showed `PasswordExpired True`. Then I changed the password from the
workstation (Ctrl-Alt-Del, Change a password, 12+ characters) and confirmed it
four ways. Windows said "Your password has been changed." DC01 logged a 4723
Audit Success at 9:10:27 PM. AD showed `PasswordLastSet` 11/28/2026 9:10:27 PM,
`PasswordExpired False`, and a new expiry of 1/9/2027. And
`net user soc.analyst1 /domain` read the same values straight from the DC.

One small lesson: my first check ran a few minutes before the change finished
and still showed the old values. Validate after the event, not during it. I've
added an erratum to the Day 13 log pointing back here.

### 2.3 Kali's host-only adapter had no IP

`ip a` showed `eth1` up but with no IPv4 address. `nmcli connection show`
explained it:

| Profile | Device |
|---|---|
| Wired connection 1 | **eth0** (should be eth1) |
| eth0-nat | **--** (inactive) |

This is exactly what my Phase 1 notes warned about. A generic profile that
isn't tied to an interface can drift onto the wrong one. This time I fixed it
for good by pinning the profile to `eth1`:

```bash
sudo nmcli connection modify "Wired connection 1" connection.interface-name eth1
sudo nmcli connection up "eth0-nat"
sudo nmcli connection up "Wired connection 1"
```

That gave eth0 10.0.2.15 and eth1 192.168.56.115, and the binding survived the
reboot I did to raise Kali's RAM. I took a `Phase14-Pre-Scan` snapshot of DC01
and the workstation before going further.

---

## 3. Setting Up Nessus

I installed Nessus Essentials 10.12.7 (#88) from the vendor `.deb` with
`sudo apt install ./Nessus-*.deb` and confirmed `nessusd` was enabled and
running. The free tier has some limits that shaped how I worked:

| Item | Value |
|---|---|
| Licence | Expires **Dec 29, 2026** |
| Licensed hosts | **5 IPs** (older guides and the roadmap PDF say 16) |
| Plugin set | **On a 30-day delay** (feed 202610302110) |
| Policy template | 202610211409 |
| Exports | **Not available** (CSV and PDF are blocked) |

Because of the 5-IP cap, I always targeted single IPs and never the whole /24.
Because exports are blocked, I captured findings with filters and screenshots.
The 30-day plugin delay matters most: anything disclosed in the last month is
invisible to this scanner. A real team would cover that gap with another source,
like an EDR inventory or the CISA KEV feed. I snapshotted Kali as
`Phase14-Nessus-Installed`.

---

## 4. The First Two Scans Saw Almost Nothing

### 4.1 P14-01, the untrusted-network view

My first scan (Nov 29, 5:50-5:59 PM) came back with 4 Info findings, no open TCP
ports, and no OS identified. On the workstation I checked why:

```powershell
Get-NetConnectionProfile | Select InterfaceAlias,NetworkCategory
Get-NetFirewallProfile | Select Name,Enabled,DefaultInboundAction
```

Both adapters were on the **Public** profile, because DC01 was off and Windows
couldn't recognize the domain network. Every profile was set to block inbound by
default. So the result wasn't wrong. It's a fair picture of how this laptop
looks on hotel Wi-Fi, which is exactly what you want: nothing.

### 4.2 P14-02, the corporate-network view

I started DC01, both adapters switched to **DomainAuthenticated**, and I scanned
again (6:31-6:39 PM). This time I got 10 Info findings. Port 135 was open, and
the endpoint mapper listed remote RPC services, including the Service Control
Manager on 49699, the Task Scheduler (`atsvc`), `\pipe\lsass`, and dynamic RPC
ports 49664-49667, 49670 and 49671. The OS guess was "Windows 10 Enterprise /
Server 2019" with 59% confidence, which is wrong. It's Windows 10 Pro, and
that's a good reminder that uncredentialed OS detection is only a guess.

I made one mistake here. I read the "445/tcp" entries in the DCE output as
meaning port 445 was open. It wasn't. The SYN scanner only reported 135. Those
entries were services advertising SMB as a transport, learned through port 135,
which doesn't mean 445 was reachable. An nmap check in the next section showed
445 was filtered.

What I took from this pair of scans: the same workstation exposes the RPC,
Service Control Manager and Scheduler interfaces on the corporate network but
not off it. Those are the interfaces PsExec and remote scheduled tasks rely on,
which is how the attacker moved laterally in Capstone 02.

---

## 5. Getting a Credentialed Scan to Work

### 5.1 A scan account instead of Domain Admin

The easy route would have been to give Nessus the built-in domain
Administrator. But Phase 13 flagged exactly that account as over-used (IAM-01),
so I created a dedicated account that is only a local admin on the one
workstation:

```powershell
# DC01
$pw = Read-Host "svc_nessus password" -AsSecureString
New-ADUser -Name "svc_nessus" -SamAccountName "svc_nessus" -UserPrincipalName "svc_nessus@nikola.local" -Path "OU=Users,OU=SOC-Lab,DC=nikola,DC=local" -AccountPassword $pw -Enabled $true -Description "Nessus credentialed scan account - Phase 14 - local admin on DESKTOP-BN86O9N only"
# DESKTOP-BN86O9N (runas NIKOLA\Administrator)
Add-LocalGroupMember -Group Administrators -Member 'NIKOLA\svc_nessus'
```

I confirmed it was enabled, had an expiring password, and was in no domain
groups. The workstation's local Administrators group was now the disabled
local Administrator, Domain Admins, and `svc_nessus`. In Nessus I added it as a
Windows password credential for domain `NIKOLA`. I kept "never send in the
clear" on and NTLMv1 off, ticked "Start the Remote Registry service," and left
the admin-share and Server-service options off.

### 5.2 Run 1: Nessus never even tried to log in

The first credentialed run (7:32-7:40 PM) showed Auth Fail and the same
10 Info findings. The telling part was what was missing. Neither plugin 117887
(patch checks worked) nor 21745 (patch checks failed) appeared, so Nessus
never got far enough to attempt a login.

| Check | Result |
|---|---|
| `nmap -Pn -p 135,139,445 192.168.56.114` | 135 open, **139/445 filtered** |
| `Get-Service LanmanServer` | Running, Automatic |
| Firewall group "File and Printer Sharing" | **SMB-In disabled** in Domain, Private and Public |

SMB-In being disabled on a workstation is a secure default, not a weakness, so I
didn't want to simply turn on the built-in rule, which allows any address.
Instead I allowed SMB from the scanner's IP only, on the Domain profile only
(change **P14-C01**):

```powershell
New-NetFirewallRule -DisplayName "P14 Nessus Scanner SMB-In (192.168.56.115)" -Direction Inbound -Protocol TCP -LocalPort 445 -RemoteAddress 192.168.56.115 -Profile Domain -Action Allow -Description "Phase 14: credentialed scans from kali-lab Nessus only. Remove after phase."
```

nmap from Kali then showed 445 open. To prove the rule really was scanner-only,
I ran a negative test from DC01: `Test-NetConnection 192.168.56.114 -Port 445`
came back `TcpTestSucceeded False`, even though ping worked.

### 5.3 Run 2: logged in, but blind

The second run (7:52-8:02 PM) got 18 findings and showed Nessus was now logging
in, but it still couldn't do patch checks:

| Plugin | Output |
|---|---|
| Target Credential Status - **Valid Credentials Provided** | Login worked |
| 35705 SMB Registry: Starting the Registry Service failed | "Failed to start the remote registry service." |
| 21745 OS Security Patch Assessment Failed | Could not connect to `\winreg`; KB `SMB/Registry/Enumerated` missing; systemroot share not identified |
| 57608 **SMB Signing not required** | First real finding (Medium, CVSS 5.3) |

`Get-Service RemoteRegistry` showed Stopped and **Disabled**, which is the
Windows 10 default. Nessus can start a stopped service but not a disabled one.
The "systemroot share not identified" line was just a knock-on effect of the
registry failure, since `ADMIN$`, `C$` and `IPC$` were all present. So I set
the service to Manual and left it stopped, so Nessus could start and stop it
per scan (change **P14-C02**): `Set-Service RemoteRegistry -StartupType Manual`.

### 5.4 Run 3: the full picture

The third run (8:22-8:35 PM) passed authentication, plugin 117887 reported
patch assessment available, and the OS was finally identified correctly as
Windows 10 Pro build 19045. The result was 5 Critical, 14 High, 2 Medium, 1 Low
and about 108 Info. Across the three runs the story is simple: blocked, then
logged in but blind, then a full view.

---

## 6. What It Found

These are the run 3 findings above Info, with groups disabled so each plugin
shows on its own:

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

Nessus's Remediations tab boiled this down to three actions: the October 2026
.NET Framework updates (43 vulnerabilities), installing KB5126657 (12), and
upgrading the Splunk Universal Forwarder.

### 6.1 Looking closer at the top items

| Finding | CVSS | VPR | EPSS | Exploit | CISA KEV due | Overdue by (Nov 29) |
|---|---|---|---|---|---|---|
| KB5126657 (plugin 365467) | **9.8** network, no auth | **9.5** (threat seen in last 7 days, Very High intensity) | 0.098 | Yes, High maturity | **2026-10-16** | about 6 weeks |
| KB5082200 (plugin 306450) | 7.8 (local) | 9.2 | **0.77** | Yes, Functional | **2026-05-12, 2026-08-21** | 3-6 months |
| CVE-2013-3900 (plugin 166555) | 8.8 | 7.6 | 0.45 | Yes, High | **2022-07-10** | about 4.5 years |

This is where ranking by CVSS alone would have misled me. KB5082200 is only a
7.8, and a local bug at that, but it's on CISA's known-exploited list and has
the highest exploitation probability on the host (0.77). That puts it ahead of
several 9.8s nobody has been seen exploiting. The scores also disagree with each
other. VPR's notes for that same update say "Threat Sources: No recorded
events," while EPSS rates it 77%, so no single number is enough on its own.
CVE-2013-3900 is my favourite oddity: a 2013 bug that's been on KEV since 2022
and stays open on fully patched machines, because Microsoft made the fix an
opt-in registry setting rather than part of any update.

### 6.2 Why the patches were missing

Both cumulative-update findings reported `ntoskrnl.exe` at 10.0.19041.6456, so I
checked the real build on the host:

```powershell
Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' | Select ProductName,DisplayVersion,CurrentBuild,UBR
```

It came back Windows 10 Pro, 22H2, build 19045, UBR 6466. Build 19045.6466 is
KB5071959, the November 11, 2025 out-of-band update. (I first guessed 6456 from
the file version, which was wrong. The registry is what counts.) This machine
hasn't had a cumulative update in a year.

Windows Update itself told me why: "Your version of Windows has reached the end
of support," and "Your PC doesn't currently meet the minimum system requirements
to run Windows 11." I didn't want to take "nothing available" on faith, so I
searched for updates through the Windows Update Agent API without installing
anything. It returned 0 updates with `ResultCode 2` (succeeded), using Windows
Update directly (no WSUS), and `www.catalog.update.microsoft.com:443` was
reachable. So the zero was real, not an offline result.

One trap I nearly fell into: `Get-HotFix` showed install dates in August and
September 2026, which looks recent. Those are the dates this VM installed
updates while I was building the lab, not when Microsoft released them. An
install date tells you nothing about how current a machine is.

So the root cause of 12 of the findings is the one Nessus rated **Low**:
"Windows 10 22H2 SEoL." The 2026 updates are Extended Security Update releases
this machine can't receive.

---

## 7. Deciding What to Do

This is a high-criticality finance workstation, so here's how I ranked things:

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

I took a `Phase14-Pre-Remediation` snapshot of the workstation before touching
anything.

### 8.1 P14-C03: CVE-2013-3900

The fix is a registry value in two places. The original Microsoft advisory
showed it as a string, but their later clarification says it must be a
**REG_DWORD**, so I set it that way:

```powershell
$paths = 'HKLM:\Software\Microsoft\Cryptography\Wintrust\Config','HKLM:\Software\Wow6432Node\Microsoft\Cryptography\Wintrust\Config'
foreach ($p in $paths) { if (!(Test-Path $p)) { New-Item -Path $p -Force | Out-Null }; New-ItemProperty -Path $p -Name EnableCertPaddingCheck -Value 1 -PropertyType DWord -Force | Out-Null }
```

Both paths read back as value 1, type DWord. The side effect I accepted is that
binaries with non-standard padded signatures will now show as unsigned.

### 8.2 P14-C04: SMB signing through Group Policy

Phase 13 taught me to change a setting where it's actually controlled, so I
didn't flip this on the workstation by hand. I made a GPO and linked it only to
the Workstations OU, since domain controllers already require signing by
default:

```powershell
$gpo = "P14 - Workstation SMB Signing Required"
New-GPO -Name $gpo -Comment "Phase 14: remediates Nessus 57608 SMB Signing not required on DESKTOP-BN86O9N"
Set-GPRegistryValue -Name $gpo -Key "HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" -ValueName RequireSecuritySignature -Type DWord -Value 1
Set-GPRegistryValue -Name $gpo -Key "HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" -ValueName EnableSecuritySignature -Type DWord -Value 1
New-GPLink -Name $gpo -Target "OU=Workstations,OU=SOC-Lab,DC=nikola,DC=local"
```

I checked both ends:

| Layer | Evidence |
|---|---|
| Source (DC01) | Link Enabled True, Enforced False; both values DWord 1, PolicyState Set |
| Effective (workstation) | `gpresult /r` lists the GPO; `Get-SmbServerConfiguration` shows RequireSecuritySignature **True** |

### 8.3 P14-C05: Splunk Universal Forwarder 10.4.0 to 10.4.6

The workstation was running forwarder 10.4.0 (build f798d4d49089). This is the
agent carrying my Phase 9 and Phase 12 tuning, like `current_only` and the
Sysmon settings, so I backed up the config first to
`C:\SOC-Lab\Phase14\UF-backup-<timestamp>` (inputs, outputs, server and
authentication .conf).

Splunk's download page defaulted to 10.6.2.5, but I picked 10.4.6 from Previous
Releases to stay on the same 10.4 line as my Splunk server. Before installing,
I compared the installer against the vendor's `.sha512` file in PowerShell, and
it matched (`c80ae1b0...`). Then I upgraded in place:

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

What I haven't checked yet is that events still reach Splunk after the upgrade,
because `splunk-soc` wasn't running. That's on the open-items list.

---

## 9. The Risk Exception

I couldn't patch 17 of the findings, so I wrote them up the way I would at work:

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

I ran the credentialed scan once more on Nov 30 (8:16-8:30 PM, run 4,
authentication passed):

| Finding | Run 3 | Run 4 | Result |
|---|---|---|---|
| WinVerifyTrust CVE-2013-3900 (High, KEV) | Present | **Gone** | C03 confirmed |
| SMB Signing not required (Medium) | Present | **Gone** | C04 confirmed |
| Splunk UF (Critical + High) | 2 | **Gone** | C05 confirmed |
| Windows CU (12) + .NET (5) | 17 | 17 | Covered by exception, as expected |
| Windows 10 22H2 SEoL (Low) | 1 | 1 | Root cause, as expected |
| **Total above Info** | **22** (5C / 14H / 2M / 1L) | **18** (4C / 12H / 1M / 1L) | **Down 4, exactly as predicted** |

The Remediations tab went from three actions to two, with Splunk gone. One thing
I noticed but didn't chase: the .NET item's vulnerability count dropped from 43
to 25 even though I hadn't touched .NET. Most likely Nessus updated its plugins
in the background between runs (the same update that caused the "API Disabled"
issue in Section 12). It doesn't change any conclusion.

---

## 11. Scanning the Domain Controller

As a last step I ran an uncredentialed scan of DC01 (P14-04, Nov 30,
8:44-8:59 PM). A quick nmap first showed 53, 88, 135, 389, 445, 636 and 3268
open and 3389 filtered. Nessus found 30 findings, all Info, and 12 open ports.
That's a normal DC footprint: DNS, Kerberos, RPC, LDAP and LDAPS, Global
Catalog, SMB, NTP and WinRM.

| What I saw | What it means |
|---|---|
| No "SMB Signing not required" | DCs require signing by default, which is what C04 brought to the workstation |
| **LLMNR detected** (on the workstation too) | Worth disabling domain-wide by GPO, because it's open to name poisoning and hash capture |
| WinRM reachable | Normal for management, but it should be limited to admin hosts (it was a lateral-movement path in Capstone 02) |
| LDAP, Kerberos, NetBIOS/SMB info disclosure | DCs publish domain information by design, so Info is right |
| OS Security Patch Assessment Not Available | **"No vulnerabilities" here does not mean patched.** The patch level is simply unknown |

A credentialed DC scan would mean giving the scan account DC admin rights, which
goes against the Phase 13 least-privilege work. I've left it as a design
decision for later rather than doing it casually.

### 11.1 What the scan looked like from the SOC's side

This was the most interesting part of the phase for me. I went into DC01's
Security log for the scan window and pulled every event that referenced the
scanner's IP (192.168.56.115). There were 41 successful logons (4624) and 19
failed ones (4625). Breaking them down by user name, logon type, authentication
package and failure reason, parsed from each event's XML:

| Count | Event | TargetUserName | Logon type | Auth | SubStatus |
|---:|---|---|---|---|---|
| 41 | 4624 | `ANONYMOUS LOGON` | 3 (network) | NTLM | - |
| 18 | 4625 | `$` | 3 | NTLM | `0xc0000064` (user name does not exist) |
| 1 | 4625 | `${jndi:ldap://log4shell-smb-...w.nessus.org/nessus}` | 3 | NTLM | `0xc0000064` |

The 41 "successful logons" were all anonymous null sessions, which is Nessus
enumerating what SMB and RPC reveal without an account, not anyone using
credentials. The 18 failures were probes with a junk user name (`$`) that failed
as "no such user." And one failed logon had a Log4Shell (CVE-2021-44228) JNDI
string as its user name, with a callback address under `nessus.org`. Nessus puts
that string somewhere it expects to be logged, then waits to see if any
vulnerable Java/Log4j component downstream processes the log and calls home.
So the real target of that check isn't the DC, it's the log pipeline. DC01's
Security log, and anything that ingests it, now contains a JNDI string.

So one 15-minute **uncredentialed** scan left anonymous logons, user-name
probing and what any SIEM rule would read as a Log4Shell exploitation attempt on
the domain controller. Without context, that's a textbook escalation. What
closes it is the context: the source is the authorized scanner, the timing
matches the documented scan window, and the callback domain belongs to the
vendor. That's why real teams keep a scanner IP allowlist and a published scan
schedule. The goal is to auto-close these alerts with that evidence, not to
switch the detections off (which ties back to my Phase 9 detection work).

---

## 12. Things That Went Wrong Along the Way

**IAM-11 recorded but never applied** (Section 2.2). Found because a password
prompt I expected never appeared, and proven with replication metadata by
comparing that account's last write with the others changed the same night.

**Kali's host-only profile on the wrong interface** (Section 2.3). The Phase 1
caveat came true. It's fixed permanently by binding the profile to `eth1`.

**Credentialed scan failures** (Section 5). SMB was filtered, so I added a
scanner-only rule. Remote Registry was disabled, so I set it to Manual. And I
misread the DCE output as showing 445 open, which I corrected against the SYN
scanner results.

**"API Disabled" in the Nessus web UI.** Nessus updated itself in the background
while Kali was off, and Firefox kept serving an old cached copy of the interface
that the new backend rejected. A hard refresh and clearing Firefox's cached
files (keeping cookies) fixed it with no service restart.

**The "0 updates" result.** The Windows Update search came back almost
instantly, which made me suspicious. I checked the result code, the update
source and that Microsoft's catalog was reachable before I trusted it
(Section 6.2).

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

Once scanning was done, I removed everything that only existed to let Nessus
in, then checked it was really gone:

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

DC01's licence needs another rearm before about Dec 8 at 8:34 PM (4 rearms
left), and the Nessus licence runs out Dec 29 (2 of 5 hosts used). I still need
to confirm that workstation events reach Splunk after the forwarder upgrade.
`splunk-soc` itself runs Splunk Enterprise 10.4.0 and is probably affected by
the same Splunk advisories. It wasn't scanned, so it's a candidate for a Linux
credentialed scan. A credentialed DC scan is waiting on a decision about
DC-admin scan rights. I'd also recommend disabling LLMNR by GPO, restricting
WinRM, and adding a scanner allowlist in the SIEM. The Windows 10 exception gets
reviewed before Capstone 03, and DC01 and the workstation go back to 4 GB of RAM
at closeout. Everything carried over from Phase 13, Phase 12, Checkpoint 01 and
Capstone 02 is still open as well.

---

## 15. What I Can Do Now

I can deploy a scanner and plan scans around licence and feed limits. I can
tell a scan that found nothing because the host is clean from one that found
nothing because it couldn't see in, and fix the access path without weakening
the target. I rank findings on exploitation evidence and asset value rather than
CVSS alone, and I verify patch level and update availability directly instead of
trusting install dates. I fix things where they're actually controlled and check
both the source and the result. When something can't be patched, I write a
proper risk exception. I prove the fix with a rescan and roll back any temporary
access. And I now know what my own scanner looks like in the SIEM, which matters
just as much on the SOC side.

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
