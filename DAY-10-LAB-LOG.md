# Phase 10 Detailed Lab Log - Active Directory Environment and Splunk Visibility

## Status

**Completed - September 30, 2026**

**Track 3 - Endpoint and Identity Investigation**

## Completion Summary

Phase 10 gave the roadmap its identity foundation. The lab now has a Windows Server 2022 domain controller with private lab DNS, realistic organizational units, users, and security groups. The existing Windows 10 victim endpoint is joined to the domain, domain authentication is validated, and DC01's Windows event logs flow into Splunk for centralized identity investigation.

The build turned up far more real troubleshooting than expected: a domain join that could not find its controller, an expired evaluation license, a virtual network adapter that stopped reaching its gateway, a hidden file extension, a stale DHCP-assigned IP, host memory exhaustion, a time zone that was wrong on both machines, and a missing audit policy setting. Each is written up in Section 12.

### Final Deliverables

| Requirement | Result |
|---|---|
| Domain controller | Windows Server 2022 host `DC01` |
| Lab domain | `nikola.local` |
| Domain services | Active Directory Domain Services and DNS |
| AD organization | `SOC-Lab`, `Users`, and `Workstations` OUs |
| Lab identities | Three domain users and three security groups |
| Domain endpoint | Windows 10 victim (`DESKTOP-BN86O9N`) joined to `nikola.local` |
| Authentication validation | Successful login as `NIKOLA\soc.analyst1` |
| Centralized logging | DC01 event logs forwarded into Splunk |
| Identity events reviewed | 4771, 4776, 4728, 4624, 4634, 4672, 4625 |
| Analyst documentation | Two SOC-style mini-tickets |

---

# 1. Objective

The goal was to move from standalone endpoint monitoring into an enterprise-style identity environment.

```text
Build domain services
  -> Create realistic identities
  -> Join a managed endpoint
  -> Centralize domain controller logs
  -> Generate controlled identity events
  -> Investigate the evidence in Splunk
  -> Write defensible analyst conclusions
```

The core question for this phase was:

```text
Can I build the identity infrastructure, confirm where authentication evidence
lives, and investigate that evidence without overclaiming what happened?
```

---

# 2. Lab Architecture

Only the systems the Active Directory build needed were powered on at any one time. Elastic, Wazuh, and Kali stayed off throughout. After host memory pressure caused a genuine VM crash (Section 12), DC01, the Windows 10 client, and splunk-soc were deliberately sequenced instead of run together for most of the build.

| System | Role | Lab address (at time of use) |
|---|---|---|
| `DC01` | Windows Server 2022 domain controller and DNS | `192.168.56.10` (static) |
| `DESKTOP-BN86O9N` | Windows 10 domain-joined victim endpoint | `192.168.56.114` (DHCP, host-only) |
| `splunk-soc` | Splunk Enterprise server and forwarder receiver | `192.168.56.117` (DHCP, host-only) |

The host is an AMD Ryzen 7 5800X with 16 GB of RAM, and DC01 was allocated 4096 MB of RAM and 2 vCPUs.

![VirtualBox Manager](images/day-10/01-virtualbox-dc01-config.png)
*VirtualBox Manager: DC01 (4096 MB, 2 processors, host-only plus NAT adapters) running beside the Windows 10 victim, with every other lab VM powered off.*

The VirtualBox design gave each VM a host-only adapter for isolated lab traffic and a NAT adapter for the moments internet access was needed. The domain controller got a static address. The client and the Splunk server stayed on DHCP, and those addresses turned out to **change between sessions** (Section 12). DC01 acted as the DNS server for the domain-joined Windows client.

---

# 3. Windows Server and Domain Controller Deployment

## Server Preparation

A Windows Server 2022 VM (Desktop Experience edition) came first, and the server was renamed to `DC01` before any roles went on.

![Windows Server 2022 setup on DC01, install-type screen.](images/day-10/02-server-setup.png)
*Windows Server 2022 setup on DC01, install-type screen.*

![Renaming the server to DC01 before adding any roles (still in WORKGROUP at this ](images/day-10/03-rename-dc01.png)
*Renaming the server to `DC01` before adding any roles (still in WORKGROUP at this point).*

![Server Manager after the restart, showing the computer name DC01.](images/day-10/04-server-manager-dc01.png)
*Server Manager after the restart, showing the computer name `DC01`.*

The two network adapters, host-only (`Ethernet 2`) and NAT (`Ethernet`), were told apart by comparing their DHCP-assigned ranges against `ipconfig /all`. The host-only interface then got the static address `192.168.56.10`, subnet `255.255.255.0`, with DNS pointed at `127.0.0.1`.

![ipconfig /all on DC01](images/day-10/05-dc01-ipconfig.png)
*`ipconfig /all` on DC01: NAT adapter `Ethernet` on 10.0.2.15 by DHCP, host-only `Ethernet 2` static at 192.168.56.10, DNS 127.0.0.1, primary DNS suffix `nikola.local`.*

## Active Directory Domain Services

Active Directory Domain Services went on next, DC01 was promoted to a domain controller, and the private lab domain was created:

```text
nikola.local
```

![Add Roles and Features](images/day-10/06-adds-install-succeeded.png)
*Add Roles and Features: AD DS installation succeeded on DC01, with the "Promote this server to a domain controller" link waiting.*

DNS was installed alongside the domain controller because domain clients depend on AD-integrated DNS to locate domain services.

## Validation

```powershell
hostname
whoami
Get-ADDomain
```

`hostname` returned `DC01`, `whoami` returned `nikola\administrator`, and `Get-ADDomain` returned `DNSRoot: nikola.local` and `NetBIOSName: NIKOLA`.

---

# 4. Active Directory Organization and Identity Objects

## Organizational Units

```text
nikola.local
└── SOC-Lab
    ├── Users
    └── Workstations
```

![Active Directory Users and Computers](images/day-10/07-ou-structure.png)
*Active Directory Users and Computers: `nikola.local` with the `SOC-Lab` OU and its `Users` and `Workstations` children.*

## Domain Users

| User | Intended role |
|---|---|
| `soc.analyst1` | SOC analyst account used for domain-login validation |
| `helpdesk.user1` | Help desk identity used for group-membership testing |
| `test.employee1` | Standard employee identity used for failed-login testing |

![The three domain users in SOC-Lab\Users.](images/day-10/08-users-created.png)
*The three domain users in `SOC-Lab\Users`.*

## Security Groups

| Group | Initial membership |
|---|---|
| `SOC Analysts` | `soc.analyst1` |
| `Helpdesk` | `helpdesk.user1` |
| `IT Admins` | Empty. The membership change was generated later as deliberate, logged evidence for Mini-Ticket 02. |

![The three security groups (Helpdesk, IT Admins, SOC Analysts) alongside the user](images/day-10/09-groups-created.png)
*The three security groups (`Helpdesk`, `IT Admins`, `SOC Analysts`) alongside the users.*

![Helpdesk group membership.](images/day-10/10-helpdesk-members.png)
*`Helpdesk` group membership.*

![SOC Analysts group membership.](images/day-10/11-soc-analysts-members.png)
*`SOC Analysts` group membership.*

---

# 5. Windows 10 Domain Join and Authentication Validation

The Windows 10 host-only adapter's DNS was pointed at `192.168.56.10` and checked with `ping` and `nslookup nikola.local`. One direct server query was needed before the lookup behaved, and Section 12 covers the adapter-priority problem behind that. The endpoint was then joined to `nikola.local`.

![Windows 10 ipconfig /all](images/day-10/12-win10-ipconfig.png)
*Windows 10 `ipconfig /all`: NAT adapter on 10.0.2.15 and host-only adapter on 192.168.56.114.*

![Computer Name/Domain Changes on the Windows 10 victim with the domain set to nik](images/day-10/13-join-dialog.png)
*Computer Name/Domain Changes on the Windows 10 victim with the domain set to `nikola.local`.*

!["Welcome to the nikola.local domain."](images/day-10/14-join-welcome.png)
*"Welcome to the nikola.local domain."*

![Windows 10 sign-in screen offering "Sign in to](images/day-10/15-sign-in-nikola.png)
*Windows 10 sign-in screen offering "Sign in to: NIKOLA" after the join.*

Domain authentication was validated as `NIKOLA\soc.analyst1` with `whoami`.

![Start menu account card for soc.analyst1@nikola.local.](images/day-10/16-account-card.png)
*Start menu account card for `soc.analyst1@nikola.local`.*

![whoami returning nikola\soc.analyst1.](images/day-10/17-whoami.png)
*`whoami` returning `nikola\soc.analyst1`.*

The resulting computer object landed in the default `Computers` container, so it was moved into `SOC-Lab\Workstations`.

![Moving the computer object from Computers into SOC-Lab\Workstations.](images/day-10/18-move-computer-object.png)
*Moving the computer object from `Computers` into `SOC-Lab\Workstations`.*

---

# 6. Splunk Universal Forwarder on DC01

DC01's NAT adapter was not working when the forwarder needed installing (Section 12), so the installer travelled over the `\\192.168.56.10\c$` share from the Windows 10 VM instead. The first attempt at the share failed, and the cause was simple: DC01 had been left powered off.

![First attempt at the share](images/day-10/19-share-error.png)
*First attempt at the share: "Windows cannot access \\192.168.56.10\c$". DC01 was powered off.*

With DC01 running, port 445 answered from the Windows 10 VM, and the installer copied across.

![With DC01 running, Test-NetConnection to 192.168.56.10 on port 445 succeeds from](images/day-10/20-smb-port-445.png)
*With DC01 running, `Test-NetConnection` to 192.168.56.10 on port 445 succeeds from the Windows 10 VM.*

![The share open on Windows 10, with the Splunk installer copied into Administrato](images/day-10/21-installer-copied.png)
*The share open on Windows 10, with the Splunk installer copied into `Administrator\Downloads` on DC01.*

![The installer in DC01's Downloads folder.](images/day-10/22-installer-on-dc01.png)
*The installer in DC01's Downloads folder.*

The Receiving Indexer was set during setup and corrected after install, once it became clear that splunk-soc's address had changed (Section 12).

![Universal Forwarder setup, license and default options screen.](images/day-10/23-uf-setup-options.png)
*Universal Forwarder setup, license and default options screen.*

![The Receiving Indexer screen of the installer.](images/day-10/24-uf-receiving-indexer.png)
*The Receiving Indexer screen of the installer.*

An `inputs.conf` enabled five Windows event log sources: Security, System, Application, Directory Service, and DNS Server.

Validated in Splunk:

```spl
index=* host=DC01 | stats count by sourcetype
```

| sourcetype | count |
|---|---|
| WinEventLog:Security | 8,778 |
| WinEventLog:System | 2,372 |
| WinEventLog:Application | 570 |
| WinEventLog:Directory Service | 138 |
| WinEventLog:DNS Server | 57 |

![index=* host=DC01 | stats count by sourcetype](images/day-10/25-sourcetype-counts.png)
*`index=* host=DC01 | stats count by sourcetype`: 11,915 events across the five sourcetypes.*

---

# 7. SPL Searches Used

```spl
index=* host=DC01
```
```spl
index=* host=DC01 (EventCode=4771 OR EventCode=4776)
```
```spl
index=* host=DC01 EventCode=4771
```
```spl
index=* host=DC01 (EventCode=4771 OR EventCode=4728)
```
```spl
index=* host=DC01 | sort -_time | head 20
```

Early on, the combined 4771/4776 search returned six events, every one of them a 4776. The expanded event was a successful credential validation (`Error Code: 0x0`) for `administrator` from `DESKTOP-BN86O9N`, so no failed-authentication evidence existed yet.

![(EventCode=4771 OR EventCode=4776) returned 6 events, all of them 4776.](images/day-10/26-spl-4771-4776.png)
*`(EventCode=4771 OR EventCode=4776)` returned 6 events, all of them 4776.*

![Expanded 4776](images/day-10/27-4776-expanded.png)
*Expanded 4776: logon account `administrator`, source workstation `DESKTOP-BN86O9N`, error code `0x0`.*

One filter was wrong in a way worth recording. A search for 4771 filtered on `Logon_Account=test.employee1` and returned nothing, because `Logon_Account` is the field name Splunk extracts for 4776. Event 4771 keeps the account in `Account_Name`. The empty result looked like missing evidence, when it was really a field-name mismatch.

![EventCode=4771 Logon_Account=test.employee1 returns nothing because 4771 stores ](images/day-10/28-4771-wrong-field.png)
*`EventCode=4771 Logon_Account=test.employee1` returns nothing because 4771 stores the account in `Account_Name`.*

---

# 8. Case 1 - Kerberos Pre-Authentication Failure

## Summary

A controlled failed logon for `test.employee1` was generated against the domain and investigated. The point was to confirm where domain authentication failure evidence lives (the domain controller, not the client) and what has to be enabled for it to be logged at all.

![DC01 Event Viewer, Security log filtered to 4771, 4776 and 4625, with the 4771 "](images/day-10/29-event-viewer-4771.png)
*DC01 Event Viewer, Security log filtered to 4771, 4776 and 4625, with the 4771 "Kerberos pre-authentication failed" at 9/30/2026 4:38:37 PM selected.*

## Mini-Ticket 01 - Failed Kerberos Authentication

**Title:** Failed Kerberos Authentication for `NIKOLA\test.employee1`
**Severity:** Low
**Event source:** DC01 Security Log forwarded into Splunk
**Event ID:** `4771` - Kerberos pre-authentication failed

**Evidence:** DC01 recorded a Kerberos pre-authentication failure for `test.employee1`. The event identified service `krbtgt/NIKOLA`, client address `192.168.56.114`, and failure code `0x18`, consistent with an incorrect password attempt.

**Assessment:** The failure originated from `192.168.56.114`, the known domain-joined workstation `DESKTOP-BN86O9N`, not an external or unrecognized host. `test.employee1` is a standard test account with no elevated privileges. Volume was low, consistent with expected incorrect-password testing rather than a brute-force pattern.

**Decision:** Close as benign lab activity.

**Production Follow-Up:** In a real SOC, I would:
- Confirm whether the user had already reported password issues or opened a related ticket.
- Review a wider time window for repeated failures from the same account.
- Check for a subsequent successful Kerberos ticket issuance (`4768`/`4769`) for the account shortly after the failure.
- Confirm the source IP genuinely maps to the expected workstation via DHCP lease logs (MAC address/hostname at that timestamp).
- Check for suspicious activity following any successful authentication.

---

# 9. Case 2 - Privileged Group Membership Change

## Summary

A controlled privileged-group membership change (`helpdesk.user1` added to `IT Admins`) was generated and investigated. The reasoning centered on why an event type can stay security-significant even when the specific instance is known to be authorized.

![IT Admins Properties on DC01 with helpdesk.user1 listed as a member.](images/day-10/30-it-admins-membership.png)
*`IT Admins` Properties on DC01 with `helpdesk.user1` listed as a member.*

## Mini-Ticket 02 - Privileged Group Membership Change

**Title:** Privileged Group Membership Change - `helpdesk.user1` Added to `IT Admins`
**Severity:** Medium
**Event source:** DC01 Security Log forwarded into Splunk
**Event ID:** `4728` - member added to a security-enabled global group

**Evidence:** DC01 recorded `NIKOLA\Administrator` adding `helpdesk.user1` to the `IT Admins` group.

**Assessment:** The change was performed by the domain's top-level Administrator account, not an unexpected or lower-privileged actor. Group membership changes affecting privileged-access groups are always worth reviewing regardless of who makes them, since they directly affect what a compromised or misused account could do. Here the actor is known and the context (controlled lab testing) is already confirmed. The addition itself is exactly the kind of high-value event that should stay visible even when classified as expected, rather than suppressed, so that a similar change by an unrecognized actor would still stand out later.

**Decision:** Close as benign lab activity.

**Production Follow-Up:** In a real SOC, I would:
- Confirm the change matches an approved change ticket or access request.
- Verify `helpdesk.user1` actually requires `IT Admins` membership for their role, rather than assuming the request was appropriate.
- Review the `Administrator` account's other recent activity (logon times, source hosts) for anything inconsistent with normal admin behavior.
- Check whether any other group or account modifications occurred around the same time, which could indicate broader unauthorized changes.
- If the access is temporary or test-only, confirm a plan exists to remove it afterward.

---

# 10. Detection and Tuning Reasoning

The investigation approach used Event ID `4728` to spot accounts added to the local `Administrators`/`IT Admins` group. It pulled out the event time, host, actor account, member added, and affected group, and it classified known lab validation activity instead of suppressing the event type outright, so that every addition stayed visible for analyst review regardless of who made it.

The tuning decision follows from that. Known lab activity was classified, not suppressed. Local administrator and privileged-group membership changes are high-value security events, and a broad exclusion could create a blind spot if similar behavior showed up later outside the lab. Interview Defense, Question 1 below argues the same point.

---

# 11. Interview Defense

## Why local administrator additions should stay visible even when known lab test activity is classified

> Classifying is different from suppressing. If I build a broad exclusion for
> "anything added to Administrators," I've disabled visibility into that
> event type entirely - not just for my test today, but permanently. An
> attacker who gets a foothold could add their own account the same way, and
> it would never surface, because the rule itself is blind to it now.
> Classifying the known test activity instead keeps the event visible and
> labeled, so unexpected additions still stand out.

## Why unsupported telemetry paths should be documented honestly instead of overclaimed

> A failed login only tells me an authentication attempt was denied - it
> doesn't tell me anything about what happened on the endpoint before or
> after. If I wanted to know what the user actually did on that workstation,
> I'd need to go check the workstation's own logs, not DC01's - things like
> process creation events. DC01 only has visibility into the authentication
> path itself. I wouldn't speculate past what the evidence actually covers.

## How the work maps to SOC L1 analyst responsibilities

> Identity access management matters because once an account is compromised,
> it can be used for lateral movement across systems - often a quieter and
> more effective path than malware. That's why L1 analysts spend so much time
> on authentication events like `4771` and `4625`: they're the earliest
> signal that something's wrong with an account, before it escalates into
> something bigger. Even when I recognize the account or the actor, like with
> the `helpdesk.user1` group change today, I still verify the context rather
> than assuming it's fine just because it's familiar - that's what keeps a
> known actor from becoming a blind spot.

---

# 12. Troubleshooting and Lessons Learned

Eight problems came up during the build, written here in the order they were met. Seven were resolved. The NAT adapter fault on DC01 was worked around and never explained.

## Domain Join Failed Until DNS Priority and Network Profile Were Fixed

Two problems stacked up on the Windows 10 side of the join. First, `nslookup nikola.local` answered from the NAT adapter's DNS instead of DC01, because the NAT adapter was winning on priority. Setting the interface metrics (host-only adapter 10, NAT adapter 50) and flushing the DNS cache made the client ask DC01.

The join itself then failed with "An Active Directory Domain Controller (AD DC) for the domain `nikola.local` could not be contacted." 

![The join error](images/day-10/31-join-error.png)
*The join error: "An Active Directory Domain Controller (AD DC) for the domain nikola.local could not be contacted."*

DNS was now fine, so the next suspect was the controller. `Get-NetConnectionProfile` on DC01 showed both adapters as an unidentified network in the **Public** category, and the Public firewall profile blocks the traffic a domain join needs. 

![Get-NetConnectionProfile on DC01 showing both adapters in the Public category.](images/day-10/32-network-profile-public.png)
*`Get-NetConnectionProfile` on DC01 showing both adapters in the Public category.*

```powershell
Set-NetConnectionProfile -InterfaceAlias "Ethernet 2" -NetworkCategory Private
```

Oddly, that single command flipped both adapters to Private, the NAT adapter included. That loosens the firewall on the NAT adapter too, which is acceptable inside this isolated lab and would not be acceptable on a real server. The join succeeded right after.

The takeaway is that "controller could not be contacted" has at least two independent causes on the client and the server, DNS answering from the wrong adapter and a firewall profile that blocks domain traffic, and ruling out one says nothing about the other.

## Windows Server Evaluation License Expired Mid-Build

DC01 powered itself off twice without warning while the networking problem below was being chased. `Get-WinEvent` against the System log gave the actual cause: the process `wlms.exe` (Windows License Manager Service) had started a planned shutdown because the evaluation license's grace period had expired. It looked like a crash or a resource problem at first, and it was neither. A fresh VM's evaluation clock had simply run out faster than expected.

The fix was `slmgr /rearm` followed by a restart. `slmgr /dlv` confirmed it afterward, showing "Initial grace period" with 10 days remaining and the rearm count decremented to 5.

![slmgr /dlv on DC01 after the rearm (license identifiers redacted)](images/day-10/33-slmgr-dlv-after-rearm.png)
*`slmgr /dlv` on DC01 after the rearm (license identifiers redacted): initial grace period, 5 rearms left. The same window shows the failed `Test-NetConnection` to 8.8.8.8 and adapter 2 attached to NAT.*

A silent VM shutdown is therefore not automatically a crash or a resource issue. The System event log (`wlms.exe`, "license period has expired") separates license-driven shutdowns from genuine faults before any deeper networking or hardware work is worth doing. The rearm count is finite, so it has to be tracked across a build that spans many sessions.

## DC01's NAT Adapter Lost Connectivity After Promotion (Unresolved)

After DC01 was promoted and the VM was power-cycled, the NAT adapter (`Ethernet`) could no longer reach its own gateway (`10.0.2.2`). `ping` and `Test-NetConnection` both failed, even though `Get-NetAdapter` showed the interface `Up` and the routing table and IP configuration looked right. Edge reported DNS_PROBE_FINISHED_NO_INTERNET.

![Edge on DC01](images/day-10/34-edge-no-internet.png)
*Edge on DC01: "You're not connected", DNS_PROBE_FINISHED_NO_INTERNET.*

The DNS forwarder setting got checked before the adapter itself. It was already correct, pointing at `10.0.2.3`, populated from before promotion, so DNS was ruled out.

![DC01 DNS forwarder set to 10.0.2.3.](images/day-10/35-dns-forwarder.png)
*DC01 DNS forwarder set to 10.0.2.3.*

ARP told a lower-level story. `Get-NetNeighbor` showed an `Incomplete` entry for the gateway, which pointed at the virtual NIC and away from configuration, and `Get-NetAdapterStatistics` returned nothing. The Windows 10 VM, on the same host with the same host-only and NAT setup, had working internet at that moment, so the fault sat with DC01's own adapter rather than with the host or VirtualBox's NAT engine in general. Disabling and re-enabling the adapter inside Windows did not help.

A full VM power-cycle (shutdown, not just an OS restart) changed the symptom without fixing it. Pings to the gateway went from "Destination host unreachable" to plain timeouts, and connectivity never came back. The Splunk installer reached DC01 over the SMB share from the Windows 10 VM (Section 6), which sidestepped the problem without explaining it.

This one stays **unresolved**. Evidence that would close it: `Test-NetConnection` to `10.0.2.2` and to a public address succeeding on DC01 after the NAT adapter is removed and re-added in VirtualBox, or after the same configuration is rebuilt on a fresh VM. If it works after that, the fault was in the adapter's virtual state, not in the guest configuration.

The ARP check is the part worth keeping from this one. An adapter showing `Up` with a correct IP and routing table doesn't guarantee a working link, and ARP resolution can expose a stuck virtual NIC state that `ipconfig` never shows. Ruling out DNS and comparing against a second VM on the same virtual network narrowed things down well, even though the final cause stayed out of reach.

## Forwarder Pointed at a Stale Splunk Receiver IP

With the forwarder installed, nothing from DC01 arrived in Splunk, and the Splunk web page itself timed out at the address used during the original forwarder setup (`192.168.56.102`). The splunk-soc console settled it. `ip a` showed the host-only adapter on a DHCP-renewed `192.168.56.117`.

![Splunk web at 192.168.56.102 timing out, while ip a on the splunk-soc console sh](images/day-10/36-splunk-timeout-ip-a.png)
*Splunk web at 192.168.56.102 timing out, while `ip a` on the splunk-soc console shows 192.168.56.117 on its host-only adapter. (Host username redacted.)*

The forwarder's `outputs.conf` still held the old `192.168.56.102` in two places, the `server` line and the `[tcpout-server://...]` stanza. An attempt to change it with `splunk.exe edit forward-server` failed with "The subcommand 'forward-server' is not valid for command 'edit'" and changed nothing, so the file had to be edited by hand.

![outputs.conf still pointing at 192.168.56.102, and the failed splunk.exe edit fo](images/day-10/37-outputs-conf-stale-ip.png)
*`outputs.conf` still pointing at 192.168.56.102, and the failed `splunk.exe edit forward-server` attempt.*

Editing both entries to `192.168.56.117` and restarting the forwarder service fixed the receiver address.

![outputs.conf corrected to 192.168.56.117 in both places, followed by Restart-Ser](images/day-10/38-outputs-conf-fixed.png)
*`outputs.conf` corrected to 192.168.56.117 in both places, followed by `Restart-Service SplunkForwarder`.*

VirtualBox host-only DHCP leases aren't guaranteed to hold across VM reboots, so a server address remembered from one session can't be trusted in the next. `ip a` or `ipconfig` gives the real value. `outputs.conf` also lists the destination in two separate places, and both need to change together.

## Splunk Forwarder Had a Destination but No Inputs

Once the address was right, DC01's own internal forwarder logs (`index=_internal`) showed up in Splunk within about a minute. That proved the forwarder could reach the receiver, but `index=*` still showed no Windows Event Logs.

![index=_internal host=DC01](images/day-10/39-internal-logs-arrive.png)
*`index=_internal host=DC01`: 3,813 events, so the forwarder was reaching the receiver.*

![index=* host=DC01 still returning 0 events at the same point.](images/day-10/40-no-events-yet.png)
*`index=* host=DC01` still returning 0 events at the same point.*

An `inputs.conf` in `etc/system/local/` was meant to collect Security, System, Application, Directory Service, and DNS Server logs, yet after a service restart nothing appeared. The File Explorer listing gave it away. The file's **Type** column said "Text Document" instead of "CONF File" like its neighbors. Notepad had silently appended `.txt`, so the file on disk was `inputs.conf.txt`, and Splunk never reads that.

![File Explorer listing inputs.conf as a "Text Document" beside the real CONF file](images/day-10/41-inputs-conf-text-document.png)
*File Explorer listing `inputs.conf` as a "Text Document" beside the real CONF files, with `index=* host=DC01` still at 0 events.*

Renaming it to `inputs.conf` and restarting the service fixed it immediately, and all five log sources started appearing within a minute.

![After the rename](images/day-10/42-events-flowing.png)
*After the rename: 11,857 events for `host=DC01`.*

Notepad can quietly add `.txt` when the Save dialog gets a name with no extension, and Explorer hides extensions by default, so the mistake stays invisible unless the **Type** column or the "File name extensions" option is checked. A forwarder with a correct destination and no configured inputs is also a different failure from a connectivity problem. Whether it can reach the receiver and whether it has anything to send are two checks, and each needs its own verification.

## Host Memory Exhaustion Caused Genuine VM Crashes

DC01 powered off unexpectedly twice within about 20 minutes, separate from the license shutdown. `Get-WinEvent` showed Kernel-Power Event 41 ("the system has rebooted without cleanly shutting down first... stopped responding, crashed, or lost power unexpectedly"), a genuinely abrupt failure and not an orderly shutdown like the license one. Host Task Manager showed memory at 92% (14.7 of 15.9 GB) with DC01, the Windows 10 VM, and several host-side browser tabs all running.

![Host Task Manager](images/day-10/43-host-memory-92.png)
*Host Task Manager: memory at 14.7 of 15.9 GB (92%).*

Closing unnecessary host applications and keeping only the two VMs the current step needed dropped memory to a safe range, and no further crashes followed.

![Host Task Manager after closing applications and cutting the VM count](images/day-10/44-host-memory-67.png)
*Host Task Manager after closing applications and cutting the VM count: 10.7 of 15.9 GB (67%).*

Event 41 together with high host memory pressure points at the host starving a VM, not at a problem inside the guest, so host Task Manager is worth checking before any networking or configuration work on a VM that is behaving erratically. It also explains why Elastic, Wazuh, and Kali stayed off for this phase. That was about stability on constrained hardware as much as convenience.

## Wrong Time Zone on Both Machines, Found While Hunting Missing Events

A deliberate failed-login test (`test.employee1` with a wrong password, repeated several times) produced the expected "incorrect password" error on the Windows 10 client and no matching evidence on DC01. No `4771`, `4776`, or `4625` appeared for that account, even though the domain secure channel (`nltest /sc_query`), DNS resolution, and ports 88, 389, and 445 all checked out.

![Failed-login test at the Windows 10 sign-in screen as test.employee1 (Sign in to](images/day-10/45-failed-login-attempt.png)
*Failed-login test at the Windows 10 sign-in screen as `test.employee1` (Sign in to: NIKOLA).*

!["The user name or password is incorrect."](images/day-10/46-incorrect-password.png)
*"The user name or password is incorrect."*

The clocks were the next thing to look at. `Get-Date` on DC01 returned 11:30:45 AM, roughly three hours behind real local time.

![Get-Date on DC01 returning 11](images/day-10/47-dc01-get-date.png)
*`Get-Date` on DC01 returning 11:30:45 AM, which was not the real local time.*

`Get-TimeZone` showed both DC01 and the Windows 10 client still on `Pacific Standard Time`, left over from the OS install defaults. A manual `Set-Date` did not hold, consistent with the VM time-sync provider (`VMICTimeProvider`, visible in the w32tm output) pushing the clock back, so the fix was the time zone itself.

```powershell
Set-TimeZone -Id "Eastern Standard Time"
```

Run on both machines, it corrected the displayed time immediately and needed no reboot, because the underlying UTC clock had been right all along.

![Get-TimeZone on DC01 showing Pacific Standard Time, then Eastern (UTC-05](images/day-10/48-timezone-fix.png)
*`Get-TimeZone` on DC01 showing Pacific Standard Time, then Eastern (UTC-05:00) after `Set-TimeZone`, with the `VMICTimeProvider` output above.*

The honest reading is that this was a real misconfiguration but **not the cause** of the missing events. Both machines were on the same wrong zone, so they agreed with each other and Kerberos had no skew to reject. The failed logons were still missing after the fix. The cause turned up in the next problem. An earlier version of this write-up treated the time zone as a Kerberos failure, and the evidence doesn't support that.

Time zone still matters for this kind of work. Kerberos does reject requests when client and domain controller clocks differ by more than about five minutes, and that would be a real cause if the two machines had disagreed. The wrong zone also meant timestamps in Event Viewer, in the raw event text, and in Splunk were offset from each other, which makes any timeline harder to trust. Checking each machine's clock against real time, and against each other, is a quick check that belongs early in this kind of troubleshooting.

## DC01's Audit Policy Only Logged Successful Authentication, Not Failures

With the time zone corrected, a repeated and controlled failed-login test (`runas /user:NIKOLA\test.employee1`, failing with error `1326`) still produced no `4771` or `4776` on DC01, while successful logons for other accounts kept appearing. A free-text Splunk search for `test.employee1` returned only the seven events from the account being created and enabled, and Event Viewer's filtered list showed no 4771 either.

![Free-text search for test.employee1](images/day-10/49-test-employee1-search.png)
*Free-text search for `test.employee1`: only the 7 events from the account being created and enabled (4722 expanded), nothing from the failed logons.*

![DC01 Security log filtered to 4771, 4776 and 4625 before failure auditing was en](images/day-10/50-event-viewer-before-audit-fix.png)
*DC01 Security log filtered to 4771, 4776 and 4625 before failure auditing was enabled: no 4771 in the list.*

`auditpol /get /subcategory:"Kerberos Authentication Service"` and `auditpol /get /subcategory:"Credential Validation"` both showed `Success` only. Failure auditing for those two subcategories had never been enabled, even though the general "Logon" subcategory on the Windows 10 client was correctly set to `Success and Failure`.

Enabling failure logging took one command per subcategory:

```powershell
auditpol /set /subcategory:"Kerberos Authentication Service" /failure:enable
auditpol /set /subcategory:"Credential Validation" /failure:enable
```

The next failed authentication attempt produced a clean `4771` with the expected failure code (`0x18`), the event shown in Section 8.

Windows Server's default audit policy doesn't turn on failure auditing across every authentication-related subcategory. "Logon" being right on a client says nothing about "Kerberos Authentication Service" or "Credential Validation" on the domain controller, since those are separate, independently toggled subcategories under Account Logon. When an event that should exist never appears despite working connectivity, in sync clocks, and a genuinely failing authentication, the audit policy is worth checking directly with `auditpol /get` before the network path gets any more attention.

---

# 13. Skills Practiced

Phase 10 covered a wide run of skills. On the build side that meant Windows Server 2022 deployment in VirtualBox, Active Directory Domain Services installation and domain controller promotion, AD-integrated DNS and forwarder configuration, static versus DHCP address planning, OU, user, and security group administration, and domain join configuration and troubleshooting across DNS, adapter priority, and network profile. On the Splunk side it meant forwarder configuration on a domain controller, Windows Security, Directory Service, and DNS Server log collection, and SPL searches for identity events.

On the analysis side it meant interpreting Kerberos pre-authentication failures, investigating privileged group changes, reasoning about severity and verdicts without overstating evidence, and writing SOC tickets with production follow-up plans. The troubleshooting added more: diagnosing and rearming an evaluation license, ARP-level virtual NIC troubleshooting, host resource management with Kernel-Power Event 41 root-cause analysis, checking client and domain controller clocks and time zones against Kerberos's tolerance, configuring `auditpol` for Account Logon subcategories, and telling domain-controller identity evidence apart from endpoint-local evidence, including knowing when a missing symptom points at configuration and not connectivity.

---

# 14. SOC and Interview Mapping

Phase 10 is practical evidence that I can explain and investigate enterprise identity fundamentals. It also supplies a set of real troubleshooting stories across licensing, networking, logging, resource management, and audit configuration.

## Interview Summary

> I built an Active Directory lab with a Windows Server domain controller,
> DNS, domain users, groups, OUs, and a domain-joined Windows client. I
> configured the client to use the domain controller for DNS, validated
> domain login, and forwarded DC01 Security logs into Splunk with Universal
> Forwarder. Along the way I diagnosed and fixed a domain join blocked by DNS
> priority and a Public firewall profile, an expired evaluation license, a
> hidden file extension that silently broke log collection, a stale
> DHCP-assigned receiver IP, and host memory exhaustion that was crashing the
> VM. A virtual network adapter on DC01 stopped reaching its gateway, and I
> worked around it without ever explaining it. The most instructive problem
> was a failed Kerberos login that produced zero evidence on the domain
> controller. I traced it through DNS, the secure channel, port connectivity,
> and clock synchronization, found both machines on the wrong time zone, fixed
> that, and still saw nothing. The actual cause was a domain controller audit
> policy that only logged successful authentication, not failures. I then
> investigated the resulting Kerberos pre-authentication failure and a
> privileged group membership change using events 4771 and 4728, and wrote
> evidence-based verdicts for both. The main lesson was that domain identity
> evidence lives on the domain controller, endpoint behavior lives on the
> client, and an event that *should* exist but doesn't is itself a diagnostic
> clue pointing at configuration, not just connectivity.

---

# 15. Scope Boundaries

Phase 10 did **not** claim completion of advanced Active Directory attack simulation. Password spraying at attack-simulation scale, Kerberoasting, AS-REP roasting, BloodHound collection and attack-path analysis, Pass-the-Hash, DCSync, Group Policy abuse, credential dumping, and EDR investigation of identity-driven endpoint compromise are all reserved for later phases.

---

# 16. Completion Checklist

| Requirement | Status |
|---|---|
| Windows Server 2022 VM deployed | Complete |
| Server renamed to DC01 | Complete |
| Stable host-only IP configured | Complete |
| Active Directory Domain Services installed | Complete |
| DC01 promoted to domain controller | Complete |
| `nikola.local` domain and DNS operational | Complete |
| SOC-Lab, Users, and Workstations OUs created | Complete |
| Domain users created | Complete |
| Security groups created | Complete |
| Windows 10 endpoint joined to domain | Complete |
| Domain authentication validated | Complete |
| Computer object moved to Workstations OU | Complete |
| Splunk Universal Forwarder configured on DC01 | Complete |
| DC01 event logs searchable in Splunk | Complete |
| Kerberos failure evidence investigated | Complete |
| Privileged group change evidence investigated | Complete |
| Two analyst mini-tickets documented | Complete |
| Eight infrastructure issues documented | Seven resolved; DC01 NAT adapter fault worked around, cause unresolved |

---

# 17. Final Phase 10 Outcome

Phase 10 finished the core Active Directory foundation for Track 3. The lab has a functioning Windows Server domain controller, private domain DNS, organized identities and systems, a domain-joined Windows endpoint, and centralized DC01 event visibility in Splunk.

The most useful professional lesson came out of the hardest troubleshooting chain of the build. An event that *should* exist can be absent for reasons that have nothing to do with connectivity, and audit policy configuration can silently stop evidence from ever being generated while every network path checks out healthy.

```text
Know the authentication path
  -> Search the correct system
  -> Review the correct event IDs
  -> If expected evidence is missing, question configuration, not just connectivity
  -> Add account, source, actor, and change context
  -> Assign a defensible verdict
```

## Up Next - Phase 11

Controlled identity attack and detection practice against the AD lab begins next. The phase focuses on safely investigating password attacks, suspicious domain authentication, Kerberos-related activity, and identity attack paths without overclaiming compromise.
