# Phase 10 Detailed Lab Log - Active Directory Environment and Splunk Visibility

## Status

**Completed - September 30, 2026**

**Track 3 - Endpoint and Identity Investigation**

## Completion Summary

This phase built the identity foundation everything after it depends on: a
working Active Directory lab with a Windows Server 2022 domain controller,
private lab DNS, realistic organizational units, users, and security groups.
The existing Windows 10 victim endpoint joined the domain, domain
authentication was validated, and DC01's Windows event logs now forward into
Splunk for centralized identity investigation.

The build threw far more real-world troubleshooting at me than I expected. An
expired evaluation license, a stuck virtual network adapter, a hidden file
extension, a stale DHCP-assigned IP, host memory exhaustion, a silent Kerberos
time-skew failure, and a missing audit policy setting all had to be worked
through. Section 12 has each one.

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

The aim was to move from monitoring standalone endpoints to an
enterprise-style identity environment:

```text
Build domain services
  -> Create realistic identities
  -> Join a managed endpoint
  -> Centralize domain controller logs
  -> Generate controlled identity events
  -> Investigate the evidence in Splunk
  -> Write defensible analyst conclusions
```

It all came down to one question:

```text
Can I build the identity infrastructure, confirm where authentication evidence
lives, and investigate that evidence without overclaiming what happened?
```

---

# 2. Lab Architecture

Only the systems needed for the Active Directory build were powered on at any
one time. Elastic, Wazuh, and Kali stayed off throughout. After host memory
pressure caused a genuine VM crash (Section 12), DC01, the Windows 10 client,
and splunk-soc were sequenced deliberately instead of all running at once for
most of the build.

| System | Role | Lab address (at time of use) |
|---|---|---|
| `DC01` | Windows Server 2022 domain controller and DNS | `192.168.56.10` (static) |
| `DESKTOP-BN86O9N` | Windows 10 domain-joined victim endpoint | `192.168.56.114` (DHCP, host-only) |
| `splunk-soc` | Splunk Enterprise server and forwarder receiver | `192.168.56.117` (DHCP, host-only) |

Host: AMD Ryzen 7 5800X, 16 GB RAM. DC01 got 4096 MB RAM / 2 vCPU.

On the VirtualBox side, a host-only adapter carries isolated lab traffic and a
NAT adapter provides internet access when needed. The domain controller has a
static address, while the client and the Splunk server use DHCP, and those
DHCP addresses **change between sessions** (Section 12). DC01 is the DNS
server for the domain-joined Windows client.

---

# 3. Windows Server and Domain Controller Deployment

## Server Preparation

The Windows Server 2022 VM (Desktop Experience edition) was renamed to `DC01`
before any roles went on. It has two adapters, host-only (`Ethernet 2`) and NAT
(`Ethernet`), which I told apart by comparing their DHCP-assigned ranges in
`ipconfig /all`. The host-only interface then got the static IP
`192.168.56.10`, subnet `255.255.255.0`, DNS `127.0.0.1`.

## Active Directory Domain Services

With Active Directory Domain Services installed, DC01 was promoted to a domain
controller for the new private lab domain:

```text
nikola.local
```

DNS went in with the domain controller, because domain clients depend on
AD-integrated DNS to find domain services.

## Validation

```powershell
hostname
whoami
Get-ADDomain
```

All three checked out: `hostname` = `DC01`; `whoami` = `nikola\administrator`;
`Get-ADDomain` returned `DNSRoot: nikola.local`, `NetBIOSName: NIKOLA`.

---

# 4. Active Directory Organization and Identity Objects

## Organizational Units

```text
nikola.local
└── SOC-Lab
    ├── Users
    └── Workstations
```

## Domain Users

| User | Intended role |
|---|---|
| `soc.analyst1` | SOC analyst account used for domain-login validation |
| `helpdesk.user1` | Help desk identity used for group-membership testing |
| `test.employee1` | Standard employee identity used for failed-login testing |

## Security Groups

| Group | Members |
|---|---|
| `SOC Analysts` | `soc.analyst1` |
| `Helpdesk` | `helpdesk.user1` |
| `IT Admins` | Left empty initially - membership change generated later as deliberate, logged evidence for Mini-Ticket 02 |

---

# 5. Windows 10 Domain Join and Authentication Validation

First, the Windows 10 host-only adapter's DNS was pointed at `192.168.56.10`.
`ping` and `nslookup nikola.local` confirmed it worked, although one direct
server query was needed (Section 12 covers the adapter-priority issue behind
that). The endpoint then joined `nikola.local`.

`whoami` confirmed a domain login as `NIKOLA\soc.analyst1`, and the new
computer object moved from the default `Computers` container into
`SOC-Lab\Workstations`.

---

# 6. Splunk Universal Forwarder on DC01

Getting the Splunk Universal Forwarder onto DC01 meant copying it over the
`\\192.168.56.10\c$` share from the Windows 10 VM, because DC01's NAT adapter
wasn't working at install time (Section 12). The Receiving Indexer was set
during setup, then had to be corrected after install once it turned out
splunk-soc's IP had changed (Section 12).

The new `inputs.conf` enables five logs: Windows Security, Windows System,
Windows Application, Directory Service, and DNS Server.

Splunk confirmed all five were arriving:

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

---

# 8. Case 1 - Kerberos Pre-Authentication Failure

## Summary

This case was a controlled failed logon for `test.employee1` against the
domain. The point was to confirm where domain authentication failure evidence
actually lives (on the domain controller, not the client) and what has to be
in place for it to be logged at all.

## Mini-Ticket 01 - Failed Kerberos Authentication

**Title:** Failed Kerberos Authentication for `NIKOLA\test.employee1`
**Severity:** Low
**Event source:** DC01 Security Log forwarded into Splunk
**Event ID:** `4771` - Kerberos pre-authentication failed

**Evidence:** DC01 recorded a Kerberos pre-authentication failure for
`test.employee1`. The event identified service `krbtgt/NIKOLA`, client
address `192.168.56.114`, and failure code `0x18`, consistent with an
incorrect password attempt.

**Assessment:** The failure came from `192.168.56.114`, the known domain-joined
workstation `DESKTOP-BN86O9N`, not an external or unrecognized host.
`test.employee1` is a standard test account with no elevated privileges, and
the volume was low, which fits expected incorrect-password testing rather than
a brute-force pattern.

**Decision:** Close as benign lab activity.

**Production Follow-Up:** In a real SOC, I would:

1. Confirm whether the user had already reported password issues or opened a
   related ticket.
2. Review a wider time window for repeated failures from the same account.
3. Check for a subsequent successful Kerberos ticket issuance (`4768`/`4769`)
   for the account shortly after the failure.
4. Confirm the source IP genuinely maps to the expected workstation via DHCP
   lease logs (MAC address/hostname at that timestamp).
5. Check for suspicious activity following any successful authentication.

---

# 9. Case 2 - Privileged Group Membership Change

## Summary

The second case was a controlled privileged-group membership change
(`helpdesk.user1` added to `IT Admins`). The interesting part was reasoning
through why an event type stays security-significant even when this
particular instance is known to be authorized.

## Mini-Ticket 02 - Privileged Group Membership Change

**Title:** Privileged Group Membership Change - `helpdesk.user1` Added to
`IT Admins`
**Severity:** Medium
**Event source:** DC01 Security Log forwarded into Splunk
**Event ID:** `4728` - member added to a security-enabled global group

**Evidence:** DC01 recorded `NIKOLA\Administrator` adding `helpdesk.user1` to
the `IT Admins` group.

**Assessment:** The domain's top-level Administrator account made the change,
not an unexpected or lower-privileged actor. Membership changes to
privileged-access groups are always worth reviewing no matter who makes them,
because they directly affect what a compromised or misused account could do.
Here, though, the actor is known and the context (controlled lab testing) is
already confirmed. The addition is exactly the kind of high-value event that
should stay visible even when classified as expected, instead of suppressed,
so that the same change by an unrecognized actor would still stand out later.

**Decision:** Close as benign lab activity.

**Production Follow-Up:** In a real SOC, I would:

1. Confirm the change matches an approved change ticket or access request.
2. Verify `helpdesk.user1` actually requires `IT Admins` membership for their
   role, rather than assuming the request was appropriate.
3. Review the `Administrator` account's other recent activity (logon times,
   source hosts) for anything inconsistent with normal admin behavior.
4. Check whether any other group or account modifications occurred around the
   same time, which could indicate broader unauthorized changes.
5. If the access is temporary or test-only, confirm a plan exists to remove it
   afterward.

> **Later note (Phase 13 and Practice Checkpoint 01):** this case is now
> **unresolved**. In Phase 13, AD replication metadata showed the live
> `IT Admins` group has never held a member and was never rolled back. Practice
> Checkpoint 01 then found the Sep 30 21:02:54 4728 in Splunk adding
> helpdesk.user1 to a group named `IT Admins`, which conflicts with that
> metadata. Comparing the group SID in that 4728 with the live `IT Admins`
> `objectSid` is the check that will settle it.

---

# 10. Detection and Tuning Reasoning

The investigation approach was context-aware, built on Event ID `4728` to find
accounts added to the local `Administrators`/`IT Admins` group. It identifies
privileged group membership additions and pulls out the event time, host, actor
account, member added, and affected group. Known lab validation activity gets
classified instead of the whole event type being suppressed, and every event
stays fully visible for analyst review no matter who the actor is.

**Tuning decision:** I classified the known lab activity rather than suppressing
it. Local administrator and privileged-group membership changes are high-value
security events, and a broad exclusion could leave a blind spot if the same
behavior showed up later outside the lab context. Interview Defense, Question 1
covers this.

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

This build turned up much more real troubleshooting than a clean walkthrough
would ever show. Here's each issue, in the order I hit them.

## Windows Server Evaluation License Expired Mid-Build

DC01 powered itself off twice, with no warning, while I was working on
unrelated networking problems. `Get-WinEvent` against the System log found the
real cause: `wlms.exe` (Windows License Manager Service) had started a planned
shutdown because the Windows Server Evaluation license's grace period had
expired. At first it looked like a crash or a resource problem, but it had
nothing to do with either. A fresh VM's evaluation clock had simply run out
sooner than expected.

One command fixed it: `slmgr /rearm`, then a restart. That reset the license
into a new grace period, and `slmgr /dlv` confirmed "Initial grace period" with
10 days remaining and a decremented rearm count.

So a silent VM shutdown isn't automatically a crash or a resource issue. An
evaluation-licensed VM can force a shutdown with nothing visible beyond a
generic power-off, and the System event log (`wlms.exe`, "license period has
expired") separates license-driven shutdowns from real faults before any deeper
networking or hardware troubleshooting is worth doing. The rearm count is
finite, so it needs tracking across a build that spans many sessions.

## DC01's NAT Adapter Lost Connectivity After Promotion

After promoting DC01 and later power-cycling the VM, the NAT adapter
(`Ethernet`) couldn't reach its own gateway (`10.0.2.2`). Both `ping` and
`Test-NetConnection` failed, even though `Get-NetAdapter` showed the interface
`Up` and the routing table and IP configuration looked right.

DNS came first, and it was fine: DC01's DNS forwarder already pointed at
`10.0.2.3`, auto-populated from before promotion. ARP was the real clue.
`Get-NetNeighbor` showed an `Incomplete` entry for the gateway, which pointed to
a lower-level adapter problem rather than a configuration issue. The Windows 10
VM on the same host-only/NAT setup had working internet at the same time, so
the problem was isolated to DC01's own virtual NIC, not the host or VirtualBox's
NAT engine in general.

Disabling and re-enabling the adapter in Windows had already been tried and
didn't help. A full VM power-cycle (shutdown, not just an OS restart) fixed it.

An adapter showing `Up` with a correct IP and routing table doesn't guarantee a
working link. ARP resolution is a lower-level check that can expose a stuck
virtual NIC state `ipconfig` can't see. Ruling out DNS and comparing against a
second VM on the same virtual network narrowed down the cause before I assumed
the problem was unique to DC01.

## Splunk Forwarder Had a Destination but No Inputs

With the forwarder installed on DC01 and the receiving indexer configured,
DC01's own internal/metrics logs (`index=_internal`) showed up in Splunk, but
no Windows Event Logs (`index=*`) did. The forwarder could reach the receiver;
it just wasn't sending any Windows log data. A new `inputs.conf` in
`etc/system/local/` enabled Security, System, Application, Directory Service,
and DNS Server collection, yet after a service restart there was still nothing.

The file listing in File Explorer gave it away. The file's **Type** column said
"Text Document" instead of "CONF File" like the other config files in the
folder. Notepad had silently added a `.txt` extension, so the file on disk was
really `inputs.conf.txt`, which Splunk never reads. Renaming it to
`inputs.conf` and restarting the service fixed it on the spot, and all five log
sources appeared within a minute.

Notepad can add `.txt` when a file is saved with no extension typed into the
Save dialog, and Windows Explorer hides extensions by default, so the mistake is
invisible unless you check the **Type** column or turn on "File name
extensions". A forwarder with a correct destination but no inputs is also a
different failure from a connectivity problem. "Can reach the receiver" and
"has something to send" have to be checked separately.

## Forwarder Pointed at a Stale Splunk Receiver IP

Even with `inputs.conf` fixed and the forwarder sending data,
`index=* host=DC01` still returned nothing, and the Splunk web page itself timed
out at the IP used during the forwarder install (`192.168.56.102`). `ip a` on
splunk-soc showed why: its host-only adapter had a different, DHCP-renewed
address (`192.168.56.117`).

The forwarder's `outputs.conf` still had the old `192.168.56.102` hardcoded in
two places, the `server` line and the `[tcpout-server://...]` stanza. Updating
both to `192.168.56.117` and restarting the forwarder service fixed it, and
DC01's events showed up in Splunk within about a minute.

VirtualBox host-only DHCP leases aren't guaranteed to survive VM reboots, so an
IP from one session isn't safe to assume in the next. Check `ip a`/`ipconfig`
instead of reusing a remembered value. And because `outputs.conf` lists the
destination IP in two separate places, both need updating together.

## Host Memory Exhaustion Caused Genuine VM Crashes

DC01 went down unexpectedly twice within about 20 minutes, separately from the
earlier license shutdown. This time `Get-WinEvent` showed Kernel-Power Event 41
("the system has rebooted without cleanly shutting down first... stopped
responding, crashed, or lost power unexpectedly"), a genuine abrupt failure and
not an orderly shutdown. The host's Task Manager showed memory at 92%+, with
DC01, the Windows 10 VM, and several host-side browser tabs all running.

Closing unneeded host applications and running only the two VMs needed for the
current step brought memory down to a safe range, and there were no more
crashes.

Event 41 together with high host memory pressure points to the host starving a
VM, not a problem inside the guest OS. That makes host Task Manager worth
checking before troubleshooting networking or configuration inside a VM that's
acting up. It also showed that keeping unused lab VMs (Elastic, Wazuh, Kali) off
during this phase isn't just a convenience. It's what keeps the build stable on
constrained hardware.

## Wrong Time Zone Caused Silent Kerberos Authentication Failures

A deliberate failed-login test (`test.employee1` with a wrong password,
repeated several times) produced the expected "incorrect password" error on the
Windows 10 client, but no evidence at all on DC01: no `4771`, `4776`, or `4625`
for that account. The domain secure channel (`nltest /sc_query`), DNS
resolution, and all the relevant ports (88, 389, 445) were confirmed healthy.

`Get-Date` on both machines showed the problem. Their clocks were roughly three
hours off from real-world time and from each other, and `Get-TimeZone` showed
both were still on `Pacific Standard Time` from the OS install defaults, not the
actual local time zone.

`Set-TimeZone -Id "Eastern Standard Time"` on both machines fixed the clock skew
right away, with no reboot needed. The underlying UTC clock had been correct the
whole time; only the displayed time zone was wrong.

Kerberos silently rejects requests when client and domain-controller clocks
differ by more than roughly 5 minutes, and that failure can look exactly like
"nothing happened" instead of an obvious error. Nothing gets logged on the DC
for a client whose clock is too far out to even start a valid exchange. A wrong
time zone is easy to miss because `Get-Date` looks self-consistent on each
machine on its own. Comparing clocks *between* machines, not just checking each
one, is what surfaces this kind of problem.

## DC01's Audit Policy Only Logged Successful Authentication, Not Failures

Even with the time zones fixed, another controlled failed login (`runas
/user:NIKOLA\test.employee1`, confirmed failing with error `1326`) still
produced no `4771` or `4776` on DC01, while successful logons for other
accounts kept appearing normally.

`auditpol /get /subcategory:"Kerberos Authentication Service"` and
`auditpol /get /subcategory:"Credential Validation"` both showed `Success` only.
Failure auditing had never been turned on for these two subcategories, even
though the general "Logon" subcategory on the Windows 10 client correctly showed
`Success and Failure`.

Running
`auditpol /set /subcategory:"Kerberos Authentication Service" /failure:enable`
and the same command for `Credential Validation` enabled failure logging
immediately. The next failed attempt produced a clean `4771` with the expected
failure code (`0x18`).

Windows Server's default audit policy doesn't turn on failure auditing evenly
across every authentication subcategory. Correct "Logon" auditing on a client
says nothing about "Kerberos Authentication Service" or "Credential Validation"
on the domain controller, because those are separate subcategories under
Account Logon that are toggled independently. When an event that should exist
never shows up, despite working connectivity, correct time sync, and an
authentication that really did fail, the audit policy itself is the next thing
to check directly with `auditpol /get`, not the network path.

---

# 13. Skills Practiced

Most of the build was core Windows infrastructure: deploying Windows Server
2022 in VirtualBox, installing Active Directory Domain Services and promoting a
domain controller, understanding why AD depends on its integrated DNS and
configuring the forwarder, and planning static versus DHCP addressing across
domain services. On top of that came OU, user, and security group
administration, and joining Windows to the domain, including troubleshooting
DNS, adapter priority, and the network profile/firewall category, then
validating domain authentication.

The SOC side covered configuring the Splunk Universal Forwarder on a domain
controller, collecting Windows Security, Directory Service, and DNS Server logs,
and searching identity events in SPL. That fed into interpreting Kerberos
pre-authentication failures, investigating privileged security group changes,
reasoning about severity and verdicts without overclaiming, and writing SOC
tickets with production follow-up plans.

The troubleshooting added its own skill set: diagnosing and rearming a Windows
evaluation license, troubleshooting a VirtualBox virtual NIC at the ARP level,
managing host resources and root-causing VM crashes (Kernel-Power Event 41),
diagnosing Kerberos time sensitivity across client and domain controller clocks,
and configuring Windows audit policy (`auditpol`) for Account Logon
subcategories. Underneath all of that was learning to tell domain-controller
identity evidence from endpoint-local evidence, and to recognize when a missing
event points to configuration rather than connectivity.

---

# 14. SOC and Interview Mapping

What this phase gives me is practical evidence that I can explain and
investigate enterprise identity fundamentals. Unusually, it also gives me an
equally strong set of real troubleshooting stories across licensing,
networking, logging, resource management, and authentication timing.

## Interview Summary

> I built an Active Directory lab with a Windows Server domain controller, DNS,
> domain users, groups, OUs, and a domain-joined Windows client. The client
> uses the domain controller for DNS, domain login was validated, and DC01's
> Security logs forward into Splunk through the Universal Forwarder.
>
> The build broke in a lot of instructive ways. I had to fix an expired
> evaluation license, a stuck virtual network adapter, a hidden file extension
> that silently broke log collection, a stale DHCP-assigned receiver IP, and
> host memory exhaustion that was crashing the VM. The most instructive was a
> Kerberos authentication failure that left zero evidence on the domain
> controller. I traced it through DNS, the secure channel, port connectivity,
> and clock synchronization before finding the real cause: a wrong time zone,
> combined with a domain controller audit policy that only logged successful
> authentication, not failures.
>
> With that fixed, I investigated a Kerberos pre-authentication failure and a
> privileged group membership change using events 4771 and 4728, and wrote
> evidence-based verdicts for both. The main lesson: domain identity evidence
> lives on the domain controller, endpoint behavior lives on the client, and an
> event that *should* exist but doesn't is itself a clue pointing at
> configuration, not just connectivity.

---

# 15. Scope Boundaries

This phase did **not** cover advanced Active Directory attack simulation. Those
are saved for later phases: password spraying at attack-simulation scale,
Kerberoasting, AS-REP roasting, BloodHound collection and attack-path analysis,
Pass-the-Hash, DCSync, Group Policy abuse, credential dumping, and EDR
investigation of identity-driven endpoint compromise.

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
| Eight real-world infrastructure issues diagnosed and resolved | Complete |

---

# 17. Final Phase 10 Outcome

The core Active Directory foundation for Track 3 is in place. The lab now has a
working Windows Server domain controller, private domain DNS, organized
identities and systems, a domain-joined Windows endpoint, and centralized DC01
event visibility in Splunk.

The most important professional lesson came from the hardest troubleshooting
chain of the build. An event that *should* exist can be missing for reasons that
have nothing to do with connectivity. Clock skew and audit policy can silently
stop evidence from ever being generated, even when every network path is
confirmed healthy.

```text
Know the authentication path
  -> Search the correct system
  -> Review the correct event IDs
  -> If expected evidence is missing, question configuration, not just connectivity
  -> Add account, source, actor, and change context
  -> Assign a defensible verdict
```

## Up Next - Phase 11

Next comes controlled identity attack and detection practice against the AD
lab: safely investigating password attacks, suspicious domain authentication,
Kerberos-related activity, and identity attack paths without overclaiming
compromise.
