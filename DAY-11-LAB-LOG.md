# Phase 11 Detailed Lab Log - AD Attack Simulation and Alert Triage

## Status

**Completed - October 5, 2026**

**Track 3 - Endpoint and Identity Investigation**

## Completion Summary

With the Active Directory environment from Phase 10 in place, this phase put it
to work: five identity-focused security scenarios, each generated on purpose
and then investigated as if it had shown up unexpectedly. The activity covered
controlled authentication failures, a risky AS-REP roastable service-account
setting, a Kerberos service ticket request for a lab SPN, a privileged Domain
Admins membership change, and domain-enumeration commands run from the joined
Windows 10 workstation.

The resulting DC01 and endpoint telemetry was investigated in Splunk. For each
scenario I wrote down what the events proved, what production context would
still need checking, and an evidence-safe verdict. Everything was deliberate
and controlled. No real compromise, password cracking, credential theft,
malware execution, or domain takeover occurred.

Along the way, a real telemetry-pipeline fault had to be diagnosed before any
Scenario 5 evidence would show up in Splunk. The Sysmon input on the
workstation forwarder was set to `current_only = 1`, so process-creation events
generated before the forwarder's live watch window were never shipped. Section
9.3 covers it.

### Final Deliverables

| Requirement | Result |
|---|---|
| Password spray simulation | Investigated Kerberos pre-authentication failures (4771) across three users from one source |
| AS-REP roastable condition | Created and documented `svc_legacy` with `DoesNotRequirePreAuth=True` |
| Kerberoast-relevant telemetry | Generated and investigated Event ID 4769 for lab SPN `HTTP/webapp.nikola.local` |
| Privileged group change | Detected addition and removal of a user from Domain Admins (4728/4729) |
| AD enumeration | Reviewed Sysmon process and command-line evidence (Event ID 1 + 22) from the workstation |
| Investigation platform | Splunk using DC01 and Windows endpoint telemetry |
| Analyst documentation | Five SOC-style assessments plus two formal mini-tickets with verdicts and follow-up |

---

# 1. Objective

Building Active Directory was Phase 10. This phase was about the work that
comes after identity alerts start appearing:

```text
Generate controlled identity activity
  -> Locate the correct telemetry
  -> Establish actor, target, host, and timeline
  -> Decide what the evidence proves
  -> Identify what remains unknown
  -> Assign severity and verdict
  -> Recommend validation or escalation steps
```

The target was to detect, triage, and document five Active Directory security
scenarios without overclaiming compromise.

---

# 2. Lab Environment

After the host-memory crashes in Phase 10, only the systems needed for each step
were powered on at any one time. DC01 plus Splunk handled the DC-sourced
scenarios, and the workstation plus Splunk (or DC01 plus workstation) handled
the endpoint scenario, instead of all three running continuously. Even so, the
workstation failed to boot once when three VMs plus host apps were open
together, consistent with the Phase 10 host-RAM ceiling (Section 9.2).

| System | Role | Key evidence |
|---|---|---|
| `DC01` | Windows Server 2022 domain controller and DNS (`192.168.56.10`, static) | Security events, Kerberos events, account changes, group changes |
| `DESKTOP-BN86O9N` | Windows 10 domain workstation (`192.168.56.114`, DHCP host-only) | User activity, Sysmon process creation, command-line evidence |
| `splunk-soc` | Splunk Enterprise (`192.168.56.117`, DHCP host-only) | Central search, timeline review, field comparison, ticket evidence |
| `nikola.local` | Private lab domain (NetBIOS `NIKOLA`) | Controlled users, service accounts, groups, and authentication |

Lab identities used this phase:

| Account | SID RID | Notes |
|---|---|---|
| `NIKOLA\Administrator` | `-500` | Built-in |
| `NIKOLA\soc.analyst1` | `-1104` | Standard user, member of `SOC Analysts` (RID `-1107`) |
| `NIKOLA\helpdesk.user1` | `-1105` | |
| `NIKOLA\test.employee1` | `-1106` | |
| `NIKOLA\svc_legacy` | `-1111` | Service account created this phase |
| `NIKOLA\svc_web` | `-1112` | Service account created this phase |

Well-known RIDs that come up throughout: `-500` built-in Administrator, `-512`
Domain Admins, `-519` Enterprise Admins.

All of the scenarios were generated inside the isolated lab, and that context
shaped the final verdicts. Each one was still analyzed as if it had landed
unexpectedly in a production SOC queue.

---

# 3. Pre-Flight Verification (Phase 10 Lessons Applied)

Two things cost the most time in Phase 10: time-zone alignment (Kerberos skew)
and audit-policy coverage. Both are the first suspects when an expected event
goes missing, so both got checked before any attack activity.

On DC01:

```powershell
Get-TimeZone | Select-Object Id
Get-Date
auditpol /get /subcategory:"Kerberos Authentication Service","Credential Validation","Kerberos Service Ticket Operations","Security Group Management","User Account Management"
```

Everything was already in order, so no changes were needed:

| Check | Result |
|---|---|
| Time zone / clock | `Eastern Standard Time`, clock correct (no Kerberos skew risk) |
| Kerberos Authentication Service | **Success and Failure** |
| Credential Validation | **Success and Failure** |
| Kerberos Service Ticket Operations | **Success** |
| Security Group Management | **Success** |
| User Account Management | **Success** |

With all five subcategories covered, any event that went missing later would
point to a new fault, not leftover Phase 10 config. That paid off in Scenario
5, where the missing telemetry turned out to be a forwarder input problem
rather than an audit-policy gap.

---

# 4. Scenario 1 - Password Spray Simulation

## Activity Generated

From `DESKTOP-BN86O9N`, `runas` with deliberately wrong passwords produced
failed authentication attempts against three NIKOLA users, repeated over a
short window to look like spray behavior:

```text
runas /user:NIKOLA\soc.analyst1 cmd
runas /user:NIKOLA\helpdesk.user1 cmd
runas /user:NIKOLA\test.employee1 cmd
```

Each one returned `error 1326` (logon failure). Repeating the set gave the
pattern of one source testing several accounts in a tight window.

## Evidence Observed

| Field | Value |
|---|---|
| Host | `DC01` |
| Event ID | `4771` (Kerberos pre-authentication failed), seven events total |
| Kerberos service | `krbtgt/NIKOLA` |
| Target users | `soc.analyst1` (×3), `helpdesk.user1` (×2), `test.employee1` (×2) |
| Failure code | `0x18`, consistent with an incorrect password |
| Source | `Client Address: ::ffff:192.168.56.114` (the workstation) on all seven |
| Window | Approximately 13:48 to 13:53 (~5 minutes) |

## Investigation Search

```spl
index=* host=DC01 (EventCode=4771 OR EventCode=4776 OR EventCode=4625)
| table _time host EventCode Account_Name Account_Domain src_ip Workstation_Name Failure_Code _raw
| sort - _time
```

## Field-Extraction Note

`src_ip` and `Workstation_Name` came back blank, but the source wasn't actually
unknown. For Kerberos 4771 the origin sits in the raw event as `Client
Address`, which Splunk's default field extraction doesn't map to `src_ip`, so
the source was read from `_raw`. That's the Phase 10 lesson (read the raw event
before trusting normalized fields) showing up again, and it came back in
Scenarios 3 and 4 too.

## SOC Assessment

The evidence shows seven 4771 failures (`0x18`) against three accounts from a
single source inside ~5 minutes, a pattern consistent with password spraying.
It doesn't show a successful logon afterwards, a recovered password, or a
compromised account.

Why it could be malicious: one source failing authentication across several
accounts in a short window is what a spray looks like, trying a common password
across many users to stay under per-account lockout. The known lab context is
that the source is the lab workstation and the failures were generated
deliberately with `runas`.

**Verdict:** Suspicious by behavior, benign by controlled lab context.

**Production follow-up:** Confirm the source host and owner, count all targeted
accounts, check whether any are privileged, look for a successful logon from
`192.168.56.114` after the failures, correlate with MFA/identity-provider logs,
and watch for follow-on activity.

---

# 5. Scenario 2 - AS-REP Roastable Account Configuration

## Activity Generated

The service account `svc_legacy` was created with Kerberos pre-authentication
disabled, producing the `DoesNotRequirePreAuth=True` condition that makes an
account AS-REP roastable.

It took two steps because of the domain password policy (Section 9.1). The
first `New-ADUser` failed complexity and left a disabled, passwordless shell
behind. From there I set a compliant password, enabled the account, and applied
the risky flag:

```powershell
Set-ADAccountPassword -Identity svc_legacy -Reset -NewPassword (Read-Host -AsSecureString "Set password")
Enable-ADAccount -Identity svc_legacy
Set-ADAccountControl -Identity svc_legacy -DoesNotRequirePreAuth $true
Get-ADUser svc_legacy -Properties DoesNotRequirePreAuth,Enabled | Select-Object Name,Enabled,DoesNotRequirePreAuth
```

Final state confirmed: `Enabled : True`, `DoesNotRequirePreAuth : True`.

## Evidence Observed

The two-step creation left a complete account lifecycle in the telemetry:

| Event | Meaning | Detail |
|---|---|---|
| `4720` | User account created (the disabled shell) | New UAC `0x211`, `Account Disabled`, Password Last Set `<never>` |
| `4724` | Password reset attempt | |
| `4738` | User account changed | Password Last Set now populated |
| `4722` | User account enabled | UAC `0x211 -> 0x210` |
| `4738` | User account changed | UAC `0x210 -> 0x10210`, plain text: `'Don't Require Preauth' - Enabled` |

Every event: actor (Subject) `NIKOLA\Administrator` (RID `-500`), target
`svc_legacy` (RID `-1111`), source `DC01`.

## Investigation Search

```spl
index=* host=DC01 ("svc_legacy" OR "Legacy App Service")
| table _time host EventCode Account_Name Account_Domain _raw
| sort - _time
```

## Field-Extraction Note

The flattened `Account_Name` column stacked two values, `Administrator` and
`svc_legacy`, because 4738-family events carry both a **Subject** (who made the
change) and a **Target** (who was changed). Telling them apart means reading
`_raw`, not the column. That actor-vs-target split shows up in every
account-management event.

## SOC Assessment

The evidence proves `Administrator` created, enabled, and modified `svc_legacy`
so Kerberos pre-authentication is no longer required (UAC `0x10210`). The
account is now AS-REP roastable. It doesn't prove anyone requested AS-REP
material, captured a hash, or cracked a password, and the account wasn't
compromised. This is evidence of exposure, not exploitation.

Why it could be malicious: an attacker who can modify an account may turn off
pre-auth on purpose to make it roastable, then request AS-REP data and crack it
offline. Here the lab administrator made the change deliberately to create the
condition for study.

**Verdict:** Risky configuration documented; benign lab simulation.

**Production follow-up:** Confirm whether disabling pre-auth is actually
required (it rarely is), re-enable it, rotate the service-account password,
verify ownership and privilege level, and monitor Kerberos AS-REQ activity
(4768) for the account.

---

# 6. Scenario 3 - Kerberoast-Relevant Service Ticket Request

## Activity Generated

On DC01, `svc_web` was created (compliant password on the first try) and given
an SPN:

```text
HTTP/webapp.nikola.local
```

```powershell
setspn -S HTTP/webapp.nikola.local NIKOLA\svc_web
setspn -L NIKOLA\svc_web
```

Then, from `DESKTOP-BN86O9N` as `NIKOLA\soc.analyst1`, cached tickets were
purged and a fresh service ticket requested for the SPN:

```cmd
klist purge
klist get HTTP/webapp.nikola.local
```

`klist get` reported the ticket cached successfully. The service ticket (#1 in
the cache) came back with encryption type **RSADSI RC4-HMAC(NT)**, `Kdc Called:
DC01.nikola.local`.

## Evidence Observed

| Field | Value |
|---|---|
| Service account | `svc_web` (SID RID `-1112`) |
| SPN | `HTTP/webapp.nikola.local` |
| Event ID | `4769` |
| Requesting account | `soc.analyst1@NIKOLA.LOCAL` |
| `Ticket_Encryption_Type` | `0x17` (RC4-HMAC) - matches the `klist` output |
| `Failure Code` | `0x0` (ticket issued) |
| Client address | `::ffff:192.168.56.114` (in `_raw`) |
| Source | `DC01` |

## Investigation Search

```spl
index=* host=DC01 EventCode=4769 ("HTTP/webapp.nikola.local" OR "svc_web" OR "webapp")
| table _time host EventCode Account_Name Service_Name Ticket_Encryption_Type Ticket_Options src_ip _raw
| sort - _time
```

## Why the RC4 Ticket Matters

The `0x17` (RC4-HMAC) encryption type is what makes this a realistic
Kerberoasting scenario. RC4 service tickets are derived from the service
account's NTLM password hash and crack far faster offline than AES, which is
exactly why Kerberoasting attackers ask for them. `svc_web` is a plain user
account with an SPN and no AES enforcement, the common real-world weak setup,
so the ticket came back RC4. In a hunt, filtering 4769 for
`Ticket_Encryption_Type=0x17` against service accounts finds this exact
combination.

## SOC Assessment

The evidence proves `soc.analyst1` requested a Kerberos service ticket (4769)
for SPN account `svc_web` from `192.168.56.114`, and it was issued with RC4
(`0x17`). That's Kerberoast-relevant telemetry at the request stage. It doesn't
show a ticket being exported, offline cracking, a recovered service-account
password, or any compromise. A single 4769 is a request, not exploitation.

Why it could be malicious: RC4 service tickets can be cracked offline, and the
signature to watch for is one user requesting many SPN tickets, especially RC4,
in a short window. Here it was a single deliberate `klist get` against one lab
SPN, not a burst across many.

**Verdict:** Kerberoast-relevant telemetry detected; benign lab simulation.

**Production follow-up:** Validate the requesting user and host, look for
bursts of 4769s across many distinct SPNs from one source, prioritize `0x17`
(RC4) requests, confirm whether the service account is privileged, and search
for suspicious authentication or lateral movement after the request. Longer
term, set AES on service accounts and use gMSAs to make RC4 roasting less
viable.

---

# 7. Scenario 4 - Domain Admins Group Membership Change

## Activity Generated

On DC01, `test.employee1` went into Domain Admins and came straight back out,
creating a high-impact identity event with a known start and end state:

```powershell
Add-ADGroupMember -Identity "Domain Admins" -Members test.employee1
Get-ADGroupMember -Identity "Domain Admins" | Select-Object Name
Remove-ADGroupMember -Identity "Domain Admins" -Members test.employee1 -Confirm:$false
Get-ADGroupMember -Identity "Domain Admins" | Select-Object Name
```

The first membership list included `Test Test One` (the display name for
`test.employee1`); the second was back to `Administrator` only, confirming the
full add-then-remove cycle.

## Evidence Observed

| Field | Value |
|---|---|
| `4728` | Member added to a security-enabled global group - 14:54:37 |
| `4729` | Member removed from a security-enabled global group - 14:54:46 |
| Membership window | **~9 seconds** |
| Actor (Subject) | `Administrator` (SID RID `-500`) |
| Target (Member) | `test.employee1` (SID RID `-1106`, resolved to full DN `CN=Test Test One,OU=Users,OU=SOC-Lab,DC=nikola,DC=local`) |
| Group | `Domain Admins` (SID RID `-512`) |
| Source | `DC01` |

The `-1106` member SID matches `test.employee1` from the Scenario 1 events.
That's the SID-to-account correlation an analyst does when the Member field
reports a SID instead of a friendly name.

## Investigation Search

```spl
index=* host=DC01 (EventCode=4728 OR EventCode=4729) "Domain Admins"
| table _time host EventCode Account_Name Account_Domain Group_Name Security_ID _raw
| sort - _time
```

## SOC Assessment

The evidence proves `Administrator` added `test.employee1` to Domain Admins at
14:54:37 and removed it at 14:54:46, a 9-second privileged window bracketed by
4728/4729. It doesn't show why the change was made, whether it was authorized,
or whether the target did anything with the access during those 9 seconds. The
events mark the edges of the window; they don't reveal what happened inside it.

Why it could be malicious: Domain Admins grants broad administrative control,
and brief add/remove cycles are a known attacker pattern (elevate, act, clean
up) used to shrink the exposure window and slip past point-in-time membership
audits. The short duration makes it more worth checking, not less. Here it was
a deliberate add-then-remove by the lab administrator, with no privileged
action in between.

**Verdict:** High severity by potential impact; benign lab simulation by known
context.

**Production follow-up:** Validate an approved change record, confirm the actor
was authorized to modify Domain Admins, verify the removal completed, review
the target account's logons and activity during the membership window, and
search for administrative actions (new accounts, GPO changes, DCSync-style
activity) tied to that account in the same timeframe.

---

# 8. Scenario 5 - AD Enumeration and Reconnaissance

## Activity Generated

From `DESKTOP-BN86O9N` as `NIKOLA\soc.analyst1`, a set of domain discovery and
enumeration commands:

```text
whoami /all
nltest /domain_trusts
nltest /dsgetdc:nikola.local
setspn -T nikola.local -Q */*
```

## Evidence Observed (Final, Correct Capture)

| Field | Value |
|---|---|
| Host | `DESKTOP-BN86O9N` |
| Source | Sysmon `Microsoft-Windows-Sysmon/Operational` channel |
| Event ID `1` (Process Create) | `whoami.exe`, `nltest.exe` (×2), `setspn.exe` |
| Event ID `22` (DNS Query) | `setspn.exe`'s LDAP SRV lookups |
| User / integrity | `NIKOLA\soc.analyst1`, `IntegrityLevel: Medium` (standard, non-elevated) |
| Parent | `ParentImage: powershell.exe`, `ParentUser: NIKOLA\soc.analyst1` |
| Command line | Full `CommandLine` captured for every process, including `setspn -T nikola.local -Q */*` |

## Investigation Search

```spl
index=* host=DESKTOP-BN86O9N earliest=-15m ("whoami" OR "nltest" OR "setspn" OR "domain_trusts")
| table _time host EventCode Image CommandLine ParentImage User _raw
| sort - _time
```

## Commands Failed - Evidence Still Complete

Several commands in the final capture didn't return data. `nltest /dsgetdc`
gave `1355 ERROR_NO_SUCH_DOMAIN`, and `setspn` gave `0x51 Server Down /
ldap_connect`. The Sysmon Event 22 records show why: DNS queries for
`_ldap._tcp.nikola.local` returned `QueryStatus 9003` (name resolution failure)
from that shell. These are the same RPC/LDAP/DNS failures the lab has run into
before.

The process-creation evidence is complete regardless. Event 1 captured the full
command line and process tree for every attempt. That's the core Scenario 5
lesson in practice: a command can fail to get any data and still leave full,
security-relevant endpoint evidence. An analyst sees the intent, a standard user
running domain-trust and SPN enumeration, whether or not the commands worked.
Event 1 shows the command; Event 22 backs up the failed resolution behind it.

## Link Back to Scenario 3

`setspn -T nikola.local -Q */*` is forest-wide SPN enumeration, the
reconnaissance step that comes before Kerberoasting. In the first
(admin-context) run, which did resolve, the output listed `CN=svc_web ...
HTTP/webapp.nikola.local` among the domain SPNs. That's the exact Kerberoast
target from Scenario 3, so Scenario 5's recon and Scenario 3's ticket request
are two stages of the same attack chain.

## SOC Assessment

The evidence proves that a standard (Medium integrity) user, `soc.analyst1`,
ran user-context, domain-trust, DC-location, and forest-wide SPN enumeration
from `DESKTOP-BN86O9N`, all parented to `powershell.exe`. Full command-line and
process-tree evidence exists even though several commands failed. It doesn't
show compromise, credential theft, or any follow-on action. Discovery commands
are reconnaissance signals, not exploitation.

Why it could be malicious: this command set is textbook early AD
reconnaissance, and the `setspn` enumeration in particular is how an attacker
finds service accounts to Kerberoast. Here the analyst ran it deliberately, from
a standard-user account in an isolated lab, with no follow-on exploitation.

**Verdict:** Suspicious by behavior, benign by controlled lab context.

**Production follow-up:** Validate the user's role and whether this fits their
job, inspect the parent process and full session, enumerate all related
commands in the window, and hunt for follow-on activity: 4769 requests
(especially RC4) from the same user/host, privileged group changes, PowerShell
download/execution, or lateral movement.

---

# 9. Troubleshooting and How I Fixed It

## 9.1 Password Complexity Blocked `svc_legacy` Creation (and left a shell)

The first `New-ADUser` for `svc_legacy` failed with
`ADPasswordComplexityException` because the password was too short. Worse, the
failure didn't abort cleanly. It left a **disabled, passwordless account
shell**, so the next two attempts failed with "already exists".

Re-creating it would have been the wrong move. `Get-ADUser` showed the real
state (`Enabled : False`), and I finished configuring the existing object
instead: `Set-ADAccountPassword` (compliant password) -> `Enable-ADAccount` ->
`Set-ADAccountControl -DoesNotRequirePreAuth $true`. As a bonus, the two-step
creation left a more complete telemetry trail (4720/4724/4738/4722/4738). When
an account unexpectedly "already exists", check its actual state before
assuming creation failed outright.

## 9.2 Workstation Would Not Boot (Host RAM)

The Windows 10 VM crashed on start while DC01, Splunk, and host apps were all
open. Same host-memory exhaustion as Phase 10 (Kernel-Power / 90%+ host RAM).

Running only the two VMs needed per step and closing host-side apps fixed it.
It also confirmed something useful about the forwarder/queue model: shutting
down a source VM after its events are forwarded doesn't lose data, because
events already on `splunk-soc` persist independently of the source.

## 9.3 Scenario 5 Telemetry Missing From Splunk - Sysmon `current_only = 1`

After the Scenario 5 commands ran, the endpoint search came back empty. A
broader check (`stats count by host`, then any `*Sysmon*`/4688 across the whole
deployment) also found nothing, which meant no process-creation telemetry was
reaching Splunk from any host. That's a data-path fault, not a search error.

The diagnosis went source first, then config, then path. The search host string
was the real hostname (letter `O`, not zero), and a broad search with no host
filter still returned nothing, so it wasn't a typo. On the workstation,
`.\splunk status` showed `SplunkForwarder: Running`, so the forwarder wasn't
dead either. Two small snags there: `splunk` had to be run as `.\splunk`,
because PowerShell won't run programs from the current directory without the
prefix, and the CLI login failed because the webapp/Enterprise credentials are
a separate store from the forwarder's own admin account.

Reading the config files directly needed no login at all. `outputs.conf`
pointed at `192.168.56.117:9997`, and `ip addr` confirmed `splunk-soc` was still
on `192.168.56.117`, so the destination was right and DHCP drift was ruled out.
The other channels (Security/System/Application) were forwarding fine, which
fit with every DC01 scenario working.

`inputs.conf` held the answer. The Sysmon stanza had `current_only = 1`, while
Security/System/Application had `current_only = 0`. With `current_only = 1`,
the forwarder only ships events written while it's actively watching and
doesn't read back anything generated before that watch window. The commands had
run before the forwarder's current window (across all the boot/crash/restart
churn), so those Sysmon events were skipped.

The fix was to re-generate the activity live, with the forwarder already
running and watching. The new events landed inside the watch window and
forwarded immediately. Setting `current_only = 0` on the Sysmon stanza so it
would backfill was the config-level alternative, but it wasn't needed.
Re-generating the activity under the right conditions was the lower-risk fix
compared with re-engineering collection.

## 9.4 Scenario 5 Captured Under the Wrong Actor (Elevated Shell)

The first *successful* capture showed `User: NIKOLA\Administrator`,
`IntegrityLevel: High`. My PowerShell window was elevated, not the standard
`soc.analyst1` the scenario was supposed to model. That matters: the whole point
of Scenario 5 is a *standard* user running recon unexpectedly, and admin recon
is far more routine, so the actor changes the finding.

A new non-elevated shell as the standard user
(`runas /user:NIKOLA\soc.analyst1 powershell`) and a re-run fixed it. The final
capture shows `User: NIKOLA\soc.analyst1`, `IntegrityLevel: Medium`, the
correct actor. Both runs are still in the index, which makes a useful contrast:
identical commands, two integrity levels, two actors. Before generating
actor-sensitive telemetry, confirm the shell's user context with the first line
of `whoami` (SID RID `-1104` vs `-500`).

## 9.5 General Lesson

When an expected event is missing, there's an order to checking. Start with the
right data source and host, including the exact host spelling. Then make sure
the service or forwarder is actually running, and that the forwarding
destination is right and hasn't been broken by a DHCP-drifted IP. Next comes the
input configuration, including `current_only`, which silently skips
pre-existing events even when the channel is enabled and the pipeline is
healthy. After that, the audit policy needed to create the event (ruled out in
pre-flight here), the search time range, and finally the raw event before
trusting normalized fields.

---

# 10. Analyst Decision Framework Used

Each scenario went through the same questions:

1. What activity occurred?
2. Which user, host, account, service, or group was involved?
3. What does the evidence directly prove?
4. What does the evidence not prove?
5. Why could the behavior be malicious?
6. What known lab context explains it?
7. What would a production SOC validate next?
8. Should the event be closed, monitored, tuned, or escalated?

Sticking to those questions kept the write-up from treating every suspicious
event as a confirmed incident, and it kept the actor and context caveats
(Scenario 5) out in the open instead of buried.

---

# 11. SOC Mini-Tickets

Two scenarios got written up as formal analyst tickets in the Phase 10 style.

## Mini-Ticket 01 - Possible Password Spray

**Title:** Multiple Kerberos Pre-Authentication Failures Across Several Users
From One Source
**Severity:** Medium
**Event source:** DC01 Security Log forwarded into Splunk
**Event ID:** `4771` - Kerberos pre-authentication failed

**Evidence:** DC01 recorded seven 4771 failures within roughly five minutes
against three accounts (`soc.analyst1`, `helpdesk.user1`, and `test.employee1`),
all with failure code `0x18` (bad password) and all from `Client Address
192.168.56.114` (`DESKTOP-BN86O9N`). The source was read from the raw event,
since 4771 doesn't populate `src_ip` by default.

**Assessment:** One source failing authentication across multiple accounts in a
short window is the defining shape of a password spray. The targets include a
standard user, a helpdesk account, and a SOC analyst account, and none showed a
successful logon afterwards in the window. The source is the known
domain-joined workstation and the activity matches deliberate controlled
testing, but the pattern itself is exactly what should be investigated before
that context is confirmed.

**Decision:** Close as benign lab activity.

**Production follow-up:**

1. Confirm the source host and its owner via DHCP lease / asset records at the
   event timestamps.
2. Count all accounts targeted from that source across a wider window to size
   the spray.
3. Flag whether any targeted account is privileged.
4. Check for any successful Kerberos TGT/service ticket (`4768`/`4769`) from the
   source shortly after the failures.
5. Correlate with MFA / identity-provider logs for the same accounts.

## Mini-Ticket 02 - Domain Admins Membership Change

**Title:** `test.employee1` Added To and Removed From Domain Admins Within 9
Seconds
**Severity:** High
**Event source:** DC01 Security Log forwarded into Splunk
**Event ID:** `4728` (add) / `4729` (remove) - security-enabled global group

**Evidence:** DC01 recorded `NIKOLA\Administrator` (SID `-500`) adding
`test.employee1` (SID `-1106`) to `Domain Admins` (SID `-512`) at 14:54:37, then
removing the same account at 14:54:46, a ~9-second membership window.

**Assessment:** Any Domain Admins membership change is high-impact because it
can hand over complete administrative control of the domain. The brief
add/remove window stands out: it's a plausible automated or administrative
pattern, and also a known attacker technique (elevate, act, clean up) built to
dodge point-in-time membership audits. The short duration raises, not lowers,
the need to find out what happened during the window. Here the actor is the
known top-level admin and the context is controlled lab testing, but the event
type has to stay fully visible rather than suppressed, so an unauthorized actor
doing the same thing later would still stand out.

**Decision:** Close as benign lab activity.

**Production follow-up:**

1. Confirm the change matches an approved change/access request.
2. Verify the actor was authorized to modify Domain Admins specifically.
3. Confirm the removal actually completed (membership returned to baseline).
4. Review the target account's logons and any privileged actions during the
   9-second window (new accounts, GPO changes, DCSync-style replication).
5. Review the actor account's other recent activity for anything inconsistent
   with normal admin behavior.

---

# 12. Interview-Ready Summary

> Phase 11 used my Active Directory lab to simulate and investigate five
> identity-focused security scenarios: password-spray-style failed
> authentication, an AS-REP roastable service account, Kerberoast-relevant
> service-ticket telemetry, a controlled Domain Admins membership change, and AD
> enumeration commands from a domain workstation. The investigation ran in
> Splunk on DC01 Windows Security events (4771, 4720/4722/4724/4738, 4769, 4728,
> 4729) and Sysmon endpoint telemetry (Event 1 process creation, Event 22 DNS
> query).
>
> For each scenario I wrote down what the evidence proved, what it didn't,
> severity, the likely false-positive context, and what a real SOC would check
> before escalating or closing it.
>
> Two problems along the way taught me as much as the scenarios. A Sysmon
> forwarder input set to `current_only = 1` was silently skipping events that
> existed before the forwarder started watching, and one capture had been
> generated under the wrong user context. That second one is why I now check the
> actor and integrity level before trusting any telemetry.

---

# 13. Phase 11 Outcome

Phase 11 is complete.

Coming out of it, I can spot a password-spray pattern in domain authentication
telemetry (4771, `0x18`, one source and many accounts) and explain why an
AS-REP roastable account (`DoesNotRequirePreAuth`, UAC `0x10210`) is a risk
without claiming it was compromised. Event 4769 investigations now come with an
understanding of why the RC4 (`0x17`) encryption type matters, and privileged
group changes get triaged with 4728/4729, sorting actor from target from group
by SID (`-500` / `-1106` / `-512`).

On the endpoint side, AD discovery commands can be reviewed from Sysmon process
and command-line evidence, even when the commands themselves failed. Just as
important is keeping suspicious behavior separate from a confirmed incident,
tracing a telemetry gap down to a specific forwarder input setting instead of
assuming an attack produced no evidence, and writing evidence-safe verdicts with
practical production follow-up.

## Up Next

**Phase 12 - Endpoint / EDR Investigation with Wazuh, Sysmon, and
Defender-Style Telemetry**

The next phase moves from domain identity events to process trees, device
timelines, persistence evidence, endpoint scoping, and containment decisions.
The `current_only` lesson carries straight over: before concluding an endpoint
technique produced no evidence, confirm the collecting channel is both enabled
and configured to ship the events in question.
