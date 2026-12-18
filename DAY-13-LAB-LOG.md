# Phase 13 Detailed Lab Log - IAM, Hardening, and Least Privilege

## Status

**Completed - October 7, 2026**

**Track 3 - Endpoint and Identity Investigation**

> **Erratum (Nov 30, 2026):** the IAM-11 change in Section 7.5 was logged
> but did not apply. It was found and re-applied during Phase 14. See the
> note at the end of Section 7.5.

## Completion Summary

This phase was a defensive identity and access management review of the
`nikola.local` Active Directory lab. The plan was simple: pull the live state
of everything that decides who can do what, rate it, fix what was safe to fix,
and leave the risky changes for a proper change process. That meant domain
accounts, privileged group membership, service-account settings, Kerberos
pre-authentication, SPNs, sign-in context, the domain password and lockout
policy, and local Administrators membership on the Windows 10 endpoint.

The review came out at **11 findings**, all rated against this domain's real
accounts and settings. Nine individual
configuration changes went in across six remediation areas, each with a
before/after check. Five items were documented for controlled change instead
of being changed casually.

Two results stood out.

The first was about policy durability. The domain password and lockout
settings were also defined in the Default Domain Policy GPO, so a direct
`Set-ADDefaultDomainPasswordPolicy` change would have passed an immediate
re-query and then been overwritten on a later Group Policy refresh. The GPO
report confirmed it, so the change was made in the GPO, and both the effective
policy and the GPO source were validated.

The second was a documentation discrepancy. The Phase 10 log records
`helpdesk.user1` being added to `IT Admins`, but AD replication metadata shows
the live group has never held a member and was never rolled back. That is
recorded as a documentation-integrity note, along with the evidence needed to
close it.

No production systems or real user data were involved. The review established
configuration exposure. It did not prove credential theft, Kerberos ticket
abuse, unauthorized administrator use, or compromise.

### Final Deliverables

| Requirement | Result |
|---|---|
| Active Directory account review | All 8 domain user accounts reviewed for enabled status, `PasswordNeverExpires`, `DoesNotRequirePreAuth`, SPNs, `LastLogonDate`, `PasswordLastSet`, and `AdminCount` |
| Privileged access review | 11 privileged and custom groups enumerated recursively; built-in `Administrator` is the only privileged member |
| Kerberos and service-account review | Pre-auth exposure, SPN exposure, non-expiring passwords, and real-time `lastLogon` confirmed for `svc_legacy` and `svc_web` |
| Domain policy review | Effective policy, fine-grained policies, and the Default Domain Policy GPO source all checked |
| Endpoint privilege review | `DESKTOP-BN86O9N` local Administrators and local accounts reviewed |
| Findings register | 11 findings with risk, evidence, recommendation, lab action, and status |
| Safe remediation | 9 changes across 6 areas, each validated before and after |
| Change-control judgment | 5 access-sensitive or service-dependent items documented, not changed |

---

# 1. Objective

The point of this phase was to practice the hardening workflow a
cybersecurity analyst is expected to run:

```text
Define the review scope
  -> Collect current identity and policy settings
  -> Identify unnecessary or risky access
  -> Assign risk based on likelihood and impact
  -> Separate safe fixes from disruptive changes
  -> Apply and validate approved lab changes
  -> Document remaining risk and production recommendations
```

Nothing was attacked here. This was a configuration and access review.

---

# 2. Lab Environment

Every finding in this review is based on the live state of this domain,
collected before anything was rated. No accounts were created just so they
could be remediated.

| System | Role | Address |
|---|---|---|
| DC01 | Windows Server 2022 domain controller, `nikola.local` / `NIKOLA`, PDC Emulator | 192.168.56.10 (static) |
| windows10victim | `DESKTOP-BN86O9N`, domain-joined endpoint | 192.168.56.114 |

Only DC01 and the workstation were powered on, following the Phase 10/11
two-VM rule for host RAM. Splunk wasn't needed.

---

# 3. Pre-Flight and Rollback Point

Since this phase touches domain policy and accounts, a rollback point came
first: a snapshot named `Phase13-Pre-IAM-Review` on both DC01 (21:20) and
windows10victim, taken before any change.

DC01 pre-flight results:

| Check | Result |
|---|---|
| Shell identity | `nikola\administrator` on `DC01` |
| Time zone and clock | Eastern Standard Time, clock correct (Phase 10 issue #6 check) |
| Host-only IP | 192.168.56.10, unchanged |
| AD module and domain | Loaded; `nikola.local`, NetBIOS `NIKOLA`, PDC Emulator `DC01.nikola.local` |
| Evaluation licence (`slmgr /dlv`) | Initial grace period, 3,110 minutes remaining, 5 rearms left |

The licence check is there because an expired grace period caused DC01's
silent shutdowns in Phase 10. There was enough time left for the phase, so I
didn't rearm mid-phase; it's tracked for the next session.

![DC01 pre-flight: identity, Eastern time, host-only IP, domain, and 3,110 minutes of evaluation grace left (licence identifiers redacted)](images/day13/01-dc01-preflight.png)
*DC01 pre-flight: identity, Eastern time, host-only IP, domain, and 3,110 minutes of evaluation grace left (licence identifiers redacted)*

---

# 4. Collection

## 4.1 Domain User Accounts

```powershell
Get-ADUser -Filter * -Properties Enabled,PasswordNeverExpires,DoesNotRequirePreAuth,ServicePrincipalName,LastLogonDate,PasswordLastSet,AdminCount |
  Select-Object SamAccountName,Enabled,PasswordNeverExpires,DoesNotRequirePreAuth,
    @{n='SPN';e={$_.ServicePrincipalName -join ';'}},LastLogonDate,PasswordLastSet,AdminCount |
  Sort-Object SamAccountName | Format-Table -AutoSize | Out-String -Width 300
```

| Account | Enabled | PwdNeverExpires | NoPreAuth | SPN | LastLogonDate | PasswordLastSet | AdminCount |
|---|---|---|---|---|---|---|---|
| Administrator | True | **True** | False | | 9/25/2026 | 9/18/2026 | 1 |
| Guest | False | True | False | | | | |
| helpdesk.user1 | True | False | False | | *(blank)* | 9/29/2026 | |
| krbtgt | False | False | False | kadmin/changepw | | 9/25/2026 | 1 |
| soc.analyst1 | True | **True** | False | | 9/30/2026 | 9/29/2026 | |
| svc_legacy | True | **True** | **True** | | *(blank)* | 10/5/2026 | |
| svc_web | True | **True** | False | **HTTP/webapp.nikola.local** | *(blank)* | 10/5/2026 | |
| test.employee1 | **True** | False | False | | 9/30/2026 | 9/29/2026 | |

Nothing unexpected showed up, and both Phase 11 service accounts were still
there. `krbtgt` being disabled with an SPN and `AdminCount=1` is normal.

One thing looked odd at first: `test.employee1` had a blank `AdminCount` even
though Phase 11 put it in Domain Admins. That's consistent with the evidence.
It was a member for about nine seconds, too short for the hourly SDProp
process to stamp it.

## 4.2 Privileged Group Membership

```powershell
$groups = 'Domain Admins','Enterprise Admins','Schema Admins','Administrators','Account Operators','Backup Operators','Server Operators','Print Operators','Group Policy Creator Owners','DnsAdmins','IT Admins'
foreach ($g in $groups) {
  try {
    $m = Get-ADGroupMember -Identity $g -Recursive -ErrorAction Stop | Select-Object -ExpandProperty SamAccountName
    $list = if ($m) { $m -join ', ' } else { '(empty)' }
  } catch { $list = "(error: $($_.Exception.Message))" }
  "{0,-28} {1}" -f $g, $list
}
```

| Group | Members |
|---|---|
| Domain Admins, Enterprise Admins, Schema Admins, Administrators, Group Policy Creator Owners | `Administrator` only |
| Account Operators, Backup Operators, Server Operators, Print Operators, DnsAdmins | empty |
| IT Admins (custom, Phase 10) | **empty** |

The try/catch is there on purpose. Without it, a lookup failure can look
exactly like an empty group.

The Phase 11 Domain Admins add/remove left nothing behind. Neither service
account is privileged, which lowers the impact of the `svc_web` SPN exposure.
The bigger picture is that the built-in `Administrator` is the only privileged
identity in the domain. There are no separate named admin accounts, so all
administrative work runs through one predictable, high-value account.

And `IT Admins` being empty contradicted the Phase 10 log. That gets its own
section (9.1).

## 4.3 Domain Password and Lockout Policy

```powershell
Get-ADDefaultDomainPasswordPolicy
Get-ADFineGrainedPasswordPolicy -Filter * | Select-Object Name, Precedence, AppliesTo, MinPasswordLength, LockoutThreshold
```

| Setting | Value |
|---|---|
| ComplexityEnabled | True |
| LockoutThreshold | **0** (lockout disabled) |
| LockoutDuration / LockoutObservationWindow | 30 min / 30 min (inert while threshold is 0) |
| MaxPasswordAge / MinPasswordAge | 42 days / 1 day |
| MinPasswordLength | **7** |
| PasswordHistoryCount | 24 |
| ReversibleEncryptionEnabled | False |
| Fine-grained password policies | None |

With no fine-grained policies, the default domain policy governs every
account. That 42-day maximum age is also why the four
`PasswordNeverExpires=True` accounts matter: they skip that control entirely.

## 4.4 Endpoint Local Administrators

Run on `DESKTOP-BN86O9N` as `NIKOLA\Administrator`:

```powershell
Get-LocalGroupMember -Group Administrators | Select-Object Name, ObjectClass, PrincipalSource
Get-LocalUser | Select-Object Name, Enabled, LastLogon
```

| Member | Class | Source | Notes |
|---|---|---|---|
| `DESKTOP-BN86O9N\Administrator` | User | Local | Built-in local admin, **disabled** (Windows default) |
| `DESKTOP-BN86O9N\Nikola` | User | Local | Phase 1 setup account, **enabled**, last logon 9/30/2026 12:33 AM |
| `NIKOLA\Domain Admins` | Group | ActiveDirectory | Domain Admins administer the workstation |

The other local accounts (`DefaultAccount`, `Guest`, `WDAGUtilityAccount`)
were all disabled.

## 4.5 Real-Time Sign-In Context

This evidence came from a mistake. I ran `Get-LocalUser` in the DC01 window by
accident (Section 9.2), and it returned the domain accounts with DC01's
real-time, non-replicated `lastLogon` value. That turned out to be useful.

For `soc.analyst1` it showed **10/5**, against **9/30** in `LastLogonDate`,
which confirms the 9-14 day replication lag in `lastLogonTimestamp`.

`svc_legacy` and `svc_web` were blank even here. DC01 is the only domain
controller, so that's authoritative: neither account has ever authenticated as
itself. Phase 11's 4769 service-ticket request was *for* `svc_web`, and a
ticket issued for an account doesn't count as that account logging on.

---

# 5. Findings Register

| ID | Finding | Risk | Lab action | Status |
|---|---|---:|---|---|
| IAM-01 | Built-in domain `Administrator` enabled; the only member of every privileged group and used interactively on a workstation | Medium | Document | Controlled change |
| IAM-02 | `Administrator` `PasswordNeverExpires=True` | Medium | Document | Controlled change |
| IAM-03 | `svc_legacy` and `svc_web` `PasswordNeverExpires=True` | Medium | Remediate | **Remediated** |
| IAM-04 | `svc_legacy` `DoesNotRequirePreAuth=True` | High | Remediate | **Remediated** |
| IAM-05 | `svc_web` SPN `HTTP/webapp.nikola.local`; RC4 (`0x17`) tickets issued in Phase 11 | Medium | Document | Legitimate exposure requiring management |
| IAM-06 | Account lockout threshold 0 | High | Remediate | **Remediated** |
| IAM-07 | Minimum password length 7 | Medium | Remediate | **Remediated** |
| IAM-08 | `svc_legacy` and `svc_web` enabled but have never authenticated | Medium | Document | Ownership review |
| IAM-09 | `test.employee1` enabled after earlier labs | Low/Medium | Remediate | **Remediated** |
| IAM-10 | Broad endpoint local admin membership (`Nikola`, Domain Admins) | High | Partial | **Partially remediated** |
| IAM-11 | `soc.analyst1` (standard user) `PasswordNeverExpires=True` | Low/Medium | Remediate | **Remediated** (see erratum, Section 7.5) |

**Documentation note (not a finding):** Phase 10 `IT Admins` membership
discrepancy - Section 9.1.

---

# 6. Detailed Findings

## IAM-01 - Built-in Administrator Enabled and Sole Privileged Identity

**Evidence:** `Administrator` is enabled and is the only member of Domain
Admins, Enterprise Admins, Schema Admins, Administrators, and Group Policy
Creator Owners. It was used interactively on `DESKTOP-BN86O9N` in Phase 12 and
again in this phase through `runas`, which puts the domain admin credential on
a workstation.

**Why it matters:** One predictable, maximum-privilege account carries all
administration. That removes accountability, and any exposure of that one
credential is domain-wide.

**Production recommendation:** Separate named admin accounts, tiered
administration (no domain admin logons to workstations), monitoring of
built-in Administrator use, and a validated recovery path before restricting
it.

**Lab action:** Documented. Disabling it without a second admin account would
lock administration out of the lab.

## IAM-02 - Administrator Password Never Expires

**Evidence:** `PasswordNeverExpires=True`, password last set 9/18/2026.

**Lab action:** Documented. Rotating the only privileged credential needs
planning, or it's an easy way to lose access.

## IAM-03 - Service Account Passwords Never Expire

**Evidence:** `svc_legacy` and `svc_web` are both `PasswordNeverExpires=True`.

**Production recommendation:** Confirm the owner, rotate through change
control, remove the flag, and use a gMSA where supported.

**Lab action:** Remediated (Section 7.1).

## IAM-04 - `svc_legacy` Does Not Require Kerberos Pre-Authentication

**Evidence:** `DoesNotRequirePreAuth=True`, UAC `0x400200`. This was created
deliberately in Phase 11 Scenario 2.

**Why it matters:** The account is AS-REP roastable. Anyone can request
encrypted material for it and attack the password offline.

**Lab action:** Remediated (Section 7.2).

## IAM-05 - `svc_web` SPN Exposure

**Evidence:** SPN `HTTP/webapp.nikola.local`. Phase 11 showed a 4769 ticket
for this SPN issued with RC4-HMAC (`0x17`). The account is in no privileged
group.

**Why it matters:** An SPN is legitimate when a service needs Kerberos, but
any domain user can request a ticket for it. RC4 tickets are derived from the
account's NTLM hash, which is exactly what Kerberoasting goes after.

**Production recommendation:** Confirm owner and purpose, use a long managed
credential or gMSA, enforce AES-only encryption types, keep it unprivileged,
and monitor 4769 activity.

**Lab action:** Documented. Having an SPN isn't a misconfiguration by itself.

## IAM-06 - Account Lockout Disabled

**Evidence:** `LockoutThreshold 0`, also defined as `LockoutBadCount 0` in the
Default Domain Policy GPO. Phase 11's password spray could never have locked
an account.

**Lab action:** Remediated in the GPO (Section 7.4).

## IAM-07 - Minimum Password Length 7

**Evidence:** `MinPasswordLength 7` in both the effective policy and the GPO.

**Lab action:** Remediated in the GPO (Section 7.4).

## IAM-08 - Service Accounts Have Never Authenticated

**Evidence:** Blank `LastLogonDate` *and* blank real-time `lastLogon` on the
only domain controller for `svc_legacy` and `svc_web`.

**Why it matters:** An enabled account nobody uses is attack surface with no
business value. Missing sign-in data alone still isn't enough to disable it,
though. Ownership and dependent services have to be confirmed first.

**Lab action:** Documented for ownership review. Checking the real-time
`lastLogon`, not just `LastLogonDate`, is what makes this evidence strong.

## IAM-09 - Enabled Test Account

**Evidence:** `test.employee1` was enabled; it was used for Phase 10 and 11
testing.

**Lab action:** Remediated - disabled, not deleted (Section 7.3).

## IAM-10 - Broad Endpoint Local Administrator Membership

**Evidence:** `Nikola` (enabled local account) and `NIKOLA\Domain Admins` are
in the local Administrators group.

**Lab action:** Partially remediated. `Nikola` was removed (Section 7.6).
Domain Admins stayed so lab administration keeps working.

**Recovery caveat, recorded before the change:** `Nikola` was the
workstation's only enabled local admin. After removing it, offline admin
access depends on cached Domain Admin credentials, and in this same session
the cached/local logon path had already failed in a way I couldn't fully
explain (Section 9.3). I went ahead anyway because a snapshot and a one-line
rollback were both ready.

**Production recommendation:** Separate workstation admin accounts, remove
Domain Admins from endpoint administration, manage membership by policy,
deploy Windows LAPS, and monitor membership changes.

## IAM-11 - Standard User Password Never Expires

**Evidence:** `soc.analyst1`, a standard user, is `PasswordNeverExpires=True`.

**Why it matters:** This is even harder to justify on a regular user than on
a service account.

**Lab action:** Remediated (Section 7.5).

---

# 7. Remediation and Validation

Every change followed the same pattern: record the before state, make the
change, then validate the after state with something stronger than the flag
itself wherever possible.

## 7.1 IAM-03 - Service Account Password Expiry

```powershell
$accts = 'svc_legacy','svc_web'
$accts | ForEach-Object { Set-ADUser -Identity $_ -PasswordNeverExpires $false }
$accts | ForEach-Object { Get-ADUser $_ -Properties PasswordNeverExpires,PasswordLastSet,'msDS-UserPasswordExpiryTimeComputed' |
  Select-Object SamAccountName, PasswordNeverExpires, PasswordLastSet,
    @{n='PasswordExpires';e={[datetime]::FromFileTime($_.'msDS-UserPasswordExpiryTimeComputed')}} }
```

| Account | Before | After | Computed expiry |
|---|---|---|---|
| svc_legacy | True | False | 11/16/2026 9:23:29 AM |
| svc_web | True | False | 11/16/2026 9:29:26 AM |

The computed expiry is the real proof here: it shows the domain policy now
applies to these accounts, not just that a flag flipped. The expiry reads one
hour earlier than the 10:23 / 10:29 AM set times because daylight saving time
ends on Nov 1. The 42 days are counted in UTC and displayed in EST.

## 7.2 IAM-04 - Re-Enable Kerberos Pre-Authentication

```powershell
Set-ADAccountControl -Identity svc_legacy -DoesNotRequirePreAuth $false
```

| | DoesNotRequirePreAuth | UAC |
|---|---|---|
| Before | True | `0x400200` |
| After | False | `0x200` |

The raw UAC value confirms the `0x400000` flag bit was cleared.

## 7.3 IAM-09 - Disable Test Account

```powershell
Disable-ADAccount -Identity test.employee1
```

| | Enabled | UAC | LastLogonDate |
|---|---|---|---|
| Before | True | `0x200` | 9/30/2026 4:13:34 PM |
| After | False | `0x202` | 9/30/2026 4:13:34 PM |

Disabling instead of deleting keeps the change reversible and keeps the
account's SID (`-1106`) resolvable in the Phase 10 and 11 evidence.

## 7.4 IAM-06 and IAM-07 - Password and Lockout Policy (in the GPO)

### Why not just use the cmdlet

Changing the policy with a cmdlet and re-querying it looks like enough, but
only if nothing else controls the setting. Before touching anything, I wanted
to know which source actually controlled the policy:

```powershell
[xml]$r = Get-GPOReport -Name 'Default Domain Policy' -ReportType Xml
$r.GPO.Computer.ExtensionData.Extension.Account |
  Select-Object Name, Type, SettingNumber, SettingBoolean | Format-Table -AutoSize
```

The GPO defined `LockoutBadCount 0` and `MinimumPasswordLength 7`, plus
history 24, max age 42, min age 1, complexity on, reversible encryption off,
and the Kerberos policy. `LockoutDuration` and `ResetLockoutCount` weren't
defined, which explains why the effective policy showed the built-in
30-minute defaults.

That settled it. With the GPO defining these settings, a direct
`Set-ADDefaultDomainPasswordPolicy` change would have looked right on an
immediate re-query and then been overwritten on a later security-policy
refresh. The hardening would have passed validation without lasting.

### Change

In `gpmc.msc` -> Default Domain Policy -> Computer Configuration -> Policies
-> Windows Settings -> Security Settings -> Account Policies:

- Password Policy -> Minimum password length: **12**
- Account Lockout Policy -> Account lockout threshold: **5**
- Account lockout duration: **15 minutes**
- Reset account lockout counter after: **15 minutes**

Then `gpupdate /force`.

![Default Domain Policy in the Group Policy Management Editor: account lockout threshold set to 5 invalid logon attempts](images/day13/08-gpo-lockout-threshold.png)
*Default Domain Policy in the Group Policy Management Editor: account lockout threshold set to 5 invalid logon attempts*

### Validation - both layers

| Layer | Min length | Threshold | Duration | Reset window |
|---|---|---|---|---|
| Effective (`Get-ADDefaultDomainPasswordPolicy`) | 12 | 5 | 00:15:00 | 00:15:00 |
| Source (Default Domain Policy GPO report) | 12 | 5 | 15 | 15 |

Both layers agree, so a GPO refresh will reapply these values instead of
reverting them.

There's a production nuance worth stating: the 12-character minimum only
applies at each account's next password change. This validation proves the
policy changed. It doesn't prove existing passwords comply.

## 7.5 IAM-11 - Standard User Password Expiry

```powershell
Set-ADUser -Identity soc.analyst1 -PasswordNeverExpires $false
```

| | PasswordNeverExpires | PasswordLastSet | Computed expiry |
|---|---|---|---|
| Before | True | 9/29/2026 4:48:44 PM | - |
| After | False | 9/29/2026 4:48:44 PM | 11/10/2026 3:48:44 PM |

At that date Windows would prompt for a new password, which has to meet the
new 12-character minimum.

> **Erratum (added Nov 30, 2026, during Phase 14):** this change was recorded
> here but never applied. The Phase 14 pre-flight found `soc.analyst1` still
> `PasswordNeverExpires=True`. AD replication metadata showed its
> `userAccountControl` was last written on 9/29/2026 at 4:48:44 PM (version 4),
> while the other Phase 13 account changes show writes on 10/7/2026. The
> "after" row above therefore does not reflect the live account, and the
> 11/10/2026 expiry never took effect. The fix was re-applied on 11/28/2026,
> the password was changed at 9:10:27 PM (new expiry 1/9/2027), and the result
> was validated with Event 4723, the AD fields, and `net user`. Lesson: re-query
> the live object after every change, and check replication metadata when a
> logged change and the live state disagree. See `DAY-14-LAB-LOG.md`,
> Section 2.2.

## 7.6 IAM-10 - Remove Named Local Admin

Run on `DESKTOP-BN86O9N`:

```powershell
Remove-LocalGroupMember -Group Administrators -Member 'DESKTOP-BN86O9N\Nikola'
```

| | Local Administrators members |
|---|---|
| Before | `Administrator` (disabled), `Nikola`, `NIKOLA\Domain Admins` |
| After | `Administrator` (disabled), `NIKOLA\Domain Admins` |

`Nikola` stays **enabled** as a standard user. The goal was least privilege,
not deletion. The shell that made the change was itself running through Domain
Admins, which proved admin access still worked afterwards.

The rollback is one line, needed only if admin access to the workstation is
ever lost:

```powershell
Add-LocalGroupMember -Group Administrators -Member 'DESKTOP-BN86O9N\Nikola'
```

## Remediation Summary

1. `svc_legacy` `PasswordNeverExpires` -> False.
2. `svc_web` `PasswordNeverExpires` -> False.
3. `svc_legacy` `DoesNotRequirePreAuth` -> False.
4. `test.employee1` disabled.
5. Minimum password length 7 -> 12 (GPO).
6. Account lockout threshold 0 -> 5 (GPO).
7. Lockout duration and reset window -> 15 minutes (GPO).
8. `soc.analyst1` `PasswordNeverExpires` -> False. *(Did not apply in Phase 13;
   re-applied 11/28/2026 - see the Section 7.5 erratum.)*
9. `Nikola` removed from endpoint local Administrators.

That's nine changes across six remediation areas: service-account settings,
the test account, password length, lockout, local admin membership, and the
standard-user password expiry.

---

# 8. Items Requiring Controlled Change

| Item | Reason not changed |
|---|---|
| Built-in Administrator enabled (IAM-01) | It is the only privileged account; a named admin account and recovery path must exist first |
| Administrator password never expires (IAM-02) | Rotation of the sole privileged credential needs planning |
| `svc_web` SPN (IAM-05) | SPNs can be legitimate; validate against service ownership |
| Service accounts never authenticated (IAM-08) | Ownership and dependencies must be confirmed before disablement |
| Domain Admins in endpoint Administrators (IAM-10) | Removal should follow a tested least-privilege admin design (named workstation admins, LAPS) |

---

# 9. Troubleshooting and Investigation Notes

## 9.1 `IT Admins` Was Empty Despite a Documented Addition

According to the Phase 10 log, `helpdesk.user1` was added to `IT Admins`
(Mini-Ticket 02, Event 4728), with no removal ever recorded. The live group
was empty.

Replication metadata was the way to find out whether a member had ever been
there:

```powershell
Get-ADGroup 'IT Admins' -Properties whenCreated, whenChanged, member
Get-ADReplicationAttributeMetadata -Object (Get-ADGroup 'IT Admins').DistinguishedName -Server DC01 -ShowAllLinkedValues
```

`whenCreated` and `whenChanged` were both 9/29/2026 5:13:34 PM. Every
attribute was at Version 1, and there was no `member` metadata row at all. AD
keeps removed members as tombstoned links for 180 days by default, so a
removal eight days earlier would still have been visible. The group has never
held a member. A snapshot rollback doesn't explain it either: DC01's only
snapshot was the one taken this session, and windows10victim's newest earlier
snapshot was from 9/4, before Phase 10.

![DC01's only snapshot was Phase13-Pre-IAM-Review, taken 10/7 at 9:20 PM, so no earlier rollback was possible](images/day13/02-dc01-snapshot-tree.png)
*DC01's only snapshot was Phase13-Pre-IAM-Review, taken 10/7 at 9:20 PM, so no earlier rollback was possible*

![windows10victim's newest earlier snapshot was from 9/4, before Phase 10 started](images/day13/03-win10-snapshot-tree.png)
*windows10victim's newest earlier snapshot was from 9/4, before Phase 10 started*

So what did the Phase 10 4728 event actually change? That can't be determined
from DC01 alone. 4728 is logged only for domain global security groups, so it
was a domain group, just not this object. My best explanation is that a Phase
10 step didn't apply as documented, but that's an inference, not something
the evidence proves.

I filed this as a documentation-integrity note rather than a finding, because
the IAM question (does `IT Admins` grant unexpected access now?) is answered:
no. It stays **unresolved** until the group SID in the Phase 10 4728 event in
Splunk is compared with the live `IT Admins` `objectSid`.

## 9.2 Commands Run in the DC01 Window Instead of the Workstation

`Get-LocalGroupMember -Group Administrators` came back with "Group
Administrators was not found", and `Get-LocalUser` listed domain accounts
including `krbtgt`. Both were my mistake: I'd run them in the DC01 window. A
domain controller has no local account database, so its "local" users are
domain users.

Re-running them in the workstation's admin window fixed it. To tell the
windows apart from then on, I used `hostname` (`DESKTOP-BN86O9N`) and the
prompt (`C:\Windows\system32>` for the `runas` shell vs
`C:\Users\Administrator>` on DC01). The mistaken run still produced useful
`lastLogon` evidence (Section 4.5).

## 9.3 Domain Administrator Could Not Log On at the Workstation Login Screen

At the workstation login screen, `NIKOLA\Administrator` kept failing with "The
user name or password is incorrect." The same password had worked on DC01 that
evening, and I'd visually confirmed the text I was typing.

![Signing in as NIKOLA\Administrator at the workstation login screen (password masked)](images/day13/04-admin-login-attempt.png)
*Signing in as NIKOLA\Administrator at the workstation login screen (password masked)*

![The login screen rejected it with the generic "user name or password is incorrect"](images/day13/05-admin-login-incorrect.png)
*The login screen rejected it with the generic "user name or password is incorrect"*

DC01 was the first place to look. Its Security log had no 4771, 4776, or 4625
in the prior 30 minutes (query at 22:12). On its own that didn't settle much,
because Phase 10 issue #6 showed clock skew can produce zero DC events, so
skew and a connectivity problem both still fit.

The workstation checks came next, run from a `soc.analyst1` session, which
logged on normally:

| Check | Result |
|---|---|
| Time offset to DC01 (`w32tm /stripchart`) | +2.54 s (Kerberos allows 300 s) |
| Host-only IP | 192.168.56.114 |
| DC01 port 88 (`Test-NetConnection`) | `TcpTestSucceeded True` |

That ruled out clock skew and the network.

![The workstation lock screen read 10:14, in line with DC01's 10:12 PM query a couple of minutes earlier](images/day13/06-win10-lock-screen-clock.png)
*The workstation lock screen read 10:14, in line with DC01's 10:12 PM query a couple of minutes earlier*

A controlled attempt came last: `runas /user:NIKOLA\Administrator powershell`
from the `soc.analyst1` session worked. DC01 recorded **4768** for
`Administrator` from `192.168.56.114` at 22:16:52, Result Code `0x0`.
`auditpol` still showed Success and Failure on Kerberos Authentication Service
and Credential Validation, so this wasn't a logging gap.

![Right: the soc.analyst1 checks (+2.54 s offset, port 88 open) and the runas command. Left: the resulting shell running as NIKOLA\Administrator](images/day13/07-runas-admin-shell.png)
*Right: the soc.analyst1 checks (+2.54 s offset, port 88 open) and the runas command. Left: the resulting shell running as NIKOLA\Administrator*

The timestamps explained the rest. The workstation's own computer account
(`DESKTOP-BN86O9N$`) first received a ticket at 22:14:43, *after* the failed
login-screen attempts. The workstation had just booted and wasn't talking to
the domain yet, so those attempts were handled locally and never reached DC01.

What I couldn't work out is why the local check said "incorrect" instead of
"no logon servers available." It didn't affect the IAM review, so it's
recorded as **unresolved** rather than guessed at.

Every failed Administrator attempt in this window was me. Under the new
lockout policy, five failures like that now lock the account for 15 minutes.

## 9.4 The "Suggested Value Changes" Popup Would Not Reappear

After setting the lockout threshold to 5, I tried changing the value back and
forth to bring back the popup that sets the duration and reset window. It
never came back. That popup only appears once, when the threshold first goes
from Not Defined to defined, and it had already appeared and been accepted.
Setting Account lockout duration and Reset account lockout counter after
directly to 15 minutes did the job.

## 9.5 Hypotheses That Were Ruled Out

A fair amount of this phase was throwing out explanations that didn't survive
the evidence. The idea that the removed `IT Admins` member had been
garbage-collected fell apart on the numbers: the 180-day tombstone lifetime is
far longer than the eight days since Phase 10. The idea that DC01 had been
rolled back to a snapshot failed because no earlier DC01 snapshot existed. And
my assumption that clock skew would show up as a 4771 with code `0x25` was
wrong for this lab, since Phase 10's own evidence showed skew produced no DC
event at all. Checking that last one against the lab's earlier evidence is
what caught it before it led to a wrong conclusion.

---

# 10. Carried-Forward Items

Phase 12 listed inputs for this phase. Here's where they stand after Phase 13:

| Phase 12 input | Status |
|---|---|
| Domain Administrator used interactively on a workstation | Captured in IAM-01; remains open under controlled change |
| Phase 11 service accounts | Confirmed present; IAM-03, 04, 05, 08 |
| Group-writable cron script (`umask 002`) | The script was removed in Phase 12 cleanup; the default `umask 002` on `splunk-soc` remains a file-permission hygiene note outside this phase's AD scope |
| Logging gaps (Sysmon Event 7/10, TaskCache, file delete) | Open; outside this phase's scope |
| Splunk forwarder bookmark defect | Open; tracked remediation item |

Three new items came out of this phase. DC01's evaluation grace period ends
around Oct 9, so the next session should start with `slmgr /rearm` and a
reboot if needed. The Phase 10 `IT Admins` discrepancy still needs the 4728
group SID checked in Splunk. And the production design work (named admin
accounts, LAPS, AES-only service accounts, gMSAs) is still ahead.

---

# 11. Skills Demonstrated

Most of this phase was Active Directory review in PowerShell: accounts,
privileges, and policy, including recursive privileged-group enumeration that
fails loudly instead of looking empty. On the Kerberos side it covered
pre-authentication, SPNs, and RC4 encryption exposure, and on the sign-in side
the difference between `lastLogon` and `lastLogonTimestamp`. AD replication
metadata (`Get-ADReplicationAttributeMetadata`) became a way to read change
history directly.

The Group Policy work was about finding the authoritative source of the domain
password policy, editing the Default Domain Policy GPO, and validating at two
layers, the effective setting and the policy source. Reading UAC flags
(`0x200`, `0x202`, `0x400200`) made the account changes provable. On the
endpoint, it was a local administrator review and a least-privilege fix that
didn't cost admin access.

The logon problem added Kerberos troubleshooting with DC-side events
(4768/4771/4776), time offsets, and port checks. Around all of it sat risk
rating, change-control judgment, rollback planning, and documentation that
keeps unresolved items marked as unresolved.

---

# 12. Interview-Ready Summary

> Phase 13 was an IAM and hardening review of my Active Directory lab. I
> pulled the live state of every domain account, privileged group,
> service-account setting, the password and lockout policy, and local
> administrator membership on a domain-joined workstation, and ended up with
> 11 rated findings.
>
> The safe ones I fixed, each with a before-and-after check. Two service
> accounts and a standard user lost their non-expiring passwords, an
> AS-REP-roastable account got Kerberos pre-authentication back, a stale test
> account was disabled, the minimum password length went to 12, a five-attempt
> lockout was turned on, and an unnecessary local admin was removed.
>
> One detail I'm glad I checked: the password policy was also defined in the
> Default Domain Policy GPO, so changing it directly with PowerShell would have
> passed validation and then quietly reverted. I made the change in the GPO
> and validated both the effective policy and the GPO source.
>
> The access-sensitive findings, like the built-in Administrator being the only
> privileged account, Domain Admins on workstations, and service accounts with
> no known owner, I documented with the risk and the production fix. Changing
> those without ownership review, alternate access, and a rollback plan would
> have been the wrong call.

---

# 13. Phase 13 Outcome

Phase 13 is complete.

Coming out of it, I can review AD accounts, privileged groups, and
Kerberos-related settings and rate the risk, and read `lastLogon`,
`lastLogonTimestamp`, `AdminCount`, and UAC values correctly. More
importantly, I know to find where a domain setting is really controlled,
change it there, and validate it both at the effective layer and at its
source. I can apply least privilege on an endpoint without locking myself out,
tell safe fixes apart from changes that need ownership, approval, and
rollback, and document discrepancies and open questions with the evidence it
would take to close them.

Snapshots: `Phase13-Pre-IAM-Review` (pre-change rollback point) on DC01 and
windows10victim; `Phase13-IAM-Hardening-Complete` (post-change) as the
closeout step.

## Up Next

**Practice Checkpoint 01 and Capstone 02 - Endpoint and Identity
Investigation**

Next up is working unfamiliar external cases (LetsDefend or CyberDefenders)
and triaging a mixed queue of 10 alerts from earlier phases. Some of those
need incomplete-evidence decisions, and the Phase 10 `IT Admins` note is a
ready-made example. Severity will need asset context applied. After that comes
the Endpoint and Identity Investigation capstone.
