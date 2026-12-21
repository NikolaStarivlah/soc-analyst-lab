# Phase 16 Lab Log - Incident Response Playbook and Containment Decisions

**Completed December 20, 2026** (sessions Dec 18-20)

**Track 4 - Cybersecurity Analyst Operations**

**Supporting artifacts:** Sigma rule `kerberos_preauth_fail_spray.yml` and field-map
pipeline `nikola-fieldmap.yml` (on Kali), saved Splunk report *Password Spray -
Kerberos Pre-Auth Failures from Single Source*, threat-intel lookup
`threat_ips.csv`.

## The Short Version

This phase ran a published third-party runbook end to end: Microsoft's *Password
spray investigation* playbook, framed around the Midnight Blizzard (APT29)
password-spray intrusion Microsoft disclosed in January 2024. The catch is that
Microsoft's runbook is written for cloud identity (Entra ID, ADFS, M365) and the
lab is on-prem Active Directory, so most of the value was in mapping each step to
its on-prem equivalent and being honest about which steps simply don't apply here.
Of roughly thirty investigation steps, about a third translate cleanly, a third
have an on-prem stand-in, and a third are cloud-only and move to Phase 24.

A password spray was generated from the Kali attacker box with `kerbrute`, hitting
three domain accounts with one wrong password. Detection was built the right way
this time: a real Sigma rule, validated with `sigma check`, converted to SPL with
`pySigma`, then tuned against the lab's own field names and saved as a report.
Containment was a host-scoped firewall block on the domain controller, proven in
both directions, and recovery tagged the attacker IP as threat intel.

Nothing was compromised. The spray produced pre-authentication failures only, with
no successful logon. All activity was deliberate and controlled on a host-only lab
network.

| What the phase needed | What was done |
|---|---|
| Execute one published runbook | Microsoft password-spray playbook, every checklist item labelled as-written, on-prem-equivalent, or not-applicable |
| Generate the incident | `kerbrute passwordspray` from Kali against three accounts, one wrong password |
| Detect and analyse | 4771 / `0x18` from one source across distinct accounts; timeline, source pivot, success check |
| Build a detection | Validated Sigma rule, SPL conversion, aggregation tuned against evidence, saved report |
| Contain | Host-scoped DC01 firewall block with a negative test, plus lockout-policy confirmation |
| Recover | Attacker IP tagged in a Splunk threat-intel lookup; cloud recovery steps deferred to Phase 24 |

---

## 1. Why This Playbook, and the Mismatch Built Into It

Campfire-2 (Sherlock 02) was the attacker's side of an identity attack on a domain
controller, and it pointed straight here: an incident-response phase built on a
real intrusion. Midnight Blizzard is a good anchor because the whole thing started
with a password spray against a legacy account with no MFA, which is exactly the
kind of weakness this lab can reproduce.

The honest problem surfaced on the first read of Microsoft's playbook. Its triggers
are things like Entra ID Protection's password-spray detection and ADFS Event 411,
and most of its investigation steps assume Entra sign-in logs, ADFS logging, or
Defender for Cloud Apps. The `nikola.local` lab has none of that. Rather than
pretend the runbook fits, each item got one of three labels, with the on-prem
evidence named where one exists.

One early mistake belongs here. The playbook's "disable legacy authentication" step
was first mapped to auditing NTLM through Event 4776. Reading Microsoft's own
"block legacy authentication" page corrected it: there, "legacy authentication"
means cloud protocols that can't do MFA (Exchange ActiveSync, IMAP/POP/SMTP basic
auth), blocked with a Conditional Access policy. That has no on-prem equivalent, so
the row moved to not-applicable. NTLM hardening is a real idea, but it isn't what
this step means, and forcing the match would have been wrong.

| Playbook item (grouped) | Lab status | On-prem execution |
|---|---|---|
| Trigger: SIEM / alert on failed auth | Equivalent | Splunk search on 4771 `0x18` from one source across accounts |
| Trigger: Entra ID Protection spray / Risky IP | Not applicable | No Entra tenant -> Phase 24 |
| Trigger: ADFS Event 411 spike | Equivalent | 4771 `0x18`, 4625, 4776 on DC01 |
| Trigger: related incident (phishing) | As written | Check case history for linked tickets |
| Investigate: confirm it is a spray | As written | Many accounts, few attempts each, single source |
| Investigate: build timeline | As written | Times read from the raw event (UTC) |
| Investigate: identify attacker IPs | As written | `Client_Address` from `_raw` (Day 11 lesson) |
| Investigate: successful / MFA-failed sign-ins | Partial | 4768/4624 success check; MFA half not applicable |
| Investigate: MFA reporting | Not applicable | No MFA in lab -> Phase 24 |
| Investigate: new device / OS / IP | Equivalent | New source IP against baseline |
| Investigate: involve authorities | As written | Recorded as a decision, not an action |
| Investigate: correlate accounts and IPs | As written | Source-IP pivot, as in Campfire-2 |
| Mitigate: block attacker IP | Equivalent | Host-scoped DC01 firewall rule + negative test |
| Mitigate: reset compromised passwords | As written | None compromised here |
| Mitigate: ADFS extranet lockout | Equivalent | AD lockout policy (threshold 5), confirmed live |
| Mitigate: disable legacy auth | Not applicable | Entra Conditional Access, cloud protocols -> Phase 24 |
| Mitigate: Identity Protection risk policies / MFA / Password Protection | Not applicable | Entra features -> Phase 24 |
| Recover: tag bad IPs | Equivalent | `threat_ips.csv` lookup in Splunk |
| Recover: mailbox persistence check | Equivalent | AD persistence instead (4720, 4728/4732, new SPNs) |
| Recover: SIEM integration / configure alerting | As written | Splunk in place; saved detection (see Section 7) |
| Recover: lessons learned / posture review | As written | This log |

The rough count is thirteen steps as written, eight equivalent or partial, and ten
not applicable. Every not-applicable row is an Entra, ADFS, or M365 feature, and
every one of them is genuinely coming in Track 6, so the gaps are a roadmap, not a
shortfall.

---

## 2. Pre-Flight

DC01's evaluation licence had expired again, the same `0xC004F009` grace-time
condition that shut the server down back in Phase 10. The rearm count told a small
story on its own. Phase 14 recorded four rearms left after its rearm, but
`slmgr /dlv` now showed three. A rearm run shortly before the grace period ended,
never written down, accounts for the missing one; the clock had simply run out
again. A plain restart didn't change the status, which ruled out a pending rearm
waiting to apply. One `slmgr /rearm` and a reboot brought it back.

![DC01 before the rearm: Notification, 0xC004F009 grace time expired, 3 rearms left](images/day-16/01-dc01-licence-expired.png)
*DC01 before the rearm: Notification, `0xC004F009` grace time expired, 3 rearms left*

![DC01 after slmgr /rearm and reboot: Initial grace period, 14,395 minutes, 2 rearms left](images/day-16/02-dc01-licence-rearmed.png)
*After `slmgr /rearm` and a reboot: Initial grace period, 14,395 minutes, 2 rearms left*

| Check | Result |
|---|---|
| Licence before | Notification, `0xC004F009` (grace time expired), 3 rearms left |
| Licence after rearm | Initial grace period, 14,395 minutes (~10 days), 2 rearms left, ~Dec 28 |
| Shell identity | `nikola\administrator` on `DC01` |
| Time zone and clock | Eastern Standard Time, clock correct |
| Host-only IP | `192.168.56.10` |
| Domain | `nikola.local` / `NIKOLA` / PDC `DC01.nikola.local` |
| Forwarder service | `splunkforwarder` Running |
| Rollback point | Snapshot `Phase16-Pre-IR` on DC01 |

The rearm itself carried a lesson. A rearm doesn't extend whatever time is left; it
restarts the ten-day clock from the moment it runs. A rearm a day or two before the
grace period ended still only bought ten more days from that point, which is why the
licence lapsed again on schedule. Two rearms remain, so roughly twenty more days of
DC01 before this needs a real decision.

---

## 3. The Lab and a Hard RAM Limit

| System | Role | Address |
|---|---|---|
| DC01 | Windows Server 2022 DC, `nikola.local` | 192.168.56.10 (static) |
| kali-lab | Attacker, spray source and tooling | 192.168.56.115 (DHCP) |
| splunk-soc | SIEM | 192.168.56.117 (DHCP) |

Both lab addresses are DHCP leases and were re-checked on every boot; the leases
were short and drifted more than once across sessions. The host has 16 GB of RAM,
and running DC01, Kali, and Splunk together pushed it into swap. Mid-phase the host
froze hard twice and had to be power-cycled. The rule that came out of it is two VMs
at a time, never three, and it shaped how the rest of the work was sequenced.

That constraint had a direct effect on the incident itself, covered next.

---

## 4. The Spray, and a Lost First Attempt

`kerbrute` wasn't installed, so its release binary was pulled from the ropnop GitHub
project (7.9 MB) and verified by running `version` (v1.0.3, commit `9dad6e1`). The
user list reused the three accounts from Day 11's spray so the two investigations
line up: `soc.analyst1`, `helpdesk.user1`, `test.employee1`. The source was Kali
(`192.168.56.115`) rather than Day 11's domain workstation, a deliberate choice so
the later block-IP step could cleanly isolate a non-member host instead of breaking
a domain machine.

![kerbrute v1.0.3 downloaded and verified by running version](images/day-16/03-kerbrute-version.png)
*`kerbrute` was not installed; the release binary was pulled from GitHub and verified by running `version`*

```bash
./kerbrute passwordspray -d nikola.local --dc 192.168.56.10 ~/phase16-users.txt '<redacted wrong password>'
```

One pass, one wrong password per account, well under the lockout threshold of five.

![kerbrute passwordspray: Tested 3 logins (0 successes) against KDC 192.168.56.10:88](images/day-16/04-kerbrute-spray.png)
*The spray against the KDC at 22:26:14: three logins tested, zero successes*

The first run reported `Tested 3 logins (0 successes)`. Then the host froze, Splunk
went down, and the machine was eventually power-cycled.

Those first spray events never reached Splunk, and working out why was the most
useful part of the night. The forwarder was healthy after the reboot, backfilling
hundreds of events. But the three 4771s from the spray window were absent: the
newest 4771 in the index sat well before the spray, then jumped back weeks. The
cause was `current_only=1`, set on the forwarder's Windows inputs back in Phase 10
to stop runaway duplicate ingestion. That setting means when the forwarder restarts,
it reads only events written from that moment forward and never backfills what was
written while it was down. The spray happened, the host froze, the forwarder
restarted on reboot, and the events it would have shipped were stranded in the
Windows Security log.

This is the same `current_only` behaviour that bit Phase 11's Sysmon pipeline, seen
from the other side: there it dropped events generated before the watch window
started, here it dropped events generated during an outage. The control that
prevents duplicates also guarantees a visibility gap across a collector restart,
and that trade-off is worth stating plainly.

The fix cost nothing. With the lesson about RAM in hand, the spray was re-run with
only two VMs live: DC01 and Kali, Splunk shut down. As long as DC01 itself isn't
rebooted, its forwarder reads the new events and queues them, then ships them once
Splunk comes back. Spraying at 22:26:14 on Dec 19, then bringing Splunk up, flushed
the events through cleanly.

---

## 5. What the DC Logged, and the Account That Vanished

The detection search returned two pre-authentication failures, not three.

![Two 4771 events from 192.168.56.115, helpdesk.user1 and soc.analyst1, Failure Code 0x18](images/day-16/05-two-4771-events.png)
*The two pre-auth failures from the Kali source: `helpdesk.user1` and `soc.analyst1`, both `0x18`, `Client_Address` populated*

| Record | Time (local) | Account | Client Address | Failure Code | Pre-Auth Type |
|---|---|---|---|---|---|
| 48113 | 2026-12-19 22:26:15 | helpdesk.user1 | 192.168.56.115 | 0x18 | 2 |
| 48114 | 2026-12-19 22:26:15 | soc.analyst1 | 192.168.56.115 | 0x18 | 2 |

Both carry failure code `0x18` (bad password) from the Kali source, and the
`Client_Address` field populated correctly, which is the Day 11 lesson paying off:
the source lives in `Client_Address`, not the normalized `src_ip`. The two records
are consecutive, with no sibling for the third account, so `test.employee1` produced
a different event or none at all.

![Auth events in the window: four 4768 from ::1 baseline, two 4771 from .115, no test.employee1](images/day-16/06-auth-events-table.png)
*Every auth event in the window: the 4768s are all `::1` (DC baseline), the two spray failures are from `.115`, and `test.employee1` appears nowhere*

It produced none. A direct check settled it:

```powershell
Get-ADUser test.employee1 -Properties Enabled,LockedOut,PasswordLastSet |
  Select-Object SamAccountName,Enabled,LockedOut,PasswordLastSet
```

`Enabled: False`. That account was disabled back in Phase 13 (finding IAM-09). A
disabled account is rejected at the account-status check, and in this configuration
that rejection never became a 4771. `kerbrute` still counted it as one of three
logins tested, but the domain controller logged only two failures.

That gap is a real detection-engineering finding, not lab trivia. A spray against N
accounts does not reliably produce N 4771s, because disabled or non-existent targets
drop out silently. A detection that keys on a raw failure count, or on a threshold
like "three or more accounts," can undercount the true spread and, in the worst case,
slip under its own threshold. The dependable signal here is one source hitting
several distinct accounts with `0x18` in a tight window, which is what the detection
was built to catch.

One more quirk, noted so the timeline reads correctly: Splunk displayed `_time` in
UTC (for example `2026-12-20 03:26`) while the raw event carried Eastern
(`10:26 PM`). That is a five-hour display offset, not clock skew, and it was behind
an earlier empty search whose window had been typed in local terms but evaluated in
UTC. Reading the raw event time, or setting the Splunk account to Eastern, avoids it.

---

## 6. Did Any Account Fall?

The playbook's sharpest analytical question is whether the spray succeeded. A search
for any ticket grant or logon success referencing the attacker IP answered it:

```spl
index=* host=DC01 earliest=-6h (EventCode=4768 OR EventCode=4769 OR EventCode=4624) "192.168.56.115"
| table _time, EventCode, Account_Name, Client_Address
| sort _time
```

Zero results. No 4768, 4769, or 4624 success came from `192.168.56.115`. The spray
produced failures only, and no account authenticated. That supports writing "no
account was compromised" as evidence rather than assumption, the same discipline
Campfire-2 used to separate what the logs prove from what they don't.

---

## 7. Detection, Built as Real Sigma

Phase 9's detections were written by hand and only called "Sigma-style." This time
the rule was authored as actual Sigma and put through the toolchain. `sigma-cli`
4.2.0 and the Splunk backend went onto Kali, keeping the SIEM itself clean.

The base rule matches the event: a 4771 with failure code `0x18`. Validation was the
point of the exercise:

```
sigma check -> Found 0 errors, 0 condition errors and 0 issues.
```

![sigma check reporting 0 errors and 0 issues, then the SPL conversion](images/day-16/07-sigma-check-convert.png)
*`sigma check` passed clean, and the `splunk_windows` pipeline produced working SPL*

That is the check the Phase 9 rules never had. Conversion with the `splunk_windows`
pipeline produced working SPL, and here the environment pushed back in a useful way:

```
source="WinEventLog:Security" EventCode=4771 Status="0x18"
```

Run as-is, this returned zero events. Sigma uses the canonical Windows field name
`Status`, but this Splunk instance extracts the failure code as `Failure_Code`. The
rule logic was correct; the field mapping to the local environment was incomplete.

![Status=0x18 returns 0 events; Failure_Code=0x18 returns the spray events](images/day-16/08-status-vs-failurecode.png)
*The canonical `Status` field returns nothing; the environment's `Failure_Code` field returns the events*

The right fix was a small pipeline, not a hand-edited query, so the rule stays
portable:

```yaml
name: nikola-lab-winsec-fieldmap
priority: 100
transformations:
  - id: map_failure_code
    type: field_name_mapping
    mapping:
      Status: Failure_Code
```

Layering that pipeline on top of `splunk_windows` produced
`Failure_Code="0x18"`, which matched the data.

A base match isn't a spray detection, though. Run bare, the rule also fires on
ordinary password typos. The aggregation is what makes it a spray detector:

```spl
source="WinEventLog:Security" EventCode=4771 Failure_Code="0x18"
| stats dc(Account_Name) as distinct_accounts count as failures values(Account_Name) as accounts min(_time) as first_seen max(_time) as last_seen by Client_Address
| where distinct_accounts >= 2
```

Tested against the lab's own history, it separated cleanly.

![Aggregation: 192.168.56.115 with 2 accounts, ::1 with 1 account filtered out](images/day-16/09-aggregation-table.png)
*The aggregation isolates the spray (`.115`, two accounts) and excludes the single-account `::1` typo*

| Source | Distinct accounts | Failures | Reading |
|---|---|---|---|
| 192.168.56.115 | 2 | 2 | This phase's spray (Kali) |
| ::1 | 1 | 1 | A mistyped `Administrator` logon on DC01 itself, filtered out |
| ::ffff:192.168.56.114 | 4 | 53 | Day 11's spray from the workstation, surfaced over all-time |

![Over all time, the Day 11 workstation spray (.114, 4 accounts, 53 failures) also surfaces](images/day-16/10-aggregation-alltime-day11.png)
*Over all time the rule also catches the historical Day 11 spray from `.114`, whose four accounts include the then-enabled `test.employee1`*

Two details in that table earned their place. The `::1` row is a live example of the
filter working: a single real failure, excluded because it touched one account. And
the Day 11 row lists `test.employee1` among its four accounts, because that account
was still enabled back then. The detection's output is consistent with the lab's own
timeline.

The threshold is the subtle part, and it ties straight back to the disabled account.
The obvious choice is "three or more accounts," but this phase's validated spray only
logged two, because the disabled target never produced a 4771. A `>= 3` threshold
would have missed a real spray. For this lab the threshold is `>= 2`, and the reason
is worth documenting: disabled and non-existent targets lower the observed account
count, so a threshold set too high becomes a blind spot. In production the number
comes from a baseline of normal failure spread, not a round figure.

One limitation closed the loop. Splunk's "Save As" menu offered no Alert option,
because scheduled alerting is a licensed feature and this server runs on the free
tier. The detection was saved as a report instead, and the alert parameters it would
use in a licensed deployment (scheduled every fifteen minutes, trigger on results
greater than zero, over a fifteen-minute window) were recorded.

![The saved report: Password Spray - Kerberos Pre-Auth Failures from Single Source](images/day-16/11-report-saved.png)
*Saved as a report, since the free licence offers no Alert option; the alert parameters are documented for a licensed deployment*

The portable, licence-independent artifact is the Sigma rule itself, which converts
to SPL on demand.

---

## 8. Containment

Containment blocked the attacker IP at DC01's firewall. A baseline came first: from
Kali, both Kerberos (88) and SMB (445) on DC01 were reachable, and all three
firewall profiles were enabled.

```powershell
New-NetFirewallRule -DisplayName "IR-P16-Block-192.168.56.115" -Direction Inbound -Action Block -RemoteAddress 192.168.56.115 -Profile Any
```

Proving it worked took tests in both directions, the same habit as the Phase 14
firewall work.

| Test | Source | Result | Meaning |
|---|---|---|---|
| Baseline | 192.168.56.115 | 88 and 445 open | Pre-block reachability |
| Block check | 192.168.56.115 | 88 and 445 time out | Attacker source cut off |
| Negative test | 192.168.56.200 (alias on Kali) | 88 open | Only `.115` blocked, not the subnet |

The negative test is what makes the block defensible: adding a second address to the
Kali interface and connecting from it showed `.115` blocked while another host on the
same subnet still reached the DC. The rule is host-scoped, not a blanket subnet
block. The playbook's extranet-lockout step maps to the AD account lockout policy,
confirmed earlier at threshold five with a fifteen-minute window.

Two things about this block are honest limitations rather than wins. It targets
`192.168.56.115`, a DHCP lease, so it is brittle: the lease can change and the block
goes stale, or later land on an innocent host. A production control would pin to
something more durable or block at a network chokepoint. And the rule will also stop
Kali from reaching DC01 in future labs, so at phase close it needs disabling or
deleting; `IR-P16-Block-192.168.56.115` is left in place for now as the active
containment, with its name recorded for cleanup.

---

## 9. Recovery

Recovery tagged the attacker IP as threat intelligence, the on-prem reading of the
playbook's "tag bad IPs" step. A single search wrote a reusable lookup:

```spl
| makeresults
| eval ip="192.168.56.115", reason="Phase 16 password spray source (kerbrute, 4771 0x18, 2 accounts)", first_seen="2026-12-19 22:26 EST", added="2026-12-20"
| table ip, reason, first_seen, added
| outputlookup threat_ips.csv
```

![inputlookup threat_ips.csv returning the tagged attacker IP with its context](images/day-16/12-threat-ip-lookup.png)
*The attacker IP tagged in a reusable threat-intel lookup, verified with `inputlookup`*

`inputlookup threat_ips.csv` returned the single row, so a future detection can join
against it to auto-flag known-bad sources, the same idea as the Phase 15 IOC work and
a natural feed into later SOAR enrichment. The cloud recovery steps, MFA as primary
auth, Identity Protection risk policies, mailbox-rule persistence hunts, are all
Entra or M365 features and are deferred to Phase 24.

---

## 10. ATT&CK Mapping

| Technique | Evidence |
|---|---|
| T1110.003 Brute Force: Password Spraying | 4771 `0x18` from `192.168.56.115` across two distinct accounts in one tight window; a third, disabled, account targeted but not logged |
| Possible, not observed: T1078 Valid Accounts | No successful auth followed. Searched and ruled out for this source and window |

---

## 11. What It Proves, and What It Doesn't

| Question | Known | Cannot conclude | Evidence needed |
|---|---|---|---|
| Was this a spray? | One source, multiple accounts, `0x18`, tight window | Intent behind it | Not resolvable from logs; context is the lab |
| Did any account fall? | No 4768/4769/4624 success from the source | Nothing further; this is a clean negative | Covered |
| How many accounts were targeted? | Two logged; a third disabled account produced no event | The true count from 4771s alone | The attacker-side tool output, which named three |
| Is the block durable? | `.115` is cut off now | Whether it holds | `.115` is DHCP; a lease change voids it |

---

## 12. Mistakes and Lessons

The legacy-authentication step was mapped wrong at first, to NTLM auditing, and only
reading Microsoft's own page corrected it to a cloud Conditional Access control that
doesn't apply here. Mapping a cloud runbook to an on-prem lab is most of the work in
a phase like this, and the discipline is to label honestly rather than force a match.

The lost first spray was the sharpest lesson. Running three VMs on 16 GB froze the
host, and `current_only=1` then ensured the stranded events never backfilled after
the reboot. Two lessons sit on top of each other there: a hard two-VM limit for this
hardware, and the knowledge that the forwarder's duplicate-prevention setting creates
a guaranteed visibility gap across any collector outage. The workaround, spraying with
Splunk down and letting the forwarder queue, works only because DC01 itself stays up.

The disabled account was the most instructive technical finding. A spray of three
accounts logged two failures, and the missing one wasn't a logging fault but an
account that never generated the event. That reshaped the detection threshold and is
the kind of thing that quietly breaks a rule tuned on an assumption.

Smaller notes worth keeping: the source IP lives in `Client_Address`, not `src_ip`;
Splunk displayed UTC while the raw events were Eastern, which emptied an early search;
and the free Splunk licence has no alerting, so the detection lives as a report with
the alert parameters documented. None of these are failures, but each would waste
time on the next investigation if forgotten.

---

## 13. Open Items

The firewall block `IR-P16-Block-192.168.56.115` stays as active containment but
must be disabled or deleted before any future lab needs Kali to reach DC01. The
detection is a saved report, not a live alert, until this lab runs on a licence that
allows scheduling. The cloud-only playbook steps, MFA, Identity Protection, legacy-
auth blocking, mailbox persistence, are logged as deferred and are the substance of
Phase 24. Two prior-log errata that this work depended on are already closed: Day 11
now points to Campfire-2 for the 4768 `PreAuthType 0` / `0x17` detection condition,
and Day 13's Section 7.5 records the IAM-11 re-application. Everything carried from
Phases 12 through 15 and the earlier checkpoints remains open.

---

## 14. How I'd Explain It in an Interview

> In Phase 16 I executed Microsoft's published password-spray incident-response
> playbook end to end, using the Midnight Blizzard intrusion as the scenario. The
> interesting part is that Microsoft's runbook is written for cloud identity and my
> lab is on-prem Active Directory, so I mapped every step to an on-prem equivalent
> and was explicit about which steps don't apply and why. About a third of them are
> cloud-only and I pushed those to a later cloud phase.
>
> I generated the spray from a Kali box with kerbrute, three accounts, one wrong
> password, kept under the lockout threshold. The detection side is where I learned
> the most. The spray hit three accounts but the domain controller only logged two
> failures, because one account was disabled from an earlier hardening phase, so the
> KDC rejected it before it ever produced a 4771. That told me a spray against N
> accounts doesn't reliably produce N events, and it changed how I set my detection
> threshold.
>
> I wrote the detection as a proper Sigma rule, validated it with sigma check,
> converted it to SPL with pySigma, and then found the converted query returned
> nothing because Sigma's canonical field name didn't match my environment's
> extraction. I fixed that with a field-mapping pipeline rather than hand-editing the
> SPL, so the rule stayed portable, then layered the spray aggregation on top: one
> source, two or more distinct accounts, in a short window.
>
> For containment I blocked the attacker IP at the domain controller's firewall and
> proved it both ways, that the attacker was cut off and that I hadn't blocked the
> rest of the subnet. I was careful to note the block targets a DHCP address, so it's
> a brittle control and I'd pin to something more durable in production. Then I tagged
> the IP as threat intel and confirmed no account had actually been compromised.
