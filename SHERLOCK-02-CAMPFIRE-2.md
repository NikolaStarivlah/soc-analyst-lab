# Sherlock 02 - Campfire-2 (Hack The Box)

**Completed December 17, 2026** (picked Dec 13, worked Dec 17)

**Platform:** Hack The Box Sherlocks - Campfire-2, DFIR, Very Easy, retired

**Evidence:** one `Security.evtx` from domain controller `DC01.forela.local`
(1,092 KB extracted, 152 events)

## The Short Version

Someone on workstation `172.17.79.129` AS-REP roasted the domain account
`arthur.kyle` at **2024-05-29 06:36:40 UTC**. The domain controller issued a
TGT for that account with no pre-authentication and RC4 encryption, which is
exactly what an attacker needs to crack the password offline. Sixty-nine
seconds later, the same IP requested a normal service ticket as
`happy.grunwald`, which ties that account to the attacking machine.

Only one of the eleven TGT requests in the log came from somewhere other than
the DC itself. The whole case came down to reading two fields correctly,
`PreAuthType` and `TicketEncryptionType`, and then pivoting on the IP to find
who was behind it.

## Why I Picked It

On Day 11 I built the attack surface for this myself: `svc_legacy` with
`DoesNotRequirePreAuth=True`. That log documented the exposure but never
showed what using it looks like. Campfire-2 is the attacker's side of the same
setting, so the two together cover both ends. It's also an identity attack on
a domain controller, which leads into the Phase 16 password-spray playbook.
It's retired, so a public write-up is allowed.

---

## 1. My Predictions Before Opening the File

As with Brutus, the predictions went down before the evidence was opened:

| # | Prediction |
|---|---|
| P1 | The roast shows up as Event ID **4771** |
| P2 | The roastable marker is **`DoesNotRequirePreAuth=True`** |
| P3 | **A user added to and removed from Domain Admins** |

Looking back, P1 came from Day 11's password spray, which I investigated
through 4771 pre-auth failures. P3 is the wording of a different Day 11
scenario, the Domain Admins change, not a reasoned guess about this case.

Before opening anything, I revised P1 after thinking it through. If an
account doesn't require pre-auth, the KDC never checks a pre-auth stamp for
it, so there's no failure to log under 4771. The ticket request itself is
logged under **4768**. P2 got a similar correction: `DoesNotRequirePreAuth` is
a PowerShell property name on the AD account, so a DC event wouldn't print it.
It would show the effect inside the 4768 request instead. I didn't name the
field at that point, so that part stayed open.

Section 8 compares all three against what the log showed.

---

## 2. Getting the Evidence Open

The archive held a single file:

| File | Compressed | Size | Modified |
|---|---|---|---|
| `Security.evtx` | 25 KB | 1,092 KB | 2024-05-29 12:41 PM |

![Archive contents: one Security.evtx](images/sherlock-02/01-archive-contents.png)

Windows' built-in extractor failed on it twice: first with error
`0x80004005: Unspecified error`, then with "The destination file could not be
created." HTB password-protects Sherlock archives, and the encryption it uses
is one the built-in Windows zip handler can list but not extract. Retrying
won't fix it. 7-Zip extracted it fine. The failed attempts had left a broken
`campfire-2` folder in Downloads, so I deleted that and extracted again into a
clean folder.

![Windows extraction error 0x80004005](images/sherlock-02/02-windows-extract-error.png)

![Windows: destination file could not be created](images/sherlock-02/03-windows-extract-error-2.png)

Because it's a raw `.evtx`, Splunk wasn't an option: my Splunk server runs on
Ubuntu, and Linux Splunk can't parse raw Windows event logs. At 152 events,
Event Viewer was enough: **Action → Open Saved Log**.

---

## 3. Scoping the Log

The full log covers about seven and a half minutes:

| | Event Viewer (local) | UTC |
|---|---|---|
| First event | 2024-05-29 2:33:53 AM | 06:33:53 |
| Last event | 2024-05-29 2:41:14 AM | 06:41:14 |

Every event is from `DC01.forela.local`, domain `FORELA`.

![Full log, 152 events](images/sherlock-02/04-full-log-152-events.png)

Event Viewer converts timestamps to the viewing machine's local time, not the
time on the DC. For May 29, Toronto was on daylight time (UTC−4), so the gap
here is four hours, not the five I'd get with today's offset. The safe habit is
to take times from **Details → XML View → `TimeCreated SystemTime`**, which is
always UTC.

---

## 4. The Eleven TGT Requests

**Filter Current Log** on `4768` left 11 events between 2:34:36 and 2:39:54
local. Opening each one and recording the same fields made the outlier
obvious:

![Filter Current Log on 4768](images/sherlock-02/05-filter-4768.png)

![The eleven 4768 events](images/sherlock-02/06-4768-eleven-events.png)

| # | Time (local) | Account | Client Address | Pre-Auth Type | Ticket Enc. Type | Ticket Options |
|---|---|---|---|---|---|---|
| 1-4 | 2:34:36-2:34:37 | DC01$ | ::1 | 2 | 0x12 | 0x40810010 |
| 5 | 2:35:09 | Administrator | ::1 | 2 | 0x12 | 0x40810010 |
| **6** | **2:36:40** | **arthur.kyle** | **::ffff:172.17.79.129 : 61965** | **0** | **0x17** | **0x40800010** |
| 7-10 | 2:39:44 | DC01$ | ::1 | 2 | 0x12 | 0x40810010 |
| 11 | 2:39:54 | Administrator | ::1 | 2 | 0x12 | 0x40810010 |

The ten normal requests share a pattern. They come from `::1` (the DC asking
itself), use pre-auth type `2` (the encrypted timestamp) and get AES256 tickets
(`0x12`). The DC's own computer account, `DC01$`, accounts for eight of them.

![Baseline: a routine DC01$ TGT request](images/sherlock-02/07-baseline-dc01-4768.png)

Row 6 breaks every one of those:

| Field | Normal | Row 6 | Why it matters |
|---|---|---|---|
| Pre-Authentication Type | 2 | **0** | No pre-auth was sent. The DC handed back encrypted TGT material without checking that the requester knew the password |
| Ticket Encryption Type | 0x12 (AES256) | **0x17 (RC4-HMAC)** | RC4 cracks offline far faster than AES, so attackers ask for it |
| Client Address | ::1 (localhost) | **172.17.79.129** | The only request from another machine on the network |
| Ticket Options | 0x40810010 | 0x40800010 | One flag missing. Consistent with a tool building the request, but not enough on its own |
| Realm | FORELA / FORELA.LOCAL | forela.local (lowercase) | Another small sign of a hand-built request. Noted, not relied on |

![Row 6: arthur.kyle, pre-auth type 0, RC4](images/sherlock-02/08-roast-arthur-kyle-4768.png)

---

## 5. The Roast Itself

The XML view of row 6 gave the exact values and the UTC time:

```xml
<EventID>4768</EventID>
<TimeCreated SystemTime="2024-05-29T06:36:40.2463627Z" />
<EventRecordID>6241</EventRecordID>
<Computer>DC01.forela.local</Computer>
<Data Name="TargetUserName">arthur.kyle</Data>
<Data Name="TargetDomainName">forela.local</Data>
<Data Name="TargetSid">S-1-5-21-3239415629-1862073780-2394361899-1601</Data>
<Data Name="ServiceName">krbtgt</Data>
<Data Name="TicketOptions">0x40800010</Data>
<Data Name="Status">0x0</Data>
<Data Name="TicketEncryptionType">0x17</Data>
<Data Name="PreAuthType">0</Data>
<Data Name="IpAddress">::ffff:172.17.79.129</Data>
<Data Name="IpPort">61965</Data>
```

`Status 0x0` means the DC issued the ticket. A request for a roastable account
succeeds by design. That's why this attack doesn't show up as failures, and
why a 4771-based spray detection would never see it.

---

## 6. Who Was on 172.17.79.129

AS-REP roasting needs no credentials, so the 4768 event names the victim, not
the attacker. To find the attacker, I filtered the whole log on the source IP
with a manual XPath query (**Filter Current Log → XML → Edit query
manually**):

```xml
*[EventData[Data[@Name='IpAddress']='::ffff:172.17.79.129']]
```

![XPath filter on the source IP](images/sherlock-02/09-xpath-ip-filter.png)

Two events came back, consecutive in the log:

| Record | Time (UTC) | Event | Account | Service | Enc. Type | Status |
|---|---|---|---|---|---|---|
| 6241 | 06:36:40 | 4768 TGT, no pre-auth | arthur.kyle (target) | krbtgt | 0x17 | 0x0 |
| 6242 | 06:37:49 | 4769 service ticket | **happy.grunwald@FORELA.LOCAL** | DC01$ | 0x12 | 0x0 |

![IP pivot showing both events](images/sherlock-02/10-ip-pivot-two-events.png)

```xml
<EventID>4769</EventID>
<TimeCreated SystemTime="2024-05-29T06:37:49.2273727Z" />
<EventRecordID>6242</EventRecordID>
<Data Name="TargetUserName">happy.grunwald@FORELA.LOCAL</Data>
<Data Name="ServiceName">DC01$</Data>
<Data Name="TicketOptions">0x40810000</Data>
<Data Name="TicketEncryptionType">0x12</Data>
<Data Name="IpAddress">::ffff:172.17.79.129</Data>
<Data Name="IpPort">61975</Data>
<Data Name="Status">0x0</Data>
```

A 4769 can only be issued to someone who already holds a TGT, so
`happy.grunwald` was an authenticated domain account working from
`172.17.79.129` sixty-nine seconds after the roast. This one looks normal: AES
encryption and standard options.

What this does and doesn't prove matters for containment. The DC log puts
`happy.grunwald` on the attacking machine at the time of the attack, so it's
the account to contain. It doesn't prove the person who owns that account ran
the roast. The session could have been hijacked, or the machine could be
shared. Closing that would take endpoint evidence from `172.17.79.129`:
process creation (Sysmon Event 1 or 4688) around 06:36 UTC showing a roasting
tool such as Rubeus or Impacket's `GetNPUsers`.

---

## 7. Ruling Out Group Changes

To test P3, I filtered for group membership changes:
`4728,4729,4732,4733,4756,4757`. **0 events.**

![Group-change filter returning 0 events](images/sherlock-02/11-group-change-filter-zero.png)

That's a solid negative, not a logging gap. The log already contains 4799
events (group membership enumerated), and 4799 belongs to the same Security
Group Management audit subcategory as 4728/4729. That auditing was on, so a
membership change in this window would have been logged. The result only
covers this one DC's log between 06:33:53 and 06:41:14 UTC.

---

## 8. What My Predictions Got Right and Wrong

| # | Prediction | Result | What the evidence actually showed |
|---|---|---|---|
| P1 | Event ID 4771 | **Wrong, revised to 4768 before opening the log, and the revision was right** | Record 6241 is a successful 4768. A roastable account never produces a pre-auth failure, so 4771 can't see this attack |
| P2 | `DoesNotRequirePreAuth=True` | **Right idea, wrong place** | The setting appears in the event as `PreAuthType 0`, paired with RC4 (`0x17`). I hadn't named the field, so the log filled that gap |
| P3 | Domain Admins add/remove | **Not observed** | 0 group-change events, with group auditing confirmed active. This was a Day 11 scenario, not something this case was likely to contain |

P1 taught the most. On Day 11 the spray showed up as 4771 failures, so I
expected Kerberos attacks to look like failures. AS-REP roasting is the
opposite: the attack succeeds, and the evidence is in what the ticket looks
like, not whether it was issued.

---

## 9. Timeline (UTC)

| Time | Source | Activity |
|---|---|---|
| 06:33:53 | DC01 | Log begins |
| 06:34:36-06:34:37 | DC01$ (::1) | Four routine TGT requests, pre-auth 2, AES |
| 06:35:09 | Administrator (::1) | Routine TGT request on the DC |
| **06:36:40** | **172.17.79.129** | **TGT for arthur.kyle issued with no pre-auth, RC4 (record 6241)** |
| 06:37:49 | 172.17.79.129 (happy.grunwald) | Service ticket for DC01$, AES (record 6242) |
| 06:39:44 | DC01$ (::1) | Four routine TGT requests |
| 06:39:54 | Administrator (::1) | Routine TGT request |
| 06:41:14 | DC01 | Log ends |

Times other than records 6241 and 6242 are Event Viewer local times converted
at UTC−4, since only those two were read from the XML.

---

## 10. ATT&CK Mapping

| Technique | Evidence |
|---|---|
| T1558.004 Steal or Forge Kerberos Tickets: AS-REP Roasting | Record 6241: 4768 for arthur.kyle, `PreAuthType 0`, `0x17` |
| T1078.002 Valid Accounts: Domain Accounts | happy.grunwald authenticated from the attacking IP (record 6242). Likely compromised, not confirmed |
| Possible, not observed: T1110.002 Password Cracking | The usual next step with an RC4 AS-REP hash. Cracking happens offline and leaves nothing on the DC |

---

## 11. HTB Task Answers

| Task | Question | Answer |
|---|---|---|
| 1 | When did the attack occur / when was the ticket requested | 2024-05-29 06:36:40 |
| 2 | Targeted user account | arthur.kyle |
| 3 | SID of that account | S-1-5-21-3239415629-1862073780-2394361899-1601 |
| 4 | Internal IP of the compromised asset | 172.17.79.129 |
| 5 | Account used to perform the attack | happy.grunwald |

All five were accepted.

![Completed tasks](images/sherlock-02/12-tasks-complete.png)

---

## 12. What It Doesn't Prove, and Production Follow-Up

| Question | Known | Cannot conclude | Evidence needed |
|---|---|---|---|
| Was arthur.kyle's password cracked? | RC4 AS-REP material was issued | Whether cracking succeeded | Any later logon as arthur.kyle from an unexpected source (4624/4768 with pre-auth) |
| Did happy.grunwald's owner run it? | The account was active on 172.17.79.129 at 06:37:49 | Who was at the keyboard | Endpoint process telemetry from 172.17.79.129 |
| What tool was used? | Ticket options and lowercase realm suggest a crafted request | Which tool | Process creation or command-line logging on the source host |
| Were other accounts roasted? | Only one AS-REP in this window | Activity outside 06:33-06:41 or on other DCs | Wider log range, all DCs |

In a real environment I'd treat arthur.kyle's password as exposed. Next steps:
re-enable pre-auth on that account unless something documented needs it off,
reset the password, disable or reset happy.grunwald while scoping, isolate
`172.17.79.129` for endpoint review, and run a query for every account with
`DoesNotRequirePreAuth` set. As a standing detection, alert on any 4768 with
`PreAuthType 0`, especially with `0x17`, from a non-DC address.

That last point closes a gap from Day 11. The `svc_legacy` follow-up said to
"monitor Kerberos AS-REQ activity (4768) for the account" but didn't say what
to look for. This case answers it: `PreAuthType 0` and `TicketEncryptionType
0x17`. The Day 11 log needs an erratum pointing here, the same way Capstone 02
points to Day 15.

---

## 13. Mistakes and Lessons

Two of my predictions came from memory of Day 11 instead of reasoning about
this attack. 4771 was right for the spray, and the Domain Admins line was
copied from another scenario. Revising P1 before opening the log was the right
move, but the lesson is to start from how the attack works, not from which
event ID showed up last time.

The extraction failure cost some time. Windows offered "Try Again" on an error
that retrying can't fix. Recognizing the error as an encryption-support
problem, not a damaged file, got me to 7-Zip quickly. Cleaning out the broken
folder before extracting again kept the evidence folder clean.

Twice I reported the wrong view. The first count I gave was 152, the whole log,
because the filter hadn't been applied, and the header bar showed it. Later I
pasted the event's XML when the next step needed the filter's XML. The habit
to take away is to read the header bar ("Filtered: ... Number of events:")
before trusting a count.

The time-zone point is worth keeping. Event Viewer silently converts to local
time using the offset for the event's date, so a May event viewed in December
shows a four-hour gap, not five. `SystemTime` in the XML avoids the question
entirely.

The bigger lesson is about what "normal" looks like. Nearly every 4768 in this
log was the DC talking to itself. Without that baseline, an analyst could read
eleven TGT requests as noise. With it, one row stands out on four separate
fields.

---

## 14. How I'd Explain It in an Interview

> For my second Hack The Box Sherlock I investigated an AS-REP roasting attack
> from a single domain controller Security log. I'd built the vulnerable
> setting myself in my lab, a service account with Kerberos pre-auth disabled,
> so this was the attacker's side of my own finding.
>
> My first prediction was wrong in a useful way. I expected a 4771 pre-auth
> failure, because that's how my password-spray lab showed up. But a roastable
> account never fails pre-auth, so the evidence is a successful 4768. Ten of
> the eleven TGT requests came from the DC itself with pre-auth type 2 and
> AES. One came from a workstation with pre-auth type 0 and RC4, which is the
> crackable hash an attacker wants.
>
> AS-REP roasting doesn't need credentials, so that event names the victim,
> not the attacker. I pivoted on the source IP and found a service-ticket
> request from the same machine a minute later as happy.grunwald, which tied
> that account to the attack. I was careful to call it the account to contain,
> not proof of who ran it. That would need endpoint logs from the
> workstation.
