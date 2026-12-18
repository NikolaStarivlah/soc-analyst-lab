# Phase 15 Lab Log - Threat Intelligence and IOC Enrichment

**Completed December 2, 2026** (sessions Dec 1, 2)

**Track 4 - Cybersecurity Analyst Operations**

**Supporting data:** [`PHASE-15-IOC-LIST.csv`](./PHASE-15-IOC-LIST.csv) (23 indicators), [`PHASE-15-ATTACK-COMPARISON.csv`](./PHASE-15-ATTACK-COMPARISON.csv) (19 techniques)

## The Short Version

The intrusion I investigated in Capstone 02 behaves like APT29 but is not
APT29's own toolkit. Fourteen of the nineteen techniques I observed or
uncovered match what MITRE ATT&CK documents for the group, including several
distinctive ones: payloads hidden inside images, saved Chrome passwords stolen,
certificate private keys exported, and SDelete used to clean up. The files
themselves tell a different story. Two of them trace back to MITRE's public
Adversary Emulation Library, and the main implant is labelled as Pupy, an
open-source remote access tool that does not appear in APT29's ATT&CK profile.
That is consistent with what the dataset is: a published emulation of APT29.

Enrichment also corrected my own earlier work. A file I logged in Capstone 02
as Sysinternals `accesschk.exe` doing permission recon is not the real tool.
It is unsigned, flagged by 48 of 71 vendors, and in the dataset it ran for 19
seconds and wrote a file called `passwordsDB`. That is consistent with browser
credential theft, and the Capstone 02 mapping has been corrected.

The most useful lesson for a SOC is how often reputation was wrong in the
safe direction. The persistence payload scores 2 of 68. The confirmed attacker
IP from Practice Checkpoint 01 has zero public reports. Both would have been
waved through by anyone treating a clean score as a verdict.

All activity reviewed here is historical, from a public dataset, a training
lab, and simulated phishing reports. No production systems were involved.

| What the phase needed | What I did |
|---|---|
| IOC set | 23 indicators from Capstone 02, Practice Checkpoint 01 and Day 07, defanged, each tied to its case, role and ATT&CK technique |
| Reputation checks | 16 lookups across VirusTotal and AbuseIPDB; 7 indicators recorded as not enrichable, with the reason |
| TTP mapping | 19 techniques compared against ATT&CK G0016 (APT29): 14 listed, 5 not |
| Threat brief | Key judgments with confidence, detection recommendations, and which indicators are worth blocking |
| Corrections | One Capstone 02 finding overturned (`accesschk.exe`), one opsec mistake logged (URLs submitted to VirusTotal) |

---

## 1. Rebuilding the Capstone 02 Index First

The plan was to pull file hashes out of the APT29 data still sitting in
Splunk. The first search came back with 0 events, and so did the simplest
possible count:

```spl
index=capstone02 | stats count by EventID
```

![capstone02 returning 0 events](images/day-15/01-empty-index.png)

Zero events at the index level meant the data itself was gone, not that a
filter was wrong. The 2020 timestamps suggested Splunk's retention policy, and
splunkd logs every bucket it freezes, so `_internal` could confirm it:

```spl
index=_internal sourcetype=splunkd capstone02 (component=BucketMover OR frozen OR freeze)
| table _time component log_level _raw
| sort _time
```

| Log value | Meaning |
|---|---|
| `frozenTimePeriodInSecs=188697600` | Default retention, 6 years |
| `latest=1588390100` | 2020-05-02 03:28:20 UTC, the dataset's last event |
| `now=1796220666` | 2026-12-02 14:11:06 UTC |
| `SplunkdSpecificInitThread` | Freeze ran as splunkd started |
| `freeze succeeded` + `frozen_buckets` | Deleted; no frozen archive configured |

![_internal BucketMover entries showing the capstone02 freeze](images/day-15/02-bucketmover-freeze.png)

The data had survived Capstone 02 only because a hot bucket is exempt from the
age check. Once splunk-soc restarted and the bucket rolled to warm, its newest
event was already more than six years old, and the bucket was frozen three
minutes before my first search. `MAX_DAYS_AGO`, which I'd raised during
Capstone 02, controls what Splunk accepts at ingest, not how long it keeps it,
so nothing warned me.

Retention had to be fixed before re-uploading, or the same thing would happen
at the next restart:

```bash
sudo -u splunk /opt/splunk/bin/splunk btool indexes list capstone02 --debug | grep -E "\[capstone02\]|frozenTimePeriodInSecs"
# /opt/splunk/etc/apps/search/local/indexes.conf [capstone02]
# /opt/splunk/etc/system/default/indexes.conf    frozenTimePeriodInSecs = 188697600
sudo -u splunk nano /opt/splunk/etc/apps/search/local/indexes.conf
```

```ini
[capstone02]
frozenTimePeriodInSecs = 315360000
```

```bash
sudo systemctl restart Splunkd
sudo -u splunk /opt/splunk/bin/splunk btool indexes list capstone02 | grep frozenTimePeriodInSecs
# frozenTimePeriodInSecs = 315360000
```

Ten years keeps the 2020 data until 2030, and only `capstone02` is affected.
The re-upload went through Add Data with the same settings as Capstone 02:
`apt29_evals_day1_manual.zip`, source type `capstone02_json`, host
`apt29_day1`, index `capstone02`. The zip gave a "preview not supported"
warning, which meant the saved source type was the only thing telling Splunk
how to read timestamps.

![Add Data review: capstone02_json, apt29_day1, capstone02](images/day-15/03-add-data-review.png)

```spl
index=capstone02 | stats count min(_time) as first max(_time) as last | convert ctime(first) ctime(last)
```

| Check | Capstone 02 | Phase 15 reload |
|---|---|---|
| Events | 196,071 | **196,016** |
| First | 2020-05-02 02:55:26 | 2020-05-02 02:55:26.493 |
| Last | 2020-05-02 03:28:20 | 2020-05-02 03:28:20.170 |

![Reloaded index: 196,016 events, original time range](images/day-15/04-reload-count.png)

The time range matches to the second, but 55 events (0.03%) are missing
compared with the Capstone 02 load. That's too small to affect anything here,
and it's unresolved.

---

## 2. Building the IOC List

Capstone 02's IOC table had file paths but no hashes, and the C2 addresses
were private lab IPs that no reputation service would know. Sysmon Event 1
records hashes, so I pulled them straight from Splunk rather than retyping
64-character strings from a screenshot:

```spl
index=capstone02 EventID=1
  (Image="*3aka3*" OR Image="*\\hostui.exe" OR Image="*\\Temp\\python.exe" OR Image="*\\Rar.exe" OR Image="*\\sdelete64.exe" OR Image="*\\accesschk*.exe")
| rex field=Hashes "SHA256=(?<sha256>[A-F0-9]{64})"
| rex field=Hashes "IMPHASH=(?<imphash>[A-F0-9]{32})"
| stats min(_time) as first_seen values(Image) as paths values(Hostname) as hosts count by sha256 imphash
| convert ctime(first_seen)
| sort first_seen
```

`*3aka3*` avoids having to match the hidden right-to-left override character
in the `.scr` name, which Splunk displays as `â€®`. The search returned 6
unique hashes from 15 process starts. One detail stood out before any lookup:
`sdelete64.exe` had the same hash in `Program Files\SysinternalsSuite` on
SCRANTON and in `C:\Windows\Temp` on NASHUA, so the tool was copied from one
host to the other. The export became the base of `PHASE-15-IOC-LIST.csv`, with
the CP01 IPs and Day 07 domains added from those logs.

![Sysmon Event 1 hashes for the six payloads and tools](images/day-15/05-hash-search.png)

---

## 3. What This Covers

| Source | What it is | Indicators taken |
|---|---|---|
| Capstone 02 | OTRF Security-Datasets APT29 Day 1 emulation (May 2, 2020), 4 Windows hosts, re-indexed in Splunk | 6 SHA256 hashes, 2 C2 IPs, 3 host artifacts |
| Practice Checkpoint 01 | CyberDefenders CVE-2024-3400 (Palo Alto GlobalProtect) lab, April 2024 activity | 3 public IPs |
| Day 07 | Five simulated phishing reports | 5 domains, 3 URLs, 1 sender address, 1 attachment name |

Of the 23 indicators, 16 could be looked up. The other 7 were private lab
addresses, host-only artifacts, a free-mail sender, or an attachment that was
never hashed. Lookups used VirusTotal and AbuseIPDB, and the technique
comparison used the ATT&CK APT29 page (G0016, version 6.2, last modified July
31, 2026).

---

## 4. Key Judgments

| # | Judgment | Confidence | Basis |
|---|---|---|---|
| KJ1 | The Capstone 02 activity is an emulation of APT29 tradecraft, not the group's own tooling | **High** | 14 of 19 techniques match G0016; two payloads have MITRE's `adversary_emulation_library` as their VirusTotal execution parent; implant labelled Pupy, which is public and not in G0016's software list |
| KJ2 | The `accesschk.exe` on SCRANTON was not the genuine Sysinternals tool | **High** | Unsigned; 48/71; imports only KERNEL32 and CRYPT32; seen in a `Modified-SysInternalsSuite.zip`; ran 19 s with no arguments |
| KJ3 | That same file collected browser credentials | **Moderate** | Uploaded elsewhere as `chrome-passwords.exe`; wrote `passwordsDB` 2 ms after loading `crypt32.dll`; later loaded the DPAPI library set. File contents were never observed |
| KJ4 | Hash reputation alone would have missed the persistence payload | **High** | `hostui.exe` 2/68 (last analysed 2022); caught in Capstone 02 by behaviour only |
| KJ5 | The CP01 attacker IP has no public reputation, and a 0% AbuseIPDB score does not separate attacker from scanner | **High** | All three CP01 IPs score 0%, with 0, 12, and 143 reports respectively |
| KJ6 | `35.171.159.164` cannot be tied to the CP01 intrusion | **Low** (role unknown) | 12 reports from 2022 to 2026 on a reassignable AWS address; CrowdSec saw abuse about two years ago, not clearly April 2024 |
| KJ7 | The Day 07 lookalike domains were never registered, and one is a stock training example | **Moderate** | No WHOIS, DNS, or HTTP response for any; `docusign-secure.net` appears only in public training write-ups and a sample `.eml` |

---

## 5. File Enrichment

| ID | File (as seen in dataset) | VT | Signed | First submitted | What it turned out to be |
|---|---|---:|---|---|---|
| C02-01 | `<RLO>cod.3aka3.scr` | 59/72 | No | 2020-04-23 | Initial-access payload, labelled Pupy / Patpoopy. Submitted 9 days before the emulation ran |
| C02-02 | `C:\Windows\Temp\python.exe` | 39/70 | No | 2019-12-10 | UPX-packed Python program with the C2 address `192.168.0.4` built in. Execution parent: MITRE emulation library |
| C02-03 | `C:\Windows\System32\hostui.exe` | **2/68** | No | 2020-04-22 | Persistence payload. Nearly invisible to reputation. Execution parent: MITRE emulation library |
| C02-04 | `sdelete64.exe` | 0/72 | Yes (Sysinternals) | 2018-12-11 | Genuine tool, malicious use. Same hash on both hosts |
| C02-05 | `Rar.exe` | not recorded | Yes (win.rar GmbH) | 2019-04-29 | Genuine tool, malicious use |
| C02-06 | `accesschk.exe` | 48/71 | **No** | 2017-03-31 | **Not genuine.** Browser credential stealer in disguise |

![VirusTotal: cod.3aka3.scr, 59/72, Patpoopy](images/day-15/06-vt-scr-detection.png)

![VirusTotal details: imphash and submission history for C02-01](images/day-15/07-vt-scr-details.png)

Every import hash VirusTotal reported matched what Sysmon recorded, with one
exception. Sysmon logged `python.exe` with an import hash of all zeros while
VirusTotal computed a real one for the same SHA256. Why Sysmon failed on that
file is unresolved.

The family labels were the weakest evidence on these pages. `python.exe` came
back as `trojan.lazagne/swrort`, naming a password dumper and a Metasploit
payload family, when its observed behaviour was a C2 callback. Packaged Python
programs tend to get labelled after whichever well-known Python tool they
resemble. I recorded the label and gave it low weight.

### 5.1 The `accesschk.exe` correction

In Capstone 02 I mapped this file to T1083 (File and Directory Discovery)
because of its name. That was an assumption, and enrichment knocked it over.
Splunk showed the sequence that made the case:

```spl
index=capstone02 (Image="*\\accessChk.exe" OR ParentImage="*\\accessChk.exe" OR SourceImage="*\\accessChk.exe")
| table _time EventID Hostname User CommandLine ParentImage TargetFilename TargetObject DestinationIp
| sort _time
```

```spl
index=capstone02 (Image="*\\accessChk.exe" OR "passwordsDB")
| eval detail=coalesce(ImageLoaded, TargetFilename, CommandLine, ScriptBlockText)
| stats count min(_time) as first values(Image) as image by EventID detail
| convert ctime(first)
| sort first
```

| Time (UTC) | Sysmon event | Detail |
|---|---|---|
| 03:04:36.294 | 1 - Process create | `accesschk.exe`, no arguments, user `DMEVALS\pbeesly`, parent attacker PowerShell |
| 03:04:36.295 - .299 | 7 - Image load | 32-bit loads through WOW64; no `advapi32.dll`, which a real permission checker needs |
| 03:04:37.285 | 7 - Image load | `crypt32.dll` |
| **03:04:37.287** | **11 - File create** | **`C:\Program Files\SysinternalsSuite\passwordsDB`** |
| 03:04:55.375 - .376 | 7 - Image load | `sspicli`, `rpcrt4`, `cryptbase`, `bcryptprimitives`, `sechost` (the DPAPI decryption path) |
| 03:04:55.376 | 5 - Process end | Ran about 19 seconds |

![accesschk.exe events: process start, image loads, passwordsDB created](images/day-15/08-accesschk-events.png)

![Libraries loaded by the fake accesschk, including crypt32 and the DPAPI set](images/day-15/09-accesschk-libraries.png)

The genuine accesschk prints its usage text and exits when run without
arguments. This one worked for 19 seconds and left an output file. The mapping
is now T1036.005 (Match Legitimate Name or Location) and T1555.003 (Credentials
from Web Browsers). Nothing else in the dataset touches `passwordsDB`
afterwards, but Sysmon does not log file reads, so whether it left the network
stays open.

---

## 6. Network Indicators

| IP | Role | Owner | VT | AbuseIPDB | Notes |
|---|---|---|---:|---|---|
| `192.168.0[.]5` | CAP02 C2 (1234, 443) | Private | - | - | Not enrichable |
| `192.168.0[.]4` | CAP02 C2 (8443) | Private | - | - | Not enrichable, but found hardcoded in C02-02 by the VT sandbox |
| `54.162.164[.]22` | **CP01 confirmed attacker** | AWS us-east-1 | 0/92 | 0%, **0 reports** | Never reported anywhere |
| `35.171.159[.]164` | CP01 possible second actor | AWS us-east-1 | 0/92 | 0%, 12 reports (2022-11 to ~2026-09) | CrowdSec: brute force, HTTP crawl, HTTP DoS about two years ago |
| `173.212.201[.]205` | CP01 ruled-out scanner (control) | Contabo VPS | 0/92 | 0%, **143 reports**, first 2024-04-02 | 83 passive DNS records since 2018; two third-party web logs from April 2024 contain it |

The control sample did its job. The noisy, untargeted scanner has a long
public record that starts the same month it hit the CP01 lab, and other
organisations' access logs caught it too. The attacker who actually exploited
CVE-2024-3400 and planted a root cron job has nothing on record at all. A
short-lived cloud address used against a single target leaves no trail for
reputation services to learn from.

AbuseIPDB's confidence score decays to 0% after 60 quiet days, which is why
all three read the same. The report history is what separates them.

![AbuseIPDB: 54.162.164.22, 0%, not in database](images/day-15/10-abuseipdb-attacker.png)

![AbuseIPDB: 173.212.201.205, 0%, 143 reports](images/day-15/11-abuseipdb-scanner.png)

![AbuseIPDB: 35.171.159.164, 0%, 12 reports](images/day-15/12-abuseipdb-second-actor.png)

![VirusTotal: 35.171.159.164, CrowdSec crowdsourced context](images/day-15/13-vt-crowdsec.png)

---

## 7. Phishing Domains (Day 07)

| Domain | VT | WHOIS / DNS | Assessment |
|---|---:|---|---|
| `micros0ft-security[.]com` | 0/92 | None | Consistent with never registered; VT tags it `dga` |
| `micros0ft-security-login[.]com` | 0/92 | None | Consistent with never registered |
| `okta-verification[.]com` | 0/92 | None | Consistent with never registered |
| `secure-invoices-payments[.]com` | 0/92 | None | Consistent with never registered |
| `docusign-secure[.]net` | 0/92 | No IPs | Used as an example phishing domain in public training material |

![VirusTotal: micros0ft-security.com, 0/92, dga tag](images/day-15/14-vt-domain-dga.png)

None of this weakens the Day 07 verdicts. Those cases were decided on sender
and link domains not belonging to the brands they imitated, which holds
whether or not the domains exist. The `docusign-secure.net` result is a
reminder that a "hit" on an indicator can lead to a blog post or a training
sample rather than an adversary. Checking what the match actually is comes
before treating it as intelligence.

![docusign-secure.net relations: only sample4.eml](images/day-15/15-vt-docusign-relations.png)

![docusign-secure.net in public training write-ups](images/day-15/16-vt-docusign-google.png)

Confirming "never registered" would take a registry lookup such as ICANN RDAP.
VirusTotal sometimes lacks WHOIS for live domains too, so I've kept the
wording at "consistent with".

---

## 8. Comparison with APT29 (ATT&CK G0016)

| Result | Count | Techniques |
|---|---:|---|
| Listed for APT29 | 14 | T1036.005, T1204.002, T1059.001, T1548.002, T1027.003, T1027.002, T1059.006, T1105, T1547.001, T1555.003, T1552.004, T1021.006, T1560.001, T1070.004 |
| Not listed | 5 | T1036.002, T1003.001, T1569.002, T1570, T1571 |

Two of the listed techniques came from enrichment rather than from Capstone
02: UPX packing (T1027.002) and Python-based malware (T1059.006), both seen in
C02-02.

Strength of match varies a lot, and counting them equally would overstate the
case. The distinctive matches carry the weight:

| Technique | Emulation | ATT&CK on APT29 |
|---|---|---|
| T1070.004 File Deletion | SDelete wiped archives and tools | Same tool named |
| T1555.003 Browser Credentials | Fake accesschk wrote `passwordsDB` | Stole saved Chrome passwords (SolarWinds) |
| T1027.003 Steganography | Payload decoded from `monkey.png` pixels | Payloads hidden in images (Operation Ghost) |
| T1027.002 Software Packing | `python.exe` packed with UPX | Same packer named |
| T1552.004 Private Keys | Machine certificates exported with keys | AD FS keys and certificates taken (SolarWinds) |

PowerShell, a UAC bypass, and tool downloads also match, but almost every
intrusion set does those things, and the UAC entry does not even say which
method APT29 used. They add little.

Two matches are only partial. ATT&CK describes APT29 persistence through
Registry Run keys, while the emulation used the Startup folder, which sits in
the same sub-technique. And APT29 is listed for credential dumping through SAM,
LSA secrets, and DCSync, but not for reading LSASS memory directly, which is
what the emulation did on two hosts. Either the emulation went beyond the
documented behaviour or the documentation is incomplete. I can't tell which
from these sources.

The five unlisted techniques share a theme. Apart from the RLO filename and
the LSASS reads, they describe how the operator moved and stayed in touch: the
PsExec service, copying a tool between hosts, and C2 on ports 1234 and 8443.
Those are choices an emulation team makes about plumbing. The listed ones are
the tradecraft the emulation set out to reproduce. WinRM lateral movement is
the exception and is documented for APT29. This is an observation about one
dataset, not a rule.

**On attribution.** A strong technique overlap is evidence that activity is
consistent with a group, not proof of who did it. Techniques are published,
shared, and copied, and an emulation copies them on purpose. Here the tools
and their provenance settle the question. In a real case with no such
provenance, the right wording would stop at "consistent with known APT29
tradecraft".

---

## 9. Detection and Hunting Recommendations

| # | What to detect | Why | Data needed |
|---|---|---|---|
| R1 | Unsigned executable in `C:\Windows\System32` launched from a StartUp-folder `.lnk` or `.bat` | Catches `hostui.exe` where reputation (2/68) would not | Sysmon 1 + 11; signature status from Sysmon 7 or EDR |
| R2 | A process named after a Sysinternals tool that is unsigned, or that loads `crypt32.dll` and writes a file in its own folder | Catches the fake `accesschk.exe` by behaviour | Sysmon 1, 7, 11 |
| R3 | PowerShell reading pixel data from an image file and passing the result to `IEX` | The steganography loader is distinctive and documented for APT29 | PowerShell 4104 script block logging |
| R4 | `sdelete`/`sdelete64` or `rar.exe a -hp` running from `Temp`, `Downloads`, or a non-admin context | Genuine signed tools used for staging and cleanup; hash blocking would hit legitimate copies | Sysmon 1 with command line |
| R5 | Never auto-close on a 0% reputation score | The real attacker IP and persistence payload were both "clean" | SOAR / triage runbook change |
| R6 | Keep CAP02-DET-01 (Folder `shell\open\command` hijack) | Already built and tested in Capstone 02 | Sysmon 12/13 |

R2 has a catch in my own lab. The Sysmon configuration on the Windows endpoint
has Image Load (Event 7) disabled, a gap first recorded in Day 04. The
detection that proved the `accesschk` correction here could not run there
until that changes.

### 9.1 Which indicators are worth operationalising

| Indicator | Use | Reason |
|---|---|---|
| C02-01, C02-02, C02-03, C02-06 hashes | Block and hunt | Malicious and specific to the emulation tooling |
| C02-04, C02-05 hashes | **Do not block** | Genuine signed tools; blocking them breaks legitimate admin work. Hunt by context (R4) |
| `192.168.0.4` / `.5` | Internal hunt only | Lab-private addresses, meaningless elsewhere |
| `54.162.164.22` | Historical context only | AWS addresses get reassigned; blocking today could hit an unrelated customer |
| Day 07 domains | Low value | Consistent with never registered |

---

## 10. Gaps and Open Items

Whether `passwordsDB` was retrieved by the attacker is unresolved. Sysmon
records that the file was created, not that it was read or sent, so this needs
network evidence. The dataset's PCAPs are set aside for Phase 18 and would be
the place to close it.

The role of `35.171.159.164` stays open. Its reports span four years on an
address AWS can reassign, and the report details sit behind an AbuseIPDB
login. A report dated in April 2024 would be needed to connect it to CP01.

The Checkpoint 01 decoded payload URLs are missing from this list. My CP01 log
recorded the `/update` path but not the host, and the lab access has expired,
so I left them out rather than reconstruct them.

The Sysmon import-hash mismatch on `python.exe` (all zeros versus a real value
on VirusTotal) is unexplained. The `.scr` file's VirusTotal Relations tab, which
might confirm `192.168.0.5` as hardcoded the way `python.exe` confirmed
`.0.4`, wasn't checked. And `Rar.exe`'s detection ratio wasn't recorded.

---

## 11. Mistakes and Method Notes

Looking up the three Day 07 URLs in VirusTotal **submitted them for scanning**,
because VirusTotal had never seen them. Each report shows a fresh timestamp
from my session. Its scanners then tried to reach those sites. Here it cost
nothing, since the domains don't resolve. In a live case the owner of a
phishing page could see scanners arrive at a URL only victims knew about and
take the page down. Hash lookups don't do this, which is why the file side was
safe. My rule from here on is to search the bare domain first and submit a
full URL only when policy allows it and tipping off the owner is acceptable.
Bare-domain searches also refreshed those records, which leaves a smaller trace
but still a trace.

![URL report timestamped during my own session: the lookup submitted it](images/day-15/17-vt-url-submitted.png)

One query trap came back. `stats ... by detail` silently dropped the Sysmon
Event 5 row because its `detail` value was empty, so 22 events showed as 21
rows. It's the same trap as `stats ... by user` in Capstone 02.

---

## 12. Change Log

| ID | Change | Where | Rollback | Status |
|---|---|---|---|---|
| P15-C01 | `frozenTimePeriodInSecs = 315360000` added to `[capstone02]` | splunk-soc, `/opt/splunk/etc/apps/search/local/indexes.conf` | Remove the line and `sudo systemctl restart Splunkd` (note: this frees the index to freeze the 2020 data again) | **Kept** |
| P15-C02 | `apt29_evals_day1_manual.zip` re-uploaded to `capstone02` (196,016 events) | splunk-soc | Delete the index's events or restore the `Pre-Capstone02` snapshot | **Kept** |

No lab hosts were changed for the lookups themselves. The Capstone 02 log
needs an erratum pointing here for the `accesschk.exe` correction (Section
5.1), the same way the Day 13 log points to Day 14 for IAM-11.

---

## 13. How I'd Explain It in an Interview

> For my threat intelligence phase I enriched 23 indicators from three earlier
> investigations: an APT29 emulation, a CVE-2024-3400 exploitation lab, and a
> phishing exercise. I pulled the file hashes straight out of Sysmon in Splunk
> rather than retyping them, then worked through VirusTotal and AbuseIPDB.
>
> The biggest takeaway was how often a clean result was wrong. The persistence
> payload scored 2 out of 68, and the confirmed attacker IP had zero abuse
> reports, while a harmless scanner had 143. Enrichment also overturned one of
> my own capstone findings: a file named accesschk.exe was unsigned, flagged by
> 48 vendors, and in Splunk it loaded crypt32, wrote a file called passwordsDB,
> then loaded the DPAPI libraries. I corrected the mapping from discovery to
> browser credential theft.
>
> Then I compared the techniques with APT29's ATT&CK profile. Fourteen of
> nineteen matched, including distinctive ones like image steganography and
> SDelete, but the tools were public emulation tooling, which shows why
> technique overlap supports "consistent with" and not attribution. I also
> logged a mistake: searching full URLs in VirusTotal submitted them for
> scanning, which in a live case could tip off the attacker.


## Up Next

**Phase 16 - Incident Response Playbooks + Containment Decisions**
