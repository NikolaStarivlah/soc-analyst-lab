# SOC Analyst Lab & Roadmap

A public, end-to-end roadmap for becoming a SOC Analyst (L1/L2) and Cybersecurity Analyst — built from a real home lab and documented as the work progresses.

🔗 **Live site:** [nikolastarivlah.github.io](https://nikolastarivlah.github.io)

## About

I'm Nikola, an aspiring SOC Analyst based in Milton, Ontario, working toward SOC L1/L2 and cybersecurity analyst roles.

This repo documents my hands-on path through security operations — SIEM deployment, endpoint telemetry, IDS alerting, Wazuh XDR, phishing investigation, IOC enrichment, log analysis, high-volume triage practice, incident documentation, detection engineering, threat intelligence, and portfolio-ready reporting.

| | |
|---|---|
| **Credentials** | CompTIA Security+ (SY0-701) — Microsoft SC-300 scheduled January 2027 |
| **Education** | Honours Bachelor of Information Sciences (Cyber Security) |
| **Current role** | Building the lab full-time |
| **Previous role** | IT Security Analyst Intern, Sep–Dec 2023 — Samuel, Son & Co., Burlington, ON |

## Current Focus

The roadmap builds toward a production-style SOC practice layer:

- Scripted Kali attacker VM loop + high-volume alert queue review (Elastic + Wazuh)
- SOC ticket writing, severity reasoning, and shift handoff notes
- Splunk Enterprise + Universal Forwarder telemetry pipeline
- SPL investigations across authentication, DNS, PowerShell, and process activity
- Splunk SOC dashboards + Splunk/SPL vs Elastic/KQL workflow comparison
- Detection engineering: Sigma-style rules mapped to MITRE ATT&CK, with before/after false-positive tuning evidence
- Active Directory domain controller build (OUs, users, groups, domain join, Kerberos, DC log forwarding to Splunk)
- Controlled AD attack scenarios: password spray, AS-REP roasting exposure, Kerberoasting-relevant telemetry, privileged group changes, AD enumeration
- Endpoint/EDR-style investigations: PowerShell process chains, persistence mechanisms, Linux cron persistence
- IAM + AD hardening review with safe remediation and change-control decisions
- External practice on unfamiliar cases (CyberDefenders CVE-2024-3400 investigation in ELK), mixed-queue triage with asset-aware severity, and ServiceNow incident lifecycle
- Capstone 02: cold investigation of the public APT29 emulation dataset in Splunk — multi-host timeline, containment, identity hardening report, tested detection
- Vulnerability management with Nessus: uncredentialed vs credentialed Windows scanning, least-privilege scan account and scanner-scoped firewall access, CVSS/VPR/EPSS/CISA KEV prioritization, remediation by registry/GPO/vendor upgrade, risk exception for an end-of-support OS, and validation rescans
- Threat intelligence and IOC enrichment: 23 indicators from three earlier investigations enriched through VirusTotal and AbuseIPDB, file hashes pulled straight from Sysmon in Splunk, techniques compared against MITRE ATT&CK's APT29 profile, and a threat brief with confidence-rated judgments
- Hack The Box Sherlocks as independent external practice, with predictions written before opening the evidence and compared against the results afterwards — SSH brute force on Linux (Brutus) and AS-REP roasting on a domain controller (Campfire-2), the attacker's side of the roastable account I built on Day 11
- Incident response: executed Microsoft's published password-spray playbook (Midnight Blizzard / APT29 framing) against on-prem AD, mapping each cloud step to its on-prem equivalent; generated the spray with `kerbrute`, built the detection as a validated Sigma rule converted to SPL with pySigma, contained the source with a host-scoped firewall block and a negative test, and tagged the attacker IP as threat intel

**Up next:** Phase 17 — GRC, compliance, audit evidence, and risk reporting; plus Sherlock 03 (Campfire-1, Kerberoasting) as the next external-practice case.

This is designed to practice the real SOC motion: sort signal from noise, decide what deserves more time, close benign activity, tune recurring noise, write clean tickets, investigate suspicious emails, extract IOCs, search telemetry across multiple SIEMs, build dashboards, and escalate cleanly.

## Roadmap

| Track | Focus | Status |
|---|---|---|
| 1 — Build Your SOC Lab | Virtual lab setup → Elastic SIEM + Suricata IDS → Wazuh XDR | Complete |
| 2 — SOC L1 Core Workflow | Log fundamentals → attack loop/triage → ticketing → phishing → Splunk → detection tuning | Complete (Phases 4–9 of 6) |
| 3 — Endpoint & Identity Investigation | Active Directory build → AD attack sim → EDR investigation → IAM hardening | Complete (Phases 10–13, Practice Checkpoint 01, Capstone 02 passed) |
| 4 — Cybersecurity Analyst Operations | Vulnerability management → threat intel → IR playbooks → GRC/audit | In progress (Phases 14–16 complete, Phase 17 next) |
| 5 — Deep Investigation & External Practice | Network traffic analysis → malware triage → DFIR → threat hunting → external SOC platforms | Not started (external practice begun early: Sherlocks 01–02) |
| 6 — Cloud SOC & Microsoft Stack | AWS CloudTrail/GuardDuty → Sentinel/Defender/Entra ID | Not started |
| 7 — L2 SOC Automation | Python + SOAR case automation | Not started |
| 8 — Land the Job | Portfolio, resume, LinkedIn, interview prep | Not started |

Capstones: 01 (after Phase 9) · 02 (after Phase 13) · 03 (after Phase 17) · 04 (after Phase 22, before Track 6)

## Technical Skills

**SIEM & Detection** — Splunk, Elastic SIEM, Kibana, Wazuh XDR, Suricata IDS, Sysmon, Fleet/Elastic Agent, Splunk Universal Forwarder — KQL, SPL, raw-event field extraction (`rex`), ingestion-lag analysis, index retention troubleshooting (`frozenTimePeriodInSecs`, `_internal` BucketMover evidence), detection rule authoring, alert tuning, MITRE ATT&CK mapping, Sigma rule authoring and validation (`sigma check`) with Sigma→SPL conversion via pySigma and environment-specific field-mapping pipelines

**Incident Response** — Executing published IR playbooks (Microsoft password-spray runbook) against an on-prem lab, cloud-to-on-prem step mapping, attack generation with `kerbrute`, detection tuning against evidence, host-scoped firewall containment with negative tests, threat-intel IP tagging, and NIST/PICERL-style write-ups with change control and rollback

**SOC Operations** — Alert triage, ServiceNow incident management (assignment, work notes, SLAs), queue management, ticket writing, escalation summaries, shift handoff notes, phishing triage, IOC extraction/enrichment (VirusTotal, AbuseIPDB, Shodan), incident reporting

**Threat Intelligence** — IOC lists with defanging and case provenance, VirusTotal file/IP/domain/URL analysis (detections, signatures, imphash cross-checks, sandbox contacted IPs, execution parents, passive DNS), AbuseIPDB report history vs confidence score, CrowdSec context, MITRE ATT&CK group comparison (G0016), confidence-rated key judgments, separating technique overlap from attribution, lookup opsec (hash vs URL submission)

**Endpoint & Identity** — Windows Event Logs, Sysmon, Active Directory Domain Services, DNS, OUs/users/groups, domain join, Kerberos authentication, AS-REP roasting detection from 4768 (`PreAuthType 0`, RC4 `0x17`, non-DC source), offline `.evtx` analysis in Event Viewer with XPath filters and UTC `SystemTime`, Linux endpoint investigation (auth, cron, process, file-timestamp evidence, `auth.log` vs `wtmp` with `last`/`utmpdump`), IAM/AD hardening review (privileged access, service accounts, Kerberos pre-auth/SPN exposure, Default Domain Policy GPO password/lockout policy, local admin least privilege, AD replication metadata)

**Vulnerability Management** — Nessus Essentials (uncredentialed and credentialed Windows scans, credential-status troubleshooting), CVSS v3 / VPR / EPSS / CISA KEV prioritization with asset criticality, patch-level verification (OS build/UBR, Windows Update Agent API), remediation via registry, Group Policy, and vendor upgrades with SHA-512 verification, risk exceptions with compensating controls, validation rescans, change control with rollback

**Network & Infrastructure** — Wireshark, tcpdump, Nmap, Suricata, pfSense, VirtualBox/VMware Workstation/UTM, Ubuntu Server, Kali Linux, Windows 10/11, host-only networking, NAT, VM snapshots

**Adversary Simulation & Forensics** — Kali Linux, scripted attack loops, Metasploit, Impacket, CrackMapExec, Mimikatz, Volatility, Autopsy, FTK Imager, PEStudio, YARA

## Daily Build Logs

| Day | Log | Summary |
|---|---|---|
| 01 | [DAY-01-LAB-LOG.md](./DAY-01-LAB-LOG.md) | Virtual lab foundation: NAT/host-only networking, VM roles, SSH, snapshots, and troubleshooting. |
| 02 | [DAY-02-LAB-LOG.md](./DAY-02-LAB-LOG.md) | Elastic SIEM, self-managed Fleet Server, Windows Elastic Agent with Sysmon, Suricata IDS, and a first SOC dashboard. Root-caused four pipeline faults, from a wrong Fleet output IP to a missing Sysmon integration. |
| 03 | [DAY-03-LAB-LOG.md](./DAY-03-LAB-LOG.md) | Wazuh XDR as a second detection platform, with the Windows endpoint dual-enrolled alongside Elastic. Covered privilege-escalation detection with ATT&CK mapping, File Integrity Monitoring, CIS benchmark SCA, and vulnerability detection. |
| 04 | [DAY-04-LAB-LOG.md](./DAY-04-LAB-LOG.md) | Log fundamentals across Sysmon, Windows Security/System, Linux, and IDS (20+ scenarios). Found that Elastic Agent normalizes Sysmon into ECS fields and that the default Sysmon config disables Image Load and Process Access. |
| 05 | [DAY-05-LAB-LOG.md](./DAY-05-LAB-LOG.md) | Scripted PowerShell attack loop and high-volume triage in Kibana. Found that `curl.exe` and `nslookup.exe` surface through different Sysmon event types, and closed with escalation notes and a shift handoff. |
| 06 | [DAY-06-LAB-LOG.md](./DAY-06-LAB-LOG.md) | Turned Phase 5 evidence into 5 tickets, 3 escalations, and 2 handoffs built from live Kibana fields. Caught an unscoped Event ID query hitting the wrong log, and used a safe 4625 simulation to show how context changes severity. |
| 07 | [DAY-07-LAB-LOG.md](./DAY-07-LAB-LOG.md) | Triaged 5 simulated phishing reports (M365 credential phish, invoice ZIP, BEC, fake Okta, fake DocuSign). Reversed two premature "benign" calls by tracing lookalike domains back to their real owners. |
| 08 | [DAY-08-LAB-LOG.md](./DAY-08-LAB-LOG.md) | Splunk Enterprise plus a Universal Forwarder pipeline from the Windows endpoint. Fixed a Sysmon channel-access block on the forwarder's virtual account, then ran 10 SPL investigations and built 3 SOC dashboards. |
| 09 | [DAY-09-LAB-LOG.md](./DAY-09-LAB-LOG.md) | 6 validated Splunk alerts and 3 Sigma-style rules mapped to ATT&CK. Tuned an outbound-connection rule from 52 matches to 0, and traced runaway Sysmon duplication to a known forwarder defect (mitigated with `current_only=1`). |
| 10 | [DAY-10-LAB-LOG.md](./DAY-10-LAB-LOG.md) | Built DC01, promoted `nikola.local`, joined the endpoint, and forwarded DC logs to Splunk. Investigated Kerberos pre-auth failures (4771) and a privileged group change (4728), and root-caused eight build issues, including a time-zone Kerberos failure hidden by a success-only audit policy. |
| 11 | [DAY-11-LAB-LOG.md](./DAY-11-LAB-LOG.md) | Five controlled AD scenarios in Splunk: password spray, an AS-REP roastable account, Kerberoast telemetry, a Domain Admins change, and AD enumeration. Two formal tickets; caught a `current_only=1` gap that dropped events and a capture made under the wrong account. |
| 12 | [DAY-12-LAB-LOG.md](./DAY-12-LAB-LOG.md) | Three endpoint cases with verified cleanup: a PowerShell process chain, scheduled-task persistence, and Linux cron persistence. Worked around raw-XML Sysmon with `rex` and measured ~15 minutes of forwarder lag before trusting the timeline. |
| 13 | [DAY-13-LAB-LOG.md](./DAY-13-LAB-LOG.md) | IAM review of every `nikola.local` account, group, and policy: 11 findings, 9 validated fixes. Found the password policy lived in the Default Domain Policy GPO, so a direct change would have silently reverted, and used replication metadata to show a Phase 10 change never landed. |
| CP01 | [PRACTICE-CHECKPOINT-01-LAB-LOG.md](./PRACTICE-CHECKPOINT-01-LAB-LOG.md) | Unfamiliar CyberDefenders CVE-2024-3400 hunt in ELK, no walkthroughs: decoded payloads, proved compromise through a root cron job, and rebuilt a UTC timeline. Worked a Critical ticket through ServiceNow and re-triaged 10 alerts with asset-aware severity. |
| CAP02 | [CAPSTONE-02-LAB-LOG.md](./CAPSTONE-02-LAB-LOG.md) | Capstone 02 (passed): cold investigation of the public APT29 Day 1 dataset (196K events, 4 hosts) in Splunk, from RTLO initial access through UAC bypass, lsass dumps, lateral movement, and persistence. Delivered a Critical ticket, containment plan, identity hardening report, and a tested detection. |
| 14 | [DAY-14-LAB-LOG.md](./DAY-14-LAB-LOG.md) | Nessus scan → triage → fix → rescan on a domain workstation, using a least-privilege scan account. Prioritized 22 findings by KEV/EPSS/VPR over CVSS, fixed four (22 → 18), logged an end-of-support risk exception, and found a Phase 13 fix that was never applied. |
| 15 | [DAY-15-LAB-LOG.md](./DAY-15-LAB-LOG.md) | 23-indicator IOC list enriched in VirusTotal and AbuseIPDB, with hashes pulled from Sysmon. Overturned a Capstone 02 finding (`accesschk.exe` was consistent with credential theft, not recon) and compared 19 techniques with ATT&CK's APT29 profile without claiming attribution. Data: [IOC list](./PHASE-15-IOC-LIST.csv), [ATT&CK comparison](./PHASE-15-ATTACK-COMPARISON.csv) |
| 16 | [DAY-16-LAB-LOG.md](./DAY-16-LAB-LOG.md) | Executed Microsoft's published password-spray IR playbook (Midnight Blizzard / APT29) against on-prem AD, mapping each cloud step as-written, on-prem-equivalent, or not-applicable. Sprayed with `kerbrute`, built the detection as a validated Sigma rule converted to SPL with pySigma, found a disabled account silently dropped from the 4771s (which reset the threshold), contained the source with a host-scoped firewall block and negative test, and tagged the attacker IP. |

## External Practice

| # | Log | Summary |
|---|---|---|
| S01 | [SHERLOCK-01-BRUTUS.md](./SHERLOCK-01-BRUTUS.md) | Hack The Box Sherlock: Brutus. Investigated an SSH brute force from `auth.log` and `wtmp`, writing my predictions before opening the evidence. Traced 48 failures, a `cyberjunkie` backdoor with sudo, and a persistence toolkit, and recorded the predictions and answers I got wrong. |
| S02 | [SHERLOCK-02-CAMPFIRE-2.md](./SHERLOCK-02-CAMPFIRE-2.md) | Hack The Box Sherlock: Campfire-2. Found an AS-REP roast in a single DC Security log: 1 of 11 TGT requests came from a workstation with no pre-auth and RC4. Pivoted on the source IP to tie `happy.grunwald` to the attacking machine without overclaiming who ran it, ruled out group changes, and recorded a 4771 prediction I had to correct to 4768. |

More logs are added after each lab session.
