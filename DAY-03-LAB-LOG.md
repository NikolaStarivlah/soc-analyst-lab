# Day 03 Lab Log — Phase 3 Complete: Wazuh XDR Deployment

**Phase Completed:** Phase 3 — Wazuh XDR (Second Detection Platform)
**Focus:** Dedicated Wazuh server build, Windows agent enrollment, endpoint telemetry validation, account/privilege-escalation detection, File Integrity Monitoring, Security Configuration Assessment, Vulnerability Detection, Elastic vs. Wazuh comparison

---

## Purpose

Phase 2 left the lab with a working Elastic-based SIEM pipeline
(Elasticsearch, Kibana, Fleet, Sysmon, Suricata). This phase added **Wazuh** as
a second, XDR-style detection platform on its own dedicated VM. The idea was to
compare a flexible SIEM/log-analytics workflow with a built-in
endpoint-security one, and to enroll the same Windows 10 victim as a
Wazuh-monitored endpoint alongside its existing Elastic Agent.

```text
Windows 10 Victim VM -> Wazuh Agent -> Wazuh Server / Indexer / Dashboard
```

Only wazuh-server and windows10victim had to run for this phase. Elastic and
Kali stayed powered off.

## Lab Environment Used

| System | Detail |
|---|---|
| **wazuh-server** (new VM) | Ubuntu Server, 8192 MB RAM, 4 CPU, 80 GB dynamic VDI. Adapter 1 = Host-only, Adapter 2 = NAT |
| Host-only IP | `192.168.56.116` (interface `enp0s3`) |
| NAT IP | `10.0.2.15` (interface `enp0s8`) |
| Username | `nikola` — kept consistent with Ubuntu-SIEM's own username convention |
| SSH | `ssh nikola@192.168.56.116` |
| **windows10victim** | Now dual-monitored: Elastic Agent + Sysmon (from Phase 2) plus the new Wazuh agent. Host-only IP confirmed as `192.168.56.114`, matching the IP recorded back in Phase 1/2, as expected |

One thing to watch: the adapter-to-interface naming came out flipped compared
to Ubuntu-SIEM, where `enp0s3` was NAT. VirtualBox doesn't guarantee consistent
naming across VMs, so always confirm with `ip a`.

## Build Steps

Ubuntu Server went onto wazuh-server with the default guided partitioning
(entire disk, LVM: `/` as a ~39 GB ext4 logical volume, `/boot` 2 GB ext4, and
the remaining ~39 GB left free in the volume group for headroom). OpenSSH was
enabled during the install, and both NICs were left on DHCP.

Then the Wazuh all-in-one stack:

```bash
sudo apt update && sudo apt upgrade -y
sudo apt install -y curl wget apt-transport-https unzip gnupg
curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh
sudo bash ./wazuh-install.sh -a
```

The install was clean. Wazuh Manager, Indexer, Filebeat, and Dashboard (v4.14.7)
all started with no errors, and the dashboard came up at
`https://192.168.56.116` (self-signed cert, so the browser warning is
expected). The admin credentials generated at install time went straight into
a password manager and aren't recorded here.

The Windows agent was deployed from the dashboard (Endpoints → Deploy new
agent): MSI package, server address `192.168.56.116`, agent name `wazuhsoclab`,
group `default`. I ran the generated install command in an elevated PowerShell
on windows10victim, followed by `NET START Wazuh`. The dashboard showed the
agent **Active**: IP `192.168.56.114`, OS Microsoft Windows 10 Pro
10.0.19045.6456, version 4.14.7.

---

## Tests Performed

### Basic Endpoint Activity

The first test was `whoami`, `ipconfig`, `net user`, and
`net localgroup administrators` on the Windows victim. They're all read-only and
don't touch the Windows Security Log, so none of them mapped to a specific
alert. Two background service-state alerts did land in the same window,
though (service startup type changed, VSS service state change), which
confirmed the telemetry pipeline was genuinely live.

### Account Creation and Administrator Group Change

```powershell
net user testwazuh <password> /add
net localgroup administrators testwazuh /add
net localgroup administrators testwazuh /delete
net user testwazuh /delete
```

That produced 13 alerts in the test window, 2 of them at Level 12+. The alert
set matched what I expected: Administrators Group Changed, Domain Users Group
Changed, Users Group Changed, and User account enabled/changed/deleted.

The key alert's raw document showed `rule.id: 60154`, `rule.level: 12`,
`rule.description: "Administrators Group Changed"`, `rule.mitre.id: T1484`,
`rule.mitre.tactic: Defense Evasion, Privilege Escalation`, and
`rule.mitre.technique: Domain Policy Modification`.

The other alerts in the same sequence map to different MITRE techniques,
though. Rule 60109 ("User account enabled or created") and rule 60110 ("User
account changed") map to account-creation and manipulation techniques like
T1136/T1098/T1078, not to the T1484 on the group-change alert. So the MITRE
mapping has to be checked on the specific alert being cited, not assumed to
cover the whole test sequence.

### File Integrity Monitoring (FIM)

The first FIM attempt, on the default agent config, produced nothing.
`C:\Users\Public` simply wasn't a monitored directory in `ossec.conf`'s
`<syscheck>` block.

My first fix was wrong. I pasted an entire new `<syscheck>...</syscheck>` block
right after the existing opening tag, which left the original block's contents
(the real `<frequency>43200</frequency>`, the default monitored directories,
ignore rules, and `<windows_registry>` entries) stranded outside any
`<syscheck>` element. That's invalid XML. I caught it and undid it before
restarting the service.

The second fix was a single line inside the *existing* `<syscheck>` block,
right after `<disabled>no</disabled>`, with nothing else touched:

```xml
<directories check_all="yes" realtime="yes" report_changes="yes">C:\Users\Public</directories>
```

Before restarting, Notepad's Find confirmed exactly one `</syscheck>` closing
tag was left in the file:

```powershell
Restart-Service -Name Wazuh
```

The first test run had happened before the fix and restart, so it didn't count.
The re-run:

```powershell
echo "first test" > C:\Users\Public\wazuh-fim-test.txt
Start-Sleep -Seconds 10
echo "second test" >> C:\Users\Public\wazuh-fim-test.txt
Start-Sleep -Seconds 10
del C:\Users\Public\wazuh-fim-test.txt
```

It produced 3 `syscheck` alerts, **File added to the system**, **Integrity
checksum changed**, and **File deleted**, covering the full create, modify,
and delete lifecycle.

### Security Configuration Assessment (SCA)

SCA needed no manual trigger, since the agent runs it automatically on startup.
The results against the CIS Microsoft Windows 10 Enterprise Benchmark v4.0.0:

```text
Passed: 117 | Failed: 302 | Not applicable: 5 | Score: 27% | Checks: 424
```

That high failure rate is the *expected* result for a default Windows 10 VM
that isn't domain-joined. CIS enterprise hardening checks (password history,
minimum password length, account lockout policy, and so on) just aren't
configured out of the box. It's a legitimate hardening-gap finding, not a lab
problem.

### Vulnerability Detection

Vulnerability Detection populated on its own, with no manual
syscollector-interval tuning. About 15 minutes after install was enough for the
default sync and scan to finish.

```text
Critical: 13 | High: 561 | Medium: 179 | Low: 4 | Pending: 0
Total: 757 findings
```

That total will keep growing as the CVE feed updates, which doesn't indicate
any problem with the lab.

---

## Troubleshooting Notes

| Problem | What Was Checked | Root Cause | Fix |
|---|---|---|---|
| Ubuntu installer's mirror check failed mid-install | N/A — installer dialog | Transient timing/DNS blip while the NAT adapter was still negotiating | Selected "Try again now" once; when still failing, selected Continue — base install completes fine from ISO media, confirmed real connectivity right after with `apt update` |
| `ping 8.8.8.8` and `ping` to the NAT gateway (`10.0.2.2`) both failed "Destination Host Unreachable" | `ip route` (showed correct `default via 10.0.2.2 dev enp0s8`), `sudo apt update` (succeeded, hit real mirrors over HTTP) | ICMP is dropped somewhere in this host's VirtualBox NAT path or host network — not a routing problem | None needed — confirmed real connectivity via `apt update`/TCP instead of ping. Noting for future reference: don't use ping as the connectivity test on this host, use apt/curl |
| FIM didn't detect the first file test | `<syscheck>` config in `ossec.conf` | `C:\Users\Public` wasn't a monitored directory | Added a single `<directories>` line inside the existing `<syscheck>` block, restarted the agent |
| First FIM config edit broke the XML structure | Reviewed the pasted block before restarting | Pasted a whole duplicate `<syscheck>...</syscheck>` block instead of one line, orphaning the original block's contents outside any element | Undid the edit, made a minimal single-line insertion instead, confirmed exactly one closing `</syscheck>` tag remained via Find |
| First FIM test run produced no alerts even after realizing the config needed a fix | Command order in PowerShell history | The test commands were run *before* the config fix and agent restart | Re-ran the FIM test after the fix was actually live |

---

## Elastic vs. Wazuh Comparison

From the hands-on work in this phase: Wazuh's built-in modules (Threat Hunting,
FIM, SCA, Vulnerability Detection) gave immediate, opinionated security
visibility with zero dashboard-building. The account/group-change alert fired
with a rule ID, severity, and MITRE mapping all on its own. Elastic gives raw
telemetry and full control over how it's searched, filtered, and visualized
(the 5-panel custom dashboard from Phase 2), but the same detection logic would
have to be built by hand. That's the core trade-off. Wazuh is an XDR-style
endpoint security and compliance platform, purpose-built and ready out of the
box. Elastic is a flexible SIEM/log-analytics platform, with more
visualization power but more setup work to get security-specific detections.

The broader context below is **not** verified in this lab; it comes from
outside research I'm keeping for future job-search reference. Wazuh is commonly
associated with SIEM/XDR endpoint monitoring, FIM, vulnerability detection, and
compliance. Elastic Security is positioned more around SIEM/analytics with
AI-assisted threat detection, UEBA, and attack discovery, and it shows up often
in SOC and detection-engineering job postings, alongside certification paths
like Elastic Certified Engineer. It's worth exploring later (for example,
Elastic Security as an analytics layer on top of a Wazuh-monitored
environment), but as industry context, not something proven hands-on here. The
Wazuh+Kali pairing seen so often in home-lab tutorials is more likely because
both are free, open-source, and easy to bundle, not because of any technical
dependency between them.

---

## What Phase 3 Proved

A dedicated Wazuh VM can be built and fully installed with the all-in-one
installer without disturbing the existing Elastic pipeline from Phase 2. And a
single Windows endpoint can report to two independent detection platforms
(Elastic Agent and Wazuh Agent) at the same time without conflict.

The built-in XDR-style detections (FIM, SCA, Vulnerability Detection, MITRE
mapping) work close to out of the box, but some still need explicit agent-side
configuration, like FIM's monitored-directory list, before they produce
anything. "The agent is active" and "the telemetry I want is flowing" are still
two different questions.

Two practical lessons came out of the troubleshooting. Ping isn't a reliable
connectivity test on this host's VirtualBox NAT setup, so TCP-based checks
(`apt update`, `curl`) are the way to validate connectivity from here on. And
pasting whole blocks into an XML config instead of single targeted lines is an
easy way to silently corrupt its structure, so tag balance gets checked (with
Find, for example) before restarting any service that depends on the file.

## Skills Practiced

On the SOC analyst side, the phase covered agent deployment and endpoint
monitoring, alert triage, the Threat Hunting dashboard, and Windows event
analysis. The detections were user and group changes, privilege escalation, and
File Integrity Monitoring, plus MITRE ATT&CK mapping, including checking the
mapping on each alert instead of trusting a summary, and reviewing high-severity
alerts.

On the security analyst side, it covered endpoint posture review, CIS benchmark
assessment, vulnerability detection, compliance-style reporting, security
configuration assessment, and finding hardening gaps. The troubleshooting added
XML config repair and connectivity diagnosis, specifically telling an ICMP
failure apart from real TCP connectivity.

---

## Checklist

| Item | Status |
|---|---|
| Dedicated Wazuh VM created and installed | Done |
| SSH access configured (matching Phase 1/2 convention) | Done |
| Wazuh all-in-one installed, dashboard accessible | Done |
| Windows Wazuh agent enrolled and active | Done |
| Basic endpoint telemetry confirmed flowing | Done |
| Account creation / Administrators group change detection confirmed, with correct MITRE mapping verified | Done |
| File Integrity Monitoring confirmed (add/modify/delete all captured) | Done |
| Security Configuration Assessment confirmed (CIS Windows 10 benchmark) | Done |
| Vulnerability Detection confirmed | Done |
| Elastic vs. Wazuh comparison completed | Done |
| Snapshots taken | Done |

**Snapshots:**

```text
wazuh-server:     Phase3-Wazuh-Server-Installed-Agent-Connected
windows10victim:  Phase3-Wazuh-Agent-FIM-SCA-VulnDetection-Working
```

---

## Summary

Wazuh XDR is now a second detection platform alongside the existing Elastic
SIEM lab: a dedicated Ubuntu Server VM, the Wazuh manager, indexer, and
dashboard installed with the all-in-one script, and the Windows 10 victim
enrolled as a Wazuh agent on top of its existing Elastic Agent. Every core
detection module was validated hands-on: account and privilege-escalation
detection with correct MITRE ATT&CK mapping, File Integrity Monitoring across
the full add/modify/delete lifecycle, Security Configuration Assessment against
the CIS Windows 10 benchmark, and Vulnerability Detection. There was real
troubleshooting along the way too: a false-alarm ICMP connectivity scare,
settled by testing actual TCP connectivity, and a config-editing mistake caught
and fixed before it could break the agent.

Side by side, Wazuh delivers ready-to-use security detections and compliance
checks with minimal setup, while Elastic offers more flexible, self-directed
visualization and log analytics, at the cost of building detection logic by
hand. Together they give the lab both a general-purpose SIEM and a
purpose-built XDR/endpoint-security platform to compare and correlate from here
on.
