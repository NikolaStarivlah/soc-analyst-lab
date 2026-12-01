# Day 02 Lab Log — Phase 2 Complete: Elastic SIEM, Fleet, Sysmon, Windows Telemetry, and Suricata IDS

**Phase Completed:** Phase 2 — Elastic SIEM + Windows Endpoint Telemetry + Suricata IDS
**Focus:** Elasticsearch, Kibana, Fleet Server, Elastic Agent, Sysmon, Windows Event Logs, Suricata IDS, Kibana Discover, Dashboards, Troubleshooting

---

## Purpose

Phase 1 left three networked VMs with a working host-only subnet and NAT
internet access. This phase turned that into an actual working SIEM pipeline:
Elasticsearch and Kibana for log storage and analysis, Fleet for central agent
management, Elastic Agent plus Sysmon for deep Windows endpoint telemetry, and
Suricata for network-based IDS visibility.

## Lab Environment Used

| System | Detail |
|---|---|
| **Ubuntu-SIEM** | `192.168.56.112` (host-only) / `10.0.2.15` (NAT) — Ubuntu Server 24.04, 8GB RAM. Hosts Elasticsearch, Kibana, Fleet Server, and Suricata |
| **windows10victim** | `192.168.56.114` (host-only) — Windows 10 Pro, 4GB RAM. Enrolled as a Fleet-managed endpoint, running Elastic Agent + Sysmon |

The full VM build details are in Day 01's log.

## Tools Installed

| Tool | Version / detail |
|---|---|
| Elasticsearch | 9.5.0 |
| Kibana | 9.5.0 |
| Fleet Server | Self-managed, running as an Elastic Agent on Ubuntu-SIEM |
| Elastic Agent | 9.5.0 (Windows build, on windows10victim) |
| Sysmon | SwiftOnSecurity configuration |
| Suricata IDS | 8.0.6 (Emerging Threats Open ruleset) |

---

## Elasticsearch Installation

Elasticsearch went onto Ubuntu-SIEM from the official Elastic APT repository
(9.x branch), with the standard GPG key and `sources.list.d` setup. Elastic's
built-in security autoconfiguration took care of TLS and the `elastic`
superuser password on its own. No manual `elasticsearch.yml` editing was
needed, because `http.host` defaults to `0.0.0.0` out of the box.

A quick check confirmed it:

```bash
sudo curl --cacert /etc/elasticsearch/certs/http_ca.crt -u elastic:<password> https://192.168.56.112:9200
```

It came back with a valid cluster JSON response ("You Know, for Search").

## Kibana Installation & Access

Kibana came from the same repository, but unlike Elasticsearch, it does **not**
expose itself automatically. `server.host` had to be changed from the default
`localhost` to `0.0.0.0` in `/etc/kibana/kibana.yml` before a browser on the
host machine could reach it. It connected to Elasticsearch through an
enrollment token and the browser-based enrollment/verification flow.

## Fleet Server Setup

Fleet Server runs self-managed on Ubuntu-SIEM itself, which is fine for a lab
and avoids a separate dedicated host. Kibana's Fleet → Agents → Add Fleet
Server → Quick Start wizard generated a service token and CA fingerprint, and
the install went through the Elastic Agent CLI with `--fleet-server-es`,
`--fleet-server-policy`, `--fleet-server-port=8220`, and `--insecure` (needed
because Quick Start uses a self-signed cert).

## Windows Endpoint Enrollment + Sysmon

windows10victim joined Fleet under a new `windows-victim-policy`, using the
Windows x86_64 Elastic Agent build and the enrollment command Kibana generated
(again with `--insecure`).

Sysmon was installed separately, outside Fleet, with the well-known
**SwiftOnSecurity** configuration:

```powershell
Invoke-WebRequest -Uri https://download.sysinternals.com/files/Sysmon.zip -OutFile Sysmon.zip
Invoke-WebRequest -Uri https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml -OutFile sysmonconfig-export.xml
.\Sysmon64.exe -accepteula -i sysmonconfig-export.xml
```

I confirmed it was working locally in Event Viewer
(`Applications and Services Logs > Microsoft > Windows > Sysmon > Operational`)
before ever looking in Kibana. That's a good habit: it separates "is the tool
broken" from "is the pipeline broken."

Getting Sysmon data into Elastic took a second Fleet integration: the dedicated
**Windows** integration package, which is separate from **System** (System only
covers the Security, Application, and System event channels). Adding it with
"Sysmon Operational" enabled unlocked the `windows.sysmon_operational` data
stream.

## Suricata IDS Installation

Suricata 8.0.6 came from the OISF stable PPA (`ppa:oisf/suricata-stable`). It
watches the host-only interface (`enp0s8`) instead of the NAT interface,
because that's the adapter that actually sees VM-to-VM lab traffic. `HOME_NET`
is the lab's `192.168.56.0/24` subnet. `suricata-update` pulled the Emerging
Threats Open ruleset: 68,195 rules loaded, 52,254 enabled.

Validation happened locally. `eve.json` was actively logging real flow, TLS,
and HTTP metadata (including JA3/JA4 fingerprints) for legitimate lab traffic,
like Elastic Agent talking to Elasticsearch and the browser talking to Kibana.
`fast.log` stayed empty, which is correct: it only gets written on an actual
signature match, and nothing in normal lab traffic triggers the Emerging
Threats ruleset. Per the roadmap, Suricata's job in Phase 2 is local validation
only; shipping its logs into Elastic is a Phase 5 (Network Traffic Analysis)
task.

## First Kibana Dashboard

The first dashboard, **"Phase 2 - SOC Lab Overview,"** has five panels built
in Kibana Lens against the `logs-*` data view:

| # | Panel | What it shows |
|---|---|---|
| 1 | **Sysmon Event Volume Over Time** | Line chart, event count over time |
| 2 | **Top Sysmon Event Codes** | Bar chart; dominated by code 11 (FileCreate) and code 1 (Process Create), with 13 (Registry value set) and 3 (Network connection) also present |
| 3 | **Top Sysmon Processes** | Bar chart on `process.name`; top hits included `mscorsvw.exe`, `svchost.exe`, `TiWorker.exe` |
| 4 | **Top Parent Processes** | Bar chart on `process.parent.name`; `svchost.exe`, `services.exe`, and `smss.exe` led |
| 5 | **Sysmon Network Connections – Destination IP** | Bar chart filtered to network-connection events only (`event.code:"3"`), since `destination.ip` is empty on non-network Sysmon events |

---

## Troubleshooting Notes

This phase had several real troubleshooting moments, and each one was traced
to a root cause instead of patched around.

| Problem | What Was Checked | Root Cause | Fix |
|---|---|---|---|
| Kibana returned HTTP 503 "License information could not be obtained" right after setup | `journalctl -u kibana` | Missing Kibana saved-object encryption keys — the Debian package doesn't auto-generate them the way Elasticsearch auto-generates its security config. Kibana was stuck in a Fleet-setup retry loop; the 503 was a downstream symptom | Generated keys with `kibana-encryption-keys generate`, added the 3 lines to `kibana.yml`, restarted Kibana |
| Windows agent enrolled and showed `fleet: HEALTHY`, then flipped to Unhealthy — every data-shipping component failing with `dial tcp 10.0.2.15:9200 ... actively refused` | `elastic-agent status` on the Windows host | The Fleet Server install command's `--fleet-server-es=https://10.0.2.15:9200` auto-wrote a global default Fleet output in `kibana.yml`. That NAT-adapter IP was correct for Ubuntu-SIEM referring to itself, but Windows inherited the same output — and `10.0.2.15` on Windows resolves to *its own* NAT adapter, where nothing is listening | Fleet UI refused to edit the preconfigured output ("cannot be updated outside of kibana config file"), so the IP was corrected directly: `sed -i` on `xpack.fleet.outputs` in `kibana.yml`, then restart Kibana |
| After the output fix, most components went Healthy — but the agent's own self-monitoring components stayed stuck on the old IP | Kibana logs showed a "mismatched revisions" warning for the policy | Stale cached policy revision on the agent side | `Restart-Service "Elastic Agent"` on Windows forced a fresh policy pull (revision bumped 1 → 2), fully Healthy |
| Sysmon confirmed running locally (280+ events in Event Viewer), System integration confirmed shipping real Security/Application logs — but zero results querying for `Microsoft-Windows-Sysmon` | Discover, filtered by `event.provider` | Sysmon writes to its own separate event log channel (`Microsoft-Windows-Sysmon/Operational`), which the **System** integration does not collect | Added the separate **Windows** integration to the agent policy with "Sysmon Operational" enabled — no changes needed on the endpoint itself, the policy update deployed automatically |

The lesson worth remembering: any IP baked into a Fleet Server (or similar) CLI
install command turns into a semi-permanent global default that *other*
enrolled hosts inherit. Next time it should be the host-only IP from the start,
even though the NAT IP is technically valid for the machine doing the install.

---

## What Phase 2 Proved

A working Elastic Stack SIEM pipeline can run end to end on a single Ubuntu VM,
with ingest, storage, and visualization all living together and talking to
each other correctly.

Fleet-managed agents add a layer of indirection (policies, outputs,
integrations) that behaves differently from a standalone Beat. Output config in
particular is global by default, in a way that isn't obvious until it breaks a
*second* host.

Sysmon and Windows' native Security/Application/System logs are genuinely
separate pipelines under the hood, even though both end up in the same
Elasticsearch cluster. "The agent is healthy" and "the specific telemetry I want
is flowing" are two different questions.

And Suricata can be fully installed, tuned, and validated without touching
Elastic at all. Network IDS and endpoint SIEM complement each other, but each
runs independently.

## Skills Practiced

Linux service management (`systemctl`, `journalctl`) was the first diagnostic
tool for almost everything this phase, and reading structured JSON logs
(`eve.json`) against known traffic was the main way to validate Suricata. In
Kibana, the work was building Discover queries from general to specific, which
caught field-name mismatches like `host.name` vs `host.hostname` along the way,
and building Lens visualizations (axis and breakdown mechanics, field vs.
quick-function config).

Underneath it all was a "verify before declaring done" discipline. Every fix in
this log was confirmed with a follow-up check, not assumed to have worked.

---

## Checklist

| Item | Status |
|---|---|
| Elasticsearch installed, secured, and verified | Done |
| Kibana installed, exposed to the host browser, and verified | Done |
| Fleet Server deployed and healthy | Done |
| Windows endpoint enrolled and healthy | Done |
| Sysmon installed with SwiftOnSecurity config, verified locally and in Elastic | Done |
| Suricata installed, configured on the correct interface, and validated | Done |
| First SOC dashboard built (5 panels) and saved to the Kibana library | Done |
| All issues hit were root-caused and documented | Done |

---

## Summary

> In Phase 2 of my SOC lab, I built a working Elastic-based SIEM pipeline from
> scratch: Elasticsearch and Kibana on the Ubuntu SIEM VM, a self-managed Fleet
> Server, and a Windows 10 endpoint enrolled with Elastic Agent and Sysmon for
> deep process, registry, and network telemetry. Ingestion was validated in
> Kibana Discover, a 5-panel dashboard covers event volume, top event codes,
> top processes, top parent processes, and network connections, and Suricata
> IDS adds network-layer visibility.
>
> Four real issues came up along the way: missing Kibana encryption keys, a
> Fleet output pointing at the wrong network interface, a stale agent policy
> cache, and a missing Windows Event Log channel integration. Each one was
> traced from symptom to root cause with logs and status commands, not
> guesswork. By the end, the lab had gone from a set of connected VMs to a
> working SOC environment producing telemetry, ready for Phase 3.
