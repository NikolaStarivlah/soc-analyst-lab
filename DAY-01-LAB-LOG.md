# Day 1 — Virtual Lab Environment Setup

**Status:** Complete
**Goal:** Stand up the base VMs and networking for the SOC lab (Elastic, Suricata, Sysmon, Wazuh, AD to follow in later phases).

## Environment

| VM | OS | RAM / CPU / Disk | NAT IP | Host-Only IP |
|---|---|---|---|---|
| Ubuntu-SIEM | Ubuntu Server 24.04.4 LTS | 8 GB / 2 vCPU / 80 GB | 10.0.2.15 | 192.168.56.112 |
| windows10victim | Windows 10 Pro (64-bit) | 4 GB / 2 vCPU / 80 GB | 10.0.2.15 | 192.168.56.114 |
| kali-lab | Kali Linux 2026.2 (Xfce) | 2 GB / 2 vCPU / 50 GB | 10.0.2.15 | 192.168.56.115 |

I went with Windows 10 **Pro** instead of Home on purpose. Home can't join an
AD domain, and Phase 10 needs exactly that.

## Network Design

Each VM has two adapters. The host-only subnet, `192.168.56.0/24`, carries
VM-to-VM lab traffic. The NAT adapter gives each VM internet access, and every
VM shows `10.0.2.15` on it, which is expected because VirtualBox isolates NAT
per VM.

Both paths were tested before moving on. All three VMs can ping each other in
both directions over host-only, and all three have working internet access
through NAT.

## Issues & Fixes

**1. Windows blocked inbound ICMP (ping) by default.** The built-in firewall
rule just needed enabling:

```powershell
Set-NetFirewallRule -DisplayName "File and Printer Sharing (Echo Request - ICMPv4-In)" -Enabled True
```

**2. Kali's installer only configured NetworkManager for the "primary"
interface (eth0/NAT).** The host-only adapter (eth1) came up with no
configuration at all.

```bash
sudo nmcli device connect eth1
```

There's a catch, though. If only one generic connection profile exists,
connecting a second interface can quietly steal that profile from the first
one. Giving each interface its own named profile prevents it:

```bash
sudo nmcli connection add type ethernet ifname eth0 con-name "eth0-nat"
sudo nmcli connection up "eth0-nat"
```

**3. `ssh.service` shows "inactive (dead)" on Ubuntu 24.04 at idle.** That
looked like a failure, but it's normal socket activation. The socket is what
needs checking:

```bash
sudo systemctl status ssh.socket   # should show "active (listening)"
```

## Snapshots Taken

```text
Phase1-Clean-Ubuntu-Networking-Working
Phase1-Clean-Windows-Networking-Working
Phase1-Clean-Kali-Networking-Working
```

---
**Next:** Phase 2 — Deploy Elastic SIEM + Suricata IDS on Ubuntu-SIEM
