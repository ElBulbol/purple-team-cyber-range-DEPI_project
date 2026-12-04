# Purple Team Cyber Range

**Adversarial Simulation and Breach-and-Defend Range**
Detection validation of a segmented, hardened enterprise network using MITRE ATT&CK and PTEF.

DEPI (Digital Egypt Pioneers Initiative) graduation project · Track: **Cyber Security Incident Response Analyst** · Group One · Instructor: Mohamed Saeed · December 2026

[**Live interactive architecture**](https://elbulbol.github.io/purple-team-cyber-range-DEPI_project/) · [Documentation (PDF)](docs/Purple_Team_Cyber_Range_Documentation.pdf) · [Sigma rule documentation](Sigma_Rules_Documentation.md) · [Presentation (PPTX)](presentation/Purple_Team_Cyber_Range.pptx) · [Infographic](infographic/Purple_Team_Cyber_Range_Infographic.png)

![Interactive architecture model walking through the attack path, segmentation, telemetry and alerting scenarios](assets/architecture-animation.gif)

---

## Contents

- [The idea](#the-idea)
- [At a glance](#at-a-glance)
- [Architecture](#architecture)
- [Hosts](#hosts)
- [Defensive stack](#defensive-stack)
- [Detection rules](#detection-rules)
- [Sigma authoring and conversion](#sigma-authoring-and-conversion)
- [Rule validation](#rule-validation)
- [Alert bot](#alert-bot)
- [The purple team exercise](#the-purple-team-exercise)
- [Results](#results)
- [Triage and response](#triage-and-response)
- [Gaps and roadmap](#gaps-and-roadmap)
- [Team](#team)
- [Repository layout](#repository-layout)
- [Running the alert bot](#running-the-alert-bot)
- [GitHub Pages](#github-pages)

---

## The idea

Security teams often learn where their defenses fail only after an attacker has found the gap. An untested detection rule is an assumption, not a control.

This project moves beyond a standard blue team or SOC lab by testing the defenses with **purple team** methods. A red team emulates an adversary; a blue team builds and runs the defenses. Run separately, each has a blind spot. In a purple team, attacker and defender work on the **same technique at the same time**, and every test ends with a direct answer: *did we see it?*

Every test was paired with an **expected detection written down before execution**. That pairing turns an attack log into a coverage measurement.

| | Red team | Blue team | Purple team |
|---|---|---|---|
| Focus | Reach the objective | Detect and respond | Prove that detection works |
| Typical output | Findings and attack paths | Alerts and rules | Per-technique detection evidence |
| Blind spot when used alone | Does not know what was visible | Does not know what is missing | None by design, but needs coordination |

## At a glance

| | |
|---|---|
| Virtual machines | **6** on libvirt/KVM, plus the SIEM host |
| Network zones | **3** isolated zones (DMZ, internal, management) behind **2** firewalls |
| Detection rules | **21** custom rules covering **17** ATT&CK techniques |
| Alerts | **470** alerts from 26 Nov to 2 Dec; **19 of 21** rules fired |
| Attacks | **26** ATT&CK techniques in **4** workstreams |
| Detection rate | **24%** (intended rule fired) · alert rate **36%** · visibility **76%** |
| Key finding | **10** techniques were recorded in the SIEM but raised no alert: each one is a single rule away from detected |

![Project infographic](infographic/Purple_Team_Cyber_Range_Infographic.png)

## Architecture

The range is a small enterprise network built on libvirt. A perimeter firewall (pfSense) guards the DMZ; an internal firewall (OPNsense) guards the internal enterprise zone. **Firewalls are boundaries, not zones.** Every VM has a second NIC on an isolated management network, so monitoring never depends on the attack path.

- **Zone 1 · DMZ** (`edge-zone`, 192.168.10.0/24): the deliberately vulnerable web target and the Cowrie SSH honeypot.
- **Zone 2 · Internal enterprise** (`internal-zone`, 10.10.10.0/24): the PostgreSQL data tier, the Active Directory domain controller (DC01) and a user workstation.
- **Zone 3 · Management / monitoring** (`mgmt-zone`, 10.99.99.0/24): Elasticsearch, Kibana, Fleet Server and the alert bot.
- **External:** the libvirt NAT network (192.168.122.0/24) is the attacker position.

The boundary that matters most is the one between the DMZ and the internal zone. By design the **only path across it is PostgreSQL (TCP 5432) from the web target to the data tier**. The web target shares a Layer 2 segment with the OPNsense WAN, so that traffic reaches OPNsense directly and never crosses pfSense.

**Interactive model:** open the [live page](https://elbulbol.github.io/purple-team-cyber-range-DEPI_project/) (or [`index.html`](index.html) locally). It animates four scenarios: the attack path, the segmentation boundary, the telemetry flows and the alert path. Click any node or link for its details. It also has a light mode and PNG/SVG export. The model shows every built host, including the user workstation `WS01` (User Tier) in the internal zone.

![Static view of the architecture model](assets/architecture.png)

### Detailed design diagram (Mermaid)

The first detailed design of the range, with every interface, address, agent policy and log source. Source: [`diagrams/high-level-architecture.mmd`](diagrams/high-level-architecture.mmd).

> This diagram is a snapshot taken while the range was being built, so some of its notes (for example "18 rules, 178 alerts" and pending fixes) predate the final numbers in this README and in the documentation.

```mermaid
%%{init: {"theme": "base", "themeVariables": {"lineColor": "#1565C0", "edgeLabelBackground": "#FFFFFF"}}}%%
flowchart LR
    Internet(["Internet / Attacker<br>libvirt default NAT 192.168.122.0/24 (host virbr0 192.168.122.1)<br>Host routes 192.168.10.0/24 and 10.10.10.0/24 via pfSense WAN"])
    Discord["Discord<br>SOC alert channel"]

    EdgeFW["Edge Firewall<br>libvirt: Pfsense - NICs: default / edge-zone / mgmt-zone<br>pfSense CE 2.8.x<br>+ Suricata IDS/IPS - WAN iface<br>WAN IP: 192.168.122.124/24<br>LAN IP: 192.168.10.1/24<br>MGMT IP: 10.99.99.10/24"]
    InternalFW["Internal Firewall<br>libvirt: opensense_transit - NICs: edge-zone (WAN) / internal-zone (LAN) / mgmt-zone<br>OPNsense<br>+ Suricata IDS - transit iface<br>WAN IP: 192.168.10.40/24 (to pfSense, same L2 as DMZ hosts)<br>LAN IP: 10.10.10.1/24<br>MGMT IP: 10.99.99.20/24"]

    subgraph Edge ["Zone 1: Perimeter / DMZ - edge-zone (virbr1) - 192.168.10.0/24"]
        WebTarget["Web Target<br>libvirt: debian_(vul) - NICs: edge-zone / mgmt-zone - host.name: web<br>Debian 12 netinst<br>nginx web server<br>Elastic Agent - Web Target Policy (system + nginx)<br>Logs: nginx access + error, system, auth, syslog<br>Host IP: 192.168.10.20/24<br>MGMT IP: 10.99.99.30/24"]
        EdgeHoneypot["Edge Honeypot - decoy<br>libvirt: debian_edge_honeypot - NICs: edge-zone / mgmt-zone - host.name: edgefdebian<br>Debian 12 netinst<br>Cowrie SSH honeypot - fake SSH :22 redirected to :2222<br>Elastic Agent 9.3.8 - Honeypot Policy<br>Logs: cowrie, cowrie_diag, auditd, FIM, auth, syslog<br>Host IP: 192.168.10.30/24 (enp1s0)<br>MGMT IP: 10.99.99.40/24 (enp7s0)<br>Real SSH admin: 10.99.99.40:2200"]
    end


    subgraph Enterprise ["Zone 2: Internal Enterprise - internal-zone (virbr3) - 10.10.10.0/24"]
        DataTier["Data Tier<br>libvirt: Debian_server_data_tier - NICs: internal-zone / mgmt-zone - host.name: debian<br>Debian 12 netinst<br>PostgreSQL 16 + pgaudit + pg_stat_statements<br>Elastic Agent 9.3.8 - Data Tier Policy<br>Logs: postgresql activity / statement / database / bgwriter / log, auditd, FIM, system<br>Host IP: 10.10.10.30/24 (enp1s0)<br>MGMT IP: 10.99.99.50/24 (enp7s0)"]
        IdentityTier["Identity Tier - DC01 (domain LAB)<br>libvirt: Windows_server_2022 - NICs: internal-zone / mgmt-zone - host.name: dc01<br>Windows Server 2022 Standard Eval, Server Core<br>AD DC + dcept honeytokens<br>Elastic Agent 9.3.8 - Identity Tier Policy (namespace identity)<br>Admin SSH: 10.99.99.60:22 (mgmt only)<br>Host IP: 10.10.10.20/24<br>MGMT IP: 10.99.99.60/24 (NIC MGMT)"]
        UserTier["User Tier - DESKTOP-GHF2BKH<br>libvirt: win11_WS01 - NICs: internal-zone / mgmt-zone<br>Windows LTSC Eval (10 or 11 - TBC)<br>Workgroup - not joined to LAB<br>Elastic Agent 9.3.8 - User Tier Policy (namespace users)<br>Host IP: 10.10.10.10/24 (NIC INT)<br>MGMT IP: 10.99.99.70/24 (NIC MGMT, no gateway)"]
    end

    subgraph Mgmt ["Zone 3: Management / Monitoring - mgmt-zone (virbr-mgmt) isolated network - 10.99.99.0/24"]
        FleetServer["Fleet Server - log collector<br>Host IP: 10.99.99.1/24<br>Fleet Server HTTPS :8220<br>pfSense integration - UDP input :9001<br>OPNsense integration - UDP input :9002<br>Legacy Custom UDP :9003 - duplicate inputs, DEGRADED (fix pending)<br>Custom datasets arriving via this host: pfsense_eve, opnsense_eve, webapp<br>Agent 9.3.8 - Fleet Server Policy rev 22"]
        SIEMPlatform["SIEM Platform<br>Elastic Stack 9.3.4 (verified) - single node, cluster yellow<br>Elasticsearch HTTPS :9200 + Kibana :5601<br>runs natively on the Arch host (elbulbol-arch)<br>Host IP: 10.99.99.1/24<br>Detection rules fired so far: 18 rules, 178 alerts<br>(IPS Suricata, firewall port scan, web scanner, HONEYPOT x6, HONEYTOKEN, DC01 x6, Windows x2)"]
        AlertBot["Alert Bot<br>Python bot.py on the Arch host<br>Polls Elasticsearch alerts every 10s<br>Manual start only: siem start bot"]
        Legend["Notes<br>Firewalls are boundary devices between zones, not zones themselves<br>Namespaces: identity = DC01, users = User Tier, default = all others<br>Every VM has a 2nd NIC on mgmt-zone (one flat L2 bridge)<br>edge-zone, internal-zone, mgmt-zone are isolated libvirt networks (no NAT)<br>Data views: Firewalls, honeypot, data_base_logs, Web, Identity Tier - DC01, windows"]
    end

    Internet -->|"WAN IP: 192.168.122.124/24"| EdgeFW

    FleetServer -.-|"pfSense integration - UDP syslog<br>10.99.99.10 to 10.99.99.1:9001<br>pfsense.log + pfsense_eve (Suricata EVE JSON) both receiving data"| EdgeFW
    FleetServer -.-|"OPNsense integration - UDP syslog<br>10.99.99.20 to 10.99.99.1:9002<br>opnsense_eve (Suricata EVE JSON) receiving data<br>no OPNsense syslog data stream seen - verify :9002"| InternalFW

    SIEMPlatform -.-|"Elastic Agent - outbound from 10.99.99.30<br>Control: HTTPS 8220 Fleet<br>Data: HTTPS 9200 Elasticsearch<br>nginx + system logs (rsyslog to UDP 9003: sender not ruled out)"| WebTarget
    SIEMPlatform -.-|"Elastic Agent - outbound from 10.99.99.40<br>Control: HTTPS 8220 Fleet<br>Data: HTTPS 9200 Elasticsearch<br>Cowrie, auditd, FIM, system logs"| EdgeHoneypot
    SIEMPlatform -.-|"Elastic Agent - outbound from 10.99.99.50<br>Control: HTTPS 8220 Fleet<br>Data: HTTPS 9200 Elasticsearch<br>PostgreSQL logs + metrics, pgaudit, auditd, FIM, system logs"| DataTier
    SIEMPlatform -.-|"Elastic Agent - outbound from 10.99.99.60<br>Control: HTTPS 8220 Fleet<br>Data: HTTPS 9200 Elasticsearch<br>Windows Security / System / Application, PowerShell + Operational, Defender<br>AD channels: Directory Service, DFS Replication, Group Policy<br>system metrics (no dcept-specific data stream - honeytoken rule works from Windows events)"| IdentityTier
    SIEMPlatform -.-|"Elastic Agent - outbound from 10.99.99.70<br>Control: HTTPS 8220 Fleet<br>Data: HTTPS 9200 Elasticsearch<br>Windows Security / System / Application, PowerShell + Operational, Defender, AppLocker EXE+DLL<br>(Sysmon not installed)"| UserTier

    EdgeFW -->|"FW/GW: 192.168.10.1/24"| WebTarget
    EdgeFW -->|"FW/GW: 192.168.10.1/24"| EdgeHoneypot
    EdgeFW ==>|"Segmentation Boundary<br>pfSense 192.168.10.1/24 to OPNsense WAN 192.168.10.40/24"| InternalFW
    InternalFW -->|"GW: 10.10.10.1/24"| DataTier
    InternalFW -->|"GW: 10.10.10.1/24"| IdentityTier
    InternalFW -->|"GW: 10.10.10.1/24"| UserTier
    WebTarget -->|"App Traffic<br>via OPNsense WAN 192.168.10.40/24<br>(same L2 segment, does not cross pfSense)"| InternalFW

    SIEMPlatform -->|"Alerts - polled every 10s"| AlertBot
    AlertBot -->|"HTTPS - alert card + Kibana buttons"| Discord

    classDef internet fill:#FCE4EC,stroke:#AD1457,stroke-width:2px,color:#880E4F
    classDef edgeZone fill:#FDECEA,stroke:#C62828,stroke-width:2px,color:#7F1D1D
    classDef segZone fill:#FFF3E0,stroke:#EF6C00,stroke-width:2px,color:#7C2D12
    classDef mgmtZone fill:#E3F2FD,stroke:#1565C0,stroke-width:2px,color:#0D47A1
    classDef entZone fill:#E8F5E9,stroke:#2E7D32,stroke-width:2px,color:#1B5E20
    classDef honeyZone fill:#F3E5F5,stroke:#7B1FA2,stroke-width:2px,color:#4A148C,stroke-dasharray:4 3
    classDef noteBox fill:#FFFDE7,stroke:#F9A825,stroke-width:1px,color:#5D4037,stroke-dasharray:3 3
    classDef botBox fill:#EDE7F6,stroke:#5E35B1,stroke-width:2px,color:#311B92

    class Internet internet
    class EdgeFW,WebTarget edgeZone
    class InternalFW segZone
    class FleetServer,SIEMPlatform mgmtZone
    class DataTier,IdentityTier,UserTier entZone
    class EdgeHoneypot honeyZone
    class Legend noteBox
    class AlertBot,Discord botBox

    style Mgmt fill:#F5FAFF,stroke:#1565C0,stroke-width:2px,color:#0D47A1
    style Edge fill:#FFF7F6,stroke:#C62828,stroke-width:2px,color:#7F1D1D
    style Enterprise fill:#F6FBF6,stroke:#2E7D32,stroke-width:2px,color:#1B5E20

    linkStyle 0 stroke:#C62828,stroke-width:3px
    linkStyle 1,2 stroke:#1565C0,stroke-width:3px
    linkStyle 3,4,5,6,7 stroke:#7B1FA2,stroke-width:2px
    linkStyle 8,9 stroke:#C62828,stroke-width:2px
    linkStyle 10 stroke:#EF6C00,stroke-width:4px
    linkStyle 11,12,13 stroke:#2E7D32,stroke-width:2px
    linkStyle 14 stroke:#D81B60,stroke-width:2.5px
    linkStyle 15,16 stroke:#5E35B1,stroke-width:2.5px
```

## Hosts

Six virtual machines in the test scope, plus the SIEM host. Each VM has an address in its zone and a second address on the isolated management network.

| Host | Role and operating system | Zone | Address | Management | vCPU | RAM | Disk |
|---|---|---|---|---|---|---|---|
| `edge-fw` | pfSense CE 2.8.1 + Suricata | Perimeter | 192.168.122.124 / 192.168.10.1 | 10.99.99.10 | 1 | 1.5 GiB | 15 GiB |
| `opnsense` | OPNsense 26.7.8 + Suricata | DMZ / Internal | 192.168.10.40 / 10.10.10.1 | 10.99.99.20 | 2 | 2.5 GiB | 20 GiB |
| `web` | Debian 12 · nginx · Campus Portal (deliberately vulnerable) | DMZ | 192.168.10.20 | 10.99.99.30 | 1 | 1.5 GiB | 16 GiB |
| `edgefdebian` | Debian 12 · Cowrie SSH honeypot | DMZ | 192.168.10.30 | 10.99.99.40 | 1 | 1 GiB | 15 GiB |
| `debian` | Debian 12 · PostgreSQL 16 · pgaudit | Internal | 10.10.10.30 | 10.99.99.50 | 2 | 1.2 GiB | 30 GiB |
| `dc01` | Windows Server 2022 Core · AD domain `LAB` | Internal | 10.10.10.20 | 10.99.99.60 | 2 | 1.5 GiB | 40 GiB |
| SIEM host | Arch Linux · Elasticsearch · Kibana · Fleet · alert bot | Management | — | 10.99.99.1 | host | | |
| **Total** | **six virtual machines** | | | | **9** | **9.1 GiB** | **136 GiB** |

The user workstation (`WS01`, 10.10.10.10) is part of the built range but was not in the test plan or the hardening review.

**User workstation (WS01): built, outside the test scope.** WS01 is the internal zone's user tier. It appears in the interactive model, the architecture images, the infographic and the Mermaid design diagram. It is not counted in the six test-scope VMs or the totals above.

| Host | Role and operating system | Zone | Address | Management | Notes |
|---|---|---|---|---|---|
| `WS01` (`DESKTOP-GHF2BKH`, libvirt `win11_WS01`) | Windows LTSC Eval (10 or 11, to be confirmed) · workgroup, not joined to `LAB` | Internal | 10.10.10.10 (gateway OPNsense 10.10.10.1) | 10.99.99.70 (no gateway) | Elastic Agent 9.3.8 · User Tier Policy (namespace `users`) |

## Defensive stack

- **Segmentation:** pfSense at the perimeter and OPNsense in front of the internal zone, both default deny. pfSense forwards TCP 80/443 to the web target and every other port to the honeypot.
- **Network detection:** Suricata IDS on both firewalls. Firewall logs and Suricata EVE JSON go by UDP syslog to Fleet Server (pfSense :9001, OPNsense :9002).
- **SIEM:** Elastic Stack 9.3.4 (Elasticsearch, Kibana, Fleet Server) running natively on the management host. The Elastic Agent on every host dials out over the management network (control HTTPS :8220, data HTTPS :9200).
- **Host telemetry:**
  - Web target: nginx and system logs.
  - Honeypot: Cowrie, auditd and file integrity monitoring.
  - Data tier: PostgreSQL logs, pgaudit, auditd and file integrity monitoring.
  - DC01: Windows Security, System, PowerShell, Defender and the AD channels.
  - User workstation (WS01, outside the test scope): Windows Security, System, Application, PowerShell, Defender and AppLocker (EXE and DLL). Sysmon is not installed.
- **Deception:**
  - A medium-interaction Cowrie SSH honeypot in the DMZ.
  - Two honeytokens: a decoy credentials table in PostgreSQL and a fake AD account (`svc_backup`).
  - These assets have no legitimate users, so any interaction with them is suspicious.
- **Alerting:** 21 custom detection rules and a Python bot that posts every new alert to a Discord SOC channel.

## Detection rules

The [`detection-rules/`](detection-rules/) directory contains **21 custom [Sigma](https://github.com/SigmaHQ/sigma) rules**. Sigma is an open, vendor-agnostic detection-rule format; its official [SigmaHQ repository](https://github.com/SigmaHQ/sigma) provides the specification, tooling and community rule collection. The rules here are the readable, version-controlled detection logic for this range. Each file records the data source, event fields, detection condition, expected false positives, severity and MITRE ATT&CK tags. The comment at the start of each file preserves the matching Elastic Security rule ID and its deployed schedule, look-back period, risk score and enabled state.

The rules were written **before** testing started, so a test outcome measures the control rather than a rule created after an attack was observed.

### How a rule becomes an alert

```text
Host, firewall, web and honeypot telemetry
                  |
                  v
Elastic Agent / firewall syslog -> Elasticsearch data streams
                  |
                  v
Elastic Security detection rule evaluates the matching fields
                  |
                  v
Security alert -> Discord alert bot -> SOC channel
```

1. Elastic Agents collect Windows events, nginx, Cowrie, system and database logs. The firewalls send syslog and Suricata EVE JSON to Fleet.
2. Elastic normalizes the records into fields used by the rules, such as `event.code`, `source.ip`, `url.original`, `process.command_line` and `winlog.event_data.TargetUserName`.
3. The deployed Elastic rule uses the corresponding detection logic. Most rules run every minute; the Suricata IPS rule runs every two minutes.
4. A match creates an Elastic Security alert. [`alert-bot/bot.py`](alert-bot/bot.py) polls the alerts index every 10 seconds and posts the alert to Discord.

The YAML is portable Sigma detection content; it is not an automatic Kibana export. The deployment values in the header comments document the Elastic Security rule configuration that was used in this lab. When adapting a rule to another environment, verify the target field mappings, index/data view, schedule and exclusions before enabling it.

### Sigma authoring and conversion

Each detection was first authored as a Sigma YAML rule, then converted into the Elastic Security rule that runs in the lab. Single-event Sigma logic becomes an Elastic Security **query rule**; Sigma correlation logic becomes an Elastic Security **threshold rule** with the corresponding group-by field, five-minute window and count or cardinality requirement. This separates readable, portable detection design from SIEM-specific execution.

The conversion also maps the Sigma log source and event fields to the Elasticsearch data view, KQL filters, schedule, look-back period, severity, risk score and ATT&CK metadata. The resulting Elastic alert is then picked up by the Discord bot. See the dedicated [Sigma authoring and conversion guide](Sigma_Rules_Documentation.md) for the workflow, field mapping and an end-to-end password-spraying example. The same material is included as Appendix G in the [project documentation PDF](docs/Purple_Team_Cyber_Range_Documentation.pdf).

### Rule types and anatomy

- **11 single-event rules** create an alert when one event meets the `detection` condition. Examples include a successful Cowrie login, an AD honeytoken authentication and a Windows event log clear.
- **10 threshold rules** have a primary event selection followed by a Sigma `correlation` document. They group matching events by a value such as `source.ip` or `session` over five minutes, then alert only when the count or distinct-value threshold is met. This reduces noise from isolated failures while detecting scanning and password attacks.

```yaml
title: Example detection
logsource:                         # Product and log channel expected
  product: windows
  service: security
detection:
  selection:                       # Events to select
    event.code: '4625'
  condition: selection             # Boolean expression over selections
tags:                              # ATT&CK and local context
- attack.t1110
falsepositives:                    # Triage context
- Misconfigured client
level: high                        # Analyst-facing severity
```

For threshold files, the second YAML document begins after `---` and contains `correlation`, including the grouping field, the five-minute `timespan` and the required count. For example, the password-spray rule requires at least five failed logons **and** five distinct target usernames from the same source IP in five minutes.

| Rule | Area | Type | Severity · risk | ATT&CK | Alerts |
|---|---|---|---|---|---|
| IPS alert (Suricata) · pfSense / OPNsense | Network | Query | Low 21 | — | 238 |
| Honeypot host tried to reach something new | Network | Threshold | High 73 | T1071 | 164 |
| Firewall port scan (one IP, many ports) | Network | Threshold | Medium 47 | T1046 | 5 |
| Attacker logged into Cowrie | Honeypot | Query | High 73 | T1078 · T1110 | 16 |
| Attacker running commands in fake shell | Honeypot | Threshold | High 73 | T1059.004 | 17 |
| Downloader or payload command typed | Honeypot | Query | Critical 95 | T1105 | 6 |
| Malware or file download attempted | Honeypot | Query | Critical 95 | T1105 | 1 |
| SSH password guessing | Honeypot | Threshold | Medium 47 | T1110.001 | 1 |
| Honeypot used as a proxy (SSH tunnel) · disabled | Honeypot | Query | High 73 | T1090 · T1572 | 0 |
| Failed logins on real admin SSH (2200) | Honeypot | Threshold | High 73 | T1110.001 | 3 |
| One IP requesting many different URLs | Web | Threshold | Medium 47 | T1595.003 | 5 |
| nginx 404 flood (scanner) | Web | Threshold | Medium 47 | T1595.003 | 0 |
| DC01 failed logons from one IP | AD | Threshold | High 73 | T1110 | 1 |
| DC01 password spraying | AD | Threshold | High 73 | T1110.003 | 1 |
| DC01 failed SSH logons (no source IP) | AD | Threshold | High 73 | T1110 | 1 |
| DC01 Kerberoasting (RC4 ticket) | AD | Query | High 73 | T1558.003 | 1 |
| DC01 new user account created | AD | Query | High 73 | T1136.002 | 4 |
| DC01 member added to a security group | AD | Query | High 73 | T1098 | 2 |
| HONEYTOKEN fake account used in AD | AD | Query | Critical 99 | T1078.002 | 2 |
| Windows event log cleared | Windows | Query | Critical 90 | T1070.001 | 1 |
| Windows new service installed | Windows | Query | Medium 47 | T1543.003 | 1 |
| **Total** | | | | | **470** |

### Important detection logic

```text
# HONEYTOKEN fake account used · single event · Critical 99 · T1078.002
event.code : ("4624" or "4625" or "4768" or "4771" or "4776")
and winlog.event_data.TargetUserName : "svc_backup"

# DC01 Kerberoasting · single event · High 73 · T1558.003
event.code : "4769" and winlog.event_data.TicketEncryptionType : "0x17"
and not ServiceName : *$ and not ServiceName : "krbtgt"

# DC01 password spraying · threshold · High 73 · T1110.003
event.code : "4625" and source.ip : * and not source.ip : ("127.0.0.1" or "::1")
group by source.ip, at least 5 events and 5 distinct TargetUserName
```

The honeytoken rule is intentionally high confidence: `svc_backup` is a decoy account and has no valid business use. The Kerberoasting rule filters machine accounts and `krbtgt` to avoid normal Kerberos traffic. The password-spray rule excludes local loopback activity and requires username diversity, distinguishing spraying from repeated guesses against one account.

### Tuning and triage

- Treat a rule's `falsepositives` field as a starting point for investigation, not as permission to close an alert automatically.
- Keep the benign exclusions narrow. For example, the honeypot-outbound rule excludes only known DNS, metadata and mDNS traffic; it alerts on other blocked egress from the decoy.
- Do not enable the SSH-tunnel honeypot rule until the Cowrie event mapping has been verified in the target Elastic data stream. It is intentionally disabled in the lab.
- Re-test the associated ATT&CK technique after changing a threshold, filter or field mapping. A rule is only coverage when its telemetry and alert have both been observed.

## Rule validation

Validate the committed Sigma syntax and conditions from the repository root:

```bash
sigma check detection-rules/*.yml
```

The rules parse without rule or condition errors. Sigma currently reports advisory findings for the lab-specific `custom.*` tags, quoted numeric event IDs and two ATT&CK-tag taxonomy checks; these do not change the deployed Elastic matching logic. Review and resolve them before contributing the rules to a shared upstream Sigma repository.

## Alert bot

[`alert-bot/bot.py`](alert-bot/bot.py) polls the Elastic Security alerts index and posts each new alert to Discord as an embed:

- The card layout depends on the alert type, read from the rule's tags: Suricata IPS, Honeypot, Honeytoken, Windows / AD, Web or generic. Empty fields are hidden.
- Critical alerts ping `@here`.
- Alerts are tracked by `_id`, so late-indexed alerts are never skipped.
- Buttons open the alert in Kibana Security, the triggering event in Discover, and the alert queue.
- A single status message is edited (online / offline) instead of posting a new one on every start.

## The purple team exercise

Four testers executed 26 MITRE ATT&CK techniques against the range, following the **Purple Team Exercise Framework (PTEF)**. They used:
- **Atomic Red Team** for the host techniques.
- Common **Kali Linux** tools for the external attacks: nmap, gobuster, nikto, sqlmap and hydra.

Every test was recorded in a standard report and matched against the SIEM under fixed evidence rules.

| Workstream (host) | Tests | Detected | Partial | Telemetry only | Gap | Not validated |
|---|---|---|---|---|---|---|
| Identity tier (`dc01`) | 8 | 4 | 1 | 2 | | 1 |
| Web target, local (`web`) | 6 | | | 2 | 4 | |
| Data tier (`debian`) | 6 | | | 4 | 2 | |
| External attack (edge, web) | 6 | 2 | 2 | 2 | | |
| **Total** | **26** | **6** | **3** | **10** | **6** | **1** |

**Result classes:**
- **Detected:** the rule written for the technique fired.
- **Partially detected:** some alert fired, but not the intended one.
- **Telemetry only:** the activity reached Elasticsearch but raised no alert.
- **Telemetry gap:** the activity never reached the SIEM.

**Evidence over first impressions.** The evidence overturned three first reports:

| First report | Evidence | Outcome |
|---|---|---|
| "Admin account compromised": hydra reported 16 valid passwords | nginx logged exactly 16 `POST /login` requests, all HTTP 405; the 16 "passwords" were the first 16 words of rockyou.txt | No compromise: a tool artefact |
| "Brute force is a clear gap": the first SIEM search returned nothing | The brute-force rule fired at 12:28:26 on 111 failed logons; ingestion lag hid it from the early check | Reclassified as detected |
| "T1078 detected": a Suricata SSH alert fired | The SSH connection closed before authentication, so no valid account was used | Not counted as a detection |

## Results

| Metric | Value | Meaning |
|---|---|---|
| Detection rate | **24%** (6 of 25) | A rule built for the technique fired |
| Alert rate | **36%** (9 of 25) | Any alert fired, targeted or not |
| Visibility | **76%** (19 of 25) | The activity reached Elasticsearch |

Coverage by ATT&CK tactic:

| Tactic | Tests | Detected | Partial | Telemetry only | Gap | Not validated |
|---|---|---|---|---|---|---|
| Reconnaissance | 1 | 1 | | | | |
| Initial Access | 2 | | 1 | 1 | | |
| Execution | 1 | | | | 1 | |
| Persistence | 4 | 2 | | 2 | | |
| Defense Evasion | 3 | 1 | | 2 | | |
| Credential Access | 5 | 1 | 2 | | 1 | 1 |
| Discovery | 8 | 1 | | 3 | 4 | |
| Collection | 1 | | | 1 | | |
| Command and Control | 1 | | | 1 | | |
| **Total** | **26** | **6** | **3** | **10** | **6** | **1** |

Three patterns stand out:

1. **The rules that exist work.** Every correctly executed test that had a rule written for it was detected within about a minute, except the password-spray test, whose rule never reached its threshold.
2. **Linux hosts are almost blind to their own commands.** Neither Linux workstream produced a single detection: the web target has no command auditing at all, and the data tier's auditd watches only file writes and the `postgres` user.
3. **Discovery is the weakest tactic.** It had eight tests and only one detection.

The most serious finding is a configuration one: **there is no account lockout on the domain**. The shared, simple lab password was a deliberate choice; the plan replaces it with strong, unique passwords.

## Triage and response

The team worked through three alert chains that really fired, using **NIST SP 800-61 revision 3** (detect, respond, recover):

1. **Scan, then SSH login:** a wide scan, then an SSH login from the same address twenty minutes later. The login was on the honeypot, so nothing was compromised, but the commands show intent.
2. **Account created and made Domain Admin within 57 milliseconds:** that speed means a script, not a person. Disable the account first and treat Administrator as compromised.
3. **Honeytoken use, brute force and log clearing on DC01:** the local log was wiped, but every event had already reached Elasticsearch.

No live response was performed, but the triage and the queries are real.

## Gaps and roadmap

The team recommends this plan, but has not yet applied it to the range.

| Priority gap | Fix |
|---|---|
| No account lockout on the domain | Configuration |
| Decoy table reads raise no alert | One rule |
| No command telemetry on the web target | Auditd Manager |
| Spray rule never reached its threshold | Retest, then tune |
| No rules for Linux persistence or log clearing | Rules only |

| Phase | Effort | Actions |
|---|---|---|
| Immediate | hours | Lockout policy, honeytoken table rule, strong unique passwords, NTP |
| Detection engineering | days | Rules for cron, log clearing, SSH logons, discovery, web login |
| Telemetry | days | auditd on the web target, broader auditd, Sysmon on DC01 |
| Validation | one cycle | Re-run all 26 tests with the same evidence rules |
| Hardening | ongoing | Internal egress control, management-plane firewalls, inline IPS |

**Detection-rate ceiling:**
- **24%** today.
- **76%** after the new rules.
- **100%** after both the rules and the telemetry.

Future work: automated response (SOAR) and automated adversary emulation (MITRE Caldera).

## Team

| Member | Role |
|---|---|
| **Belal Mohamed Amin Alshref** (team lead) | Planning and architecture, infrastructure build, SIEM, all 21 detection rules, alert bot, Cowrie honeypot and honeytokens, attack assignment |
| Belal Ahmed | Firewalls (pfSense, OPNsense) and the DC01 attacks |
| Ali Adel Abdel Hamed | Log normalization and the external attacks |
| Khaled Rabee Gomaa | The vulnerable web application (Campus Portal) and the web-target attacks |
| Moamen Mohamed Saber | The data-tier attacks |

### Belal Mohamed Amin Alshref: design, build and method

Belal designed the range and built most of it. He also set up the method that turned the attacks into measurements. The work of every other workstream runs on top of what he built.

- **Architecture.**
  - He designed three isolated libvirt zones behind two default-deny firewalls. Belal Ahmed built and configured the firewalls (pfSense, OPNsense).
  - He gave every VM a second NIC on a dedicated management plane, so monitoring never depends on the attack path.
  - In the design, PostgreSQL 5432 is the only permitted path into the internal zone.
- **Infrastructure rebuild.** He took over the infrastructure, rebuilt it end to end and fixed what blocked the exercise:
  - Host routes added at every start, and the web target's lost route to the data tier made persistent.
  - 19 detection rules in partial failure, fixed with a timestamp mapping on an empty logs index.
  - Every timestamp verified in UTC, so each action can be matched to its alert.
  - Pre-configuration snapshots of both firewalls and a written rebuild order, so the range can be rebuilt.
- **SIEM and telemetry.**
  - He runs Elasticsearch, Kibana and Fleet Server natively on the management host.
  - He wrote one Fleet policy per tier, so each host collects what its threats need: nginx logs, Cowrie, pgaudit, Windows and AD channels, auditd and file integrity monitoring.
- **Detection engineering.** He wrote all 21 detection rules before testing started. They cover 17 ATT&CK techniques and raised 470 alerts in 7 days.
- **Alerting.** The free Elastic license cannot notify Discord, so he wrote the Python alert bot. It turns every alert into a prioritized Discord card. The bot polls for new alerts every 10 seconds.
- **Deception.**
  - He built the Cowrie SSH honeypot, which recorded the 29 Nov attacker from the first scan to the fake shell.
  - He placed two honeytokens: the `svc_backup` AD account, which caught the password spray that the spray rule missed, and the decoy credentials table in PostgreSQL.
- **Test plan and method.**
  - He assigned the 26 techniques to four workstreams.
  - He required an expected detection to be written down before each test.
  - He presented the evidence method: each result was matched to the SIEM record. That method overturned three first reports.
- **Results, triage and roadmap.** He presented the team's results, the triage of three real alert chains (NIST SP 800-61r3) and the recommended plan:
  - The detection, alert and visibility rates.
  - The prioritized plan that raises the detection-rate ceiling from 24% to 100%.

Instructor: **Mohamed Saeed** · DEPI · Group One

## Repository layout

```text
.
├── index.html                    Interactive architecture model (served by GitHub Pages)
├── Sigma_Rules_Documentation.md  Sigma authoring and Elastic conversion guide
├── docs/
│   └── Purple_Team_Cyber_Range_Documentation.pdf
├── presentation/
│   └── Purple_Team_Cyber_Range.pptx
├── infographic/
│   ├── Purple_Team_Cyber_Range_Infographic.png
│   └── Purple_Team_Cyber_Range_Infographic.pptx
├── diagrams/
│   └── high-level-architecture.mmd   Detailed Mermaid design diagram
├── detection-rules/
│   ├── DC01_-_*.yml                  Active Directory Sigma rules
│   ├── HONEYPOT_-_*.yml              Cowrie and deception Sigma rules
│   ├── Web_Target_-_*.yml            nginx Sigma rules
│   └── ...                           Firewall, Suricata and Windows Sigma rules
├── alert-bot/
│   ├── bot.py                        Elastic Security → Discord alert bot
│   ├── requirements.txt
│   └── .env.example                  Configuration template (no secrets)
└── assets/                           GIF and images used in this README
```

## Running the alert bot

```bash
cd alert-bot
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env      # fill in the Discord token, channel ID and Elasticsearch credentials
python3 bot.py
```

To keep the credentials safe:
- Use a dedicated read-only Elasticsearch account or API key that can read only the alerts index.
- Make `.env` readable only by the service account.
- Never commit `.env`; it is already in `.gitignore`.

## GitHub Pages

The interactive architecture model is published at **https://elbulbol.github.io/purple-team-cyber-range-DEPI_project/**.
