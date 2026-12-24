# Network Config Manager (NCM)

[![Version](https://img.shields.io/badge/version-2.9.0-1f4fd8)](CHANGELOG.md)
[![Python](https://img.shields.io/badge/python-3.10%2B-3776ab)](#quick-start)
[![Vendors](https://img.shields.io/badge/vendors-20-555)](#supported-vendors)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](#license)

**Open-source, self-hosted network configuration backup and management tool.** NCM backs up the configuration of **20 vendor platforms** — Cisco, Juniper, Huawei, Arista, MikroTik, Fortinet, Palo Alto, Nokia, HPE Aruba, ZTE and more — over **SSH or Telnet**, shows exactly what changed between backups, checks device health, keeps off-site copies in Google Drive and OneDrive, and can use AI to review risky changes — all from one web UI.

Built for NOC and network operations teams who want a simple, private alternative to heavy commercial tools.

<img src="docs/screenshots/02-overview.png" alt="NCM dashboard: device status, backup health and recent configuration changes">

> Screenshots use fictional demo data.

## Features

- 💾 **Automatic config backups** — 20 vendor platforms (see [Supported vendors](#supported-vendors)), over SSH or Telnet. On demand or on a schedule, with retries, retention and daily backups for every device.
- 🔄 **Change tracking** — per-device timeline and side-by-side diff, with timestamp/header noise hidden and cross-device compare.
- 🔎 **Config viewer & search** — find text across every device's latest config; jump to the line and section; secrets hidden on screen.
- 🩺 **Device health checks** — CPU, memory, power, temperature, interfaces and logs, graded OK / Warning / Critical.
- 🤖 **AI review (optional)** — bring your own provider (Gemini, OpenAI, Anthropic, OpenRouter, Groq, Mistral, FreeLLMAPI, or local Ollama). Scores configs, rates every change and answers questions about your network. Secrets are always masked first.
- ☁️ **Off-site copies** — automatic upload to Google Drive and OneDrive.
- 🔐 **Secure by default** — role-based access, encrypted credentials, strong passwords, sign-in lockout, audit log, security headers and a built-in self-check.
- ⬆️ **In-app upgrades** — NCM tells you when a new version ships and upgrades itself, with one-click rollback.
- 🎨 **Six looks** to choose from: Classic Light, Classic Dark, NOC Night, Paper Ops, Topology and Bento. Each user picks their own in My profile; a Super Admin sets the default.
- 🔑 **Bulk login change** after a password rotation: new username and/or password for every device that logs in as a given user (or a site, or all), tested on each device first.
- ⇄ **Move, copy or swap port configuration** on a switch (e.g. a cable moves from port 10 to 11), with preview, rollback and checks; 10 vendors.
- 📋 **Inventory**: model, software version, serial number and uptime of every device, software versions per model with older ones flagged, CSV export.
- 📍 **Find a MAC or IP**: NCM reads MAC and ARP tables and shows the switch and access port where a device is plugged in, its VLAN and IP, and since when.
- 🖥 **NCM server health**: CPU, memory and storage of the server NCM runs on, NCM's own disk use, and a warning before the disk fills up.
- 🔌 **Read-only API** for other applications (NOC dashboards, Zabbix, scripts): find a device by name, read its configuration, changes, health and inventory, or find a MAC/IP. API keys are created by Admins, scoped, optionally limited to IPs, and can never change anything.
- 🔐 **Two-step sign-in** with an authenticator app and recovery codes; can be required for admins or everyone. Locked out? `python3 -m app.reset_2fa <username>` in `backend`.
- 📥 CSV import/export, installable as a web app.

## Looks

Every user can pick how NCM looks in **My profile → Appearance**. The look changes the navigation, colours, fonts and the Overview page; the data and features stay the same. A Super Admin sets the default for users who have not picked one.

| NOC Night | Paper Ops |
|---|---|
| <img src="docs/screenshots/looks/noc.png" alt="NOC Night look: sidebar, KPI cards, backups per day, live events and a site health grid"> | <img src="docs/screenshots/looks/paper.png" alt="Paper Ops look: morning summary, change timeline and devices by vendor"> |
| **Topology** | **Bento** |
| <img src="docs/screenshots/looks/topology.png" alt="Topology look: network map from LLDP links with device details beside it"> | <img src="docs/screenshots/looks/bento.png" alt="Bento look: health ring, changed today, failing backups, change heatmap and vendor tiles"> |

## Read-only API

Admins create keys in **User menu → API keys**. Every key is read-only.

```
curl -H "Authorization: Bearer ncm_…" https://ncm.example.com/api/v1/devices?q=core
curl -H "Authorization: Bearer ncm_…" https://ncm.example.com/api/v1/devices/KCH-CORE-01/config
curl -H "Authorization: Bearer ncm_…" "https://ncm.example.com/api/v1/find?q=a4bb.6dc0.1122"
```

Routes: `/api/v1/devices`, `/devices/{id or hostname}`, `/devices/{ref}/config`, `/devices/{ref}/backups`, `/devices/{ref}/changes`, `/backups/{id}/config`, `/diff`, `/search`, `/health`, `/devices/{ref}/health`, `/inventory`, `/find`. Passwords and keys in configurations are hidden unless a Super Admin made the key with *Include secrets*.

## Supported vendors

| Vendor | Platform | Telnet | Status |
|---|---|:-:|---|
| Cisco | IOS / IOS-XE | ✓ | stable |
| Cisco | NX-OS (Nexus) | ✓ | beta |
| Cisco | IOS-XR (ASR / NCS) | ✓ | beta |
| Cisco | ASA | | beta |
| Juniper | Junos | ✓ | stable |
| Huawei | VRP | ✓ | stable |
| Arista | EOS | ✓ | stable |
| MikroTik | RouterOS | | beta |
| Fortinet | FortiGate (FortiOS) | | beta |
| Palo Alto Networks | PAN-OS | ✓ | beta |
| HPE Aruba | AOS-CX | | beta |
| HPE Aruba | OS-Switch / ProCurve | ✓ | beta |
| H3C / HPE | Comware | ✓ | beta |
| Nokia | SR OS | ✓ | beta |
| ZTE | ZXROS | ✓ | beta |
| Ruijie | RGOS | ✓ | beta |
| Dell EMC | OS10 | | beta |
| Extreme Networks | EXOS / Switch Engine | ✓ | beta |
| Ubiquiti | EdgeRouter (EdgeOS) | | beta |
| VyOS | VyOS | | beta |

*Beta* means the commands follow the vendor's documentation but have not yet been tested by the maintainers on real hardware. Please open an issue with the output if a backup or health check does not look right. Each vendor is one entry in [`backend/app/services/vendors.py`](backend/app/services/vendors.py); adding another vendor is usually a few lines there.

## VLAN map and VLAN provisioning

The **VLANs** page shows where a VLAN runs (devices, ports, and gaps on links found with LLDP/CDP) and passes a new VLAN through the network in Manual or Automatic mode across Cisco, Arista, Huawei, H3C, Juniper, Aruba and Ruijie in one change. NCM only adds the VLAN (never replaces trunk lists or changes port modes), checks both ends of every link, VTP and MST first, pushes in two phases (trunks everywhere, then access ports), backs up before and after, and keeps a one-click rollback. NCM detects each device's spanning tree mode (PVST, Rapid-PVST, MSTP), MST region and MPLS role from the backups and adapts its checks: STP root for new VLANs, MST region consistency, and MPLS cores (L2VPN across MPLS is next). Configuration changes are off until a Super Admin turns them on. Provisioning is **beta**: try it on a lab or a non-critical VLAN first.

## Quick start

Needs Python 3.10+.

```bash
git clone https://github.com/justinthoms/network-config-manager.git
cd network-config-manager
./run-local.sh
```

Then open **http://localhost:8000** and sign in with the admin account from `backend/.env` (`DEFAULT_ADMIN_USERNAME` / `DEFAULT_ADMIN_PASSWORD`). Change the password at first sign-in.

On Debian/Ubuntu you may first need `sudo apt install -y python3-venv python3-pip`.

## Configuration

Settings live in `backend/.env` (copied from [`backend/.env.example`](backend/.env.example) on first run). The ones that matter most:

| Setting | What it does |
|---|---|
| `DEVICE_ENCRYPTION_KEY` | **Required.** Encrypts device passwords and cloud tokens. |
| `SECRET_KEY` | Signs login tokens. Generated automatically if unset. |
| `DATABASE_URL` | SQLite by default; PostgreSQL supported. Use a full path. |
| `BACKUP_ROOT` | Where configuration files are written. |
| `TELEMETRY_ENABLED` | Anonymous version + hostname report; `false` turns it off. |

Schedules, health-check commands, AI providers, cloud backup and usage reporting are all managed in the web UI. Full reference is in `.env.example`.

## Running in production

Run NCM as a systemd service behind HTTPS (nginx or Caddy), since it holds device credentials — treat the server like a jump host. The **Security** page (user menu → Security) lists anything that needs attention. `uvicorn --workers N` is supported.

## Roles

| | Super Admin | Admin | Operator | Viewer |
|---|:-:|:-:|:-:|:-:|
| View dashboards, devices, backups, health | ✓ | ✓ | ✓ | ✓ |
| Run backups, health checks, edit devices | ✓ | ✓ | ✓ | |
| Download configs with secrets | ✓ | ✓ | ✓ | |
| Manage users, cloud, AI, upgrades | ✓ | ✓* | | |
| View the VLAN map, discover links (LLDP) | ✓ | ✓ | ✓ | view |
| **Change device configuration** (pass VLANs, roll back, turn LLDP on, allow config changes) | ✓ | | | |

\* Admins manage most things; only a Super Admin creates Super Admins, upgrades NCM, resets another Admin, or changes allowed commands. Roles without download permission always see configs with secrets masked. Changing a device's configuration is reserved for Super Admins and is checked again on the server for every change.

## Upgrading

From 2.1 on, a Super Admin upgrades from **user menu → Updates** — NCM downloads the release, tests it on a copy of the database, keeps a rollback copy, and restarts itself. Your `.env`, keys, database and backups are kept. By-hand steps are in each release's notes under [Releases](https://github.com/justinthoms/network-config-manager/releases).

## Security

Report a vulnerability privately via GitHub Security Advisories rather than a public issue. See the [Security section of the docs](#running-in-production) for hardening.

## License

[MIT](LICENSE) © Justin Thomas. Network Config Manager™ and NCM™ are trademarks of Justin Thomas.
