# Network Config Manager (NCM)

[![Version](https://img.shields.io/badge/version-2.10.0-1f4fd8)](CHANGELOG.md)
[![Python](https://img.shields.io/badge/python-3.10%2B-3776ab)](#quick-start)
[![Vendors](https://img.shields.io/badge/vendors-20-555)](#supported-vendors)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](#license)

**Open-source, self-hosted network configuration backup and management.** NCM backs up the configuration of **20 vendor platforms** (Cisco, Juniper, Huawei, Arista, MikroTik, Fortinet, Palo Alto, Nokia, HPE Aruba, ZTE and more) over **SSH or Telnet**, shows exactly what changed, checks device health, finds where a MAC or IP is connected, and passes VLANs and moves ports with preview and rollback. All from one web page, on your own server.

<img src="docs/screenshots/overview.png" alt="NCM overview: grouped side menu, device status, backup health and recent configuration changes">

> Screenshots use fictional demo data.

**Contents:** [Features](#features) · [Screenshots](#screenshots) · [Quick start](#quick-start) · [Configuration](#configuration) · [Production](#running-in-production) · [API](#read-only-api) · [Vendors](#supported-vendors) · [Roles](#roles) · [Upgrading](#upgrading)

## Features

**Configurations**
- 💾 **Automatic backups**, on demand or on a schedule, with retries and retention
- 🔄 **Change tracking**: timeline per device and side-by-side diff, with timestamp noise hidden
- 💡 **Unsaved changes**: devices that would lose configuration at a restart, and who edited each device last
- 🔎 **Config search** across the latest configuration of every device
- ☁️ **Off-site copies** in Google Drive and OneDrive

**Devices and network**
- 🩺 **Health checks**: CPU, memory, power, temperature, interfaces and logs, plus the health of the NCM server itself
- 📋 **Inventory**: model, software version, serial number and uptime, with older software flagged
- 🛡 **Vulnerabilities (optional)**: known CVEs of the software you run, and what is out of support
- 📍 **Find a MAC or IP**: the switch and access port where it is plugged in
- 🗺 **VLAN map and provisioning** along a path of switches
- ⇄ **Move, copy or swap port configuration**, for example when a cable moves from port 10 to 11
- 🔑 **Bulk login change** after a password rotation, tested on each device first

**Working with it**
- 🤖 **AI review (optional)**: rates changes, scores configurations and answers questions, with your own provider or a local Ollama. Passwords and keys are masked first.
- 🔌 **Read-only API** for a NOC dashboard, Zabbix or scripts
- 🔔 **Telegram alerts** for failed backups, changes and device problems
- 🎨 **Six looks**, chosen by each user
- ⬆️ **In-app upgrades** with rollback

**Security**
- 🔐 **Two-step sign-in** with an authenticator app, which can be required for admins or everyone
- 🔏 **SSH host key check** before a password is sent to a device
- Roles, encrypted device passwords, sign-in lockout, idle sign-out, an audit log, and a Security page that checks the server

## Screenshots

| Changes, side by side | Devices |
|---|---|
| <img src="docs/screenshots/changes.png" alt="Config changes: timeline of a device and a side-by-side diff"> | <img src="docs/screenshots/devices.png" alt="Device list with backup, SSH test, health and port actions"> |
| **Health of the devices and the NCM server** | **Inventory** |
| <img src="docs/screenshots/server-health.png" alt="Health page: CPU, memory and storage of the NCM server, and device status"> | <img src="docs/screenshots/inventory.png" alt="Inventory: software versions per model with older ones flagged"> |
| **Find a MAC or IP** | **VLAN map** |
| <img src="docs/screenshots/find-mac.png" alt="Find MAC / IP: the access port, with the uplinks listed below"> | <img src="docs/screenshots/vlans.png" alt="VLAN map: the switches that carry a VLAN and the links between them"> |
| **Move a port, with preview and rollback** | **AI change review** |
| <img src="docs/screenshots/port-move.png" alt="Port move: both ports before and after, and the commands"> | <img src="docs/screenshots/ai-review.png" alt="AI review of a change: risk, findings and recommendations"> |
| **Unsaved changes** | **Vulnerabilities** |
| <img src="docs/screenshots/unsaved.png" alt="Unsaved changes: devices not saved, and who edited them last"> | <img src="docs/screenshots/vulnerabilities.png" alt="Vulnerabilities per software version, and end of support"> |
| **Telegram alerts** | **Two-step sign-in** |
| <img src="docs/screenshots/alerts.png" alt="Telegram alert settings"> | <img src="docs/screenshots/two-step.png" alt="Two-step sign-in setup with a QR code"> |
| **API keys** | |
| <img src="docs/screenshots/api-keys.png" alt="API keys page with the routes and examples"> | |

### Looks

Each user picks a look in **My profile → Appearance**: Classic Light, Classic Dark, NOC Night, Paper Ops, Topology or Bento. It changes colours, fonts and the Overview page; the data and features stay the same. A Super Admin sets the default.

| NOC Night | Paper Ops |
|---|---|
| <img src="docs/screenshots/looks/noc.png" alt="NOC Night: KPI cards, backups per day, live events and a site health grid"> | <img src="docs/screenshots/looks/paper.png" alt="Paper Ops: morning summary, change timeline and devices by vendor"> |
| **Topology** | **Bento** |
| <img src="docs/screenshots/looks/topology.png" alt="Topology: network map from LLDP links with device details beside it"> | <img src="docs/screenshots/looks/bento.png" alt="Bento: health ring, changed today, failing backups, change heatmap and vendor tiles"> |

## Quick start

Needs Linux (or macOS) and Python 3.10 or newer. On Debian and Ubuntu: `sudo apt install -y git python3-venv python3-pip`.

```bash
git clone https://github.com/justinthoms/network-config-manager.git
cd network-config-manager
./run-local.sh
```

The first run creates `backend/.env` with its own keys and prints the first admin password. Open **http://localhost:8000**, sign in as `admin`, then:

1. Add devices on **Devices → Add device**, or import a CSV.
2. Press **Back up all devices** on the Overview, and set a schedule on **Schedules**.
3. Run **Health → Check all devices** once. It also fills the inventory and the MAC/IP search.
4. Turn on **two-step sign-in** in My profile.

`run-local.sh` is for trying NCM out. For daily use, see [Running in production](#running-in-production).

## Configuration

Settings are in `backend/.env`; restart NCM after a change. Every setting is explained in [`backend/.env.example`](backend/.env.example). Schedules, health commands, AI providers, cloud copies, looks and API keys are managed in the web page.

**Set these**

| Setting | Default | What it does |
|---|---|---|
| `DEVICE_ENCRYPTION_KEY` | made by `run-local.sh` | **Required.** Encrypts device passwords, cloud tokens and two-step secrets. **Keep a copy**: without it they cannot be read. |
| `SECRET_KEY` | made by `run-local.sh` | Signs sign-in tokens. NCM makes its own in `backend/.secret_key` if it is missing or weak. |
| `DATABASE_URL` | `ncm.db` in the NCM folder | Use a full path, for example `sqlite:////opt/ncm/data/ncm.db`. PostgreSQL also works. |
| `BACKUP_ROOT` | `backups` in the NCM folder | Folder for the configuration files. Use a full path. |
| `DEFAULT_ADMIN_USERNAME`, `DEFAULT_ADMIN_PASSWORD` | `admin`, made by `run-local.sh` | Only used to create the first admin. |
| `PUBLIC_BASE_URL` | `http://localhost:8000` | The address your browser uses. Needed to connect Google Drive. |

**Security and performance**

| Setting | Default | What it does |
|---|---|---|
| `BACKUP_CONCURRENCY` | `16` | Devices backed up at the same time (1 to 64) |
| `SESSION_IDLE_MINUTES` | `30` | Sign out after this long without activity (0 = never) |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `480` | Longest session |
| `LOGIN_MAX_ATTEMPTS`, `LOGIN_LOCKOUT_MINUTES` | `5`, `15` | Sign-in lockout |
| `RESTRICT_FILE_PERMISSIONS` | `true` | Backups, database and keys readable by the NCM user only |
| `ENABLE_API_DOCS` | `false` | Interactive API pages at `/docs` |

**Internet access**

| Setting | Default | What it does |
|---|---|---|
| `UPDATE_CHECK_ENABLED` | `true` | Look for new versions on GitHub |
| `TELEMETRY_ENABLED` | `true` | Once a day, sends the NCM version, the **server's hostname** and a random ID to the author. No device data, users or passwords. `false` turns it off, and so does the switch on the Security page. |

The vulnerability check is off until an Admin turns it on (**Vulnerabilities** page). It then sends only product names and versions to `services.nvd.nist.gov` and `endoflife.date`. Telegram alerts are also off until an Admin sets them up; they use `api.telegram.org`.

Make an encryption key by hand:

```bash
.venv/bin/python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

## Running in production

NCM holds the login of every device, so treat its server like a jump host: its own user, HTTPS, and access only from the management network.

**1. Install as its own user**

```bash
sudo useradd --system --create-home --home-dir /opt/ncm --shell /usr/sbin/nologin ncm
sudo -u ncm git clone https://github.com/justinthoms/network-config-manager.git /opt/ncm/app
cd /opt/ncm/app
sudo -u ncm ./run-local.sh      # creates .venv and backend/.env; note the password, then stop it with Ctrl+C
```

**2. Run it as a service** in `/etc/systemd/system/ncm.service`:

```ini
[Unit]
Description=Network Config Manager
After=network-online.target
Wants=network-online.target

[Service]
User=ncm
WorkingDirectory=/opt/ncm/app
ExecStart=/opt/ncm/app/.venv/bin/uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000
Restart=always

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload && sudo systemctl enable --now ncm
```

**3. Put HTTPS in front**, for example with nginx:

```nginx
server {
    listen 443 ssl;
    server_name ncm.example.com;
    ssl_certificate     /etc/ssl/ncm.crt;
    ssl_certificate_key /etc/ssl/ncm.key;

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 600s;
    }
}
```

**4. Open the Security page** (your initials → Security) and fix what it lists. Back up `backend/.env`, `backend/.secret_key` if it exists, the database and the backup folder.

**Locked out of two-step sign-in?** Use a recovery code, ask an admin for **Reset two-step** on the Users page, or run on the server:

```bash
cd /opt/ncm/app/backend && sudo -u ncm ../.venv/bin/python -m app.reset_2fa <username>
```

## Read-only API

An Admin creates a key on **API keys** (in the menu under your initials), chooses what it can read, and can limit it to some IP addresses and set an expiry. Every route is GET; a key can never change NCM or a device.

```bash
curl -H "Authorization: Bearer ncm_…" "https://ncm.example.com/api/v1/devices?q=core"
curl -H "Authorization: Bearer ncm_…" "https://ncm.example.com/api/v1/devices/KCH-CORE-01/config"
curl -H "Authorization: Bearer ncm_…" "https://ncm.example.com/api/v1/find?q=a4bb.6dc0.1122"
```

| Scope | Routes under `/api/v1` |
|---|---|
| `devices` | `/devices`, `/devices/{id or hostname}` |
| `configs` | `/devices/{ref}/config`, `/devices/{ref}/backups`, `/devices/{ref}/changes`, `/backups/{id}/config`, `/diff?a=&b=`, `/search?q=` |
| `health` | `/health`, `/devices/{ref}/health` |
| `inventory` | `/inventory`, `/find?q=` |

At most 120 calls a minute per key. Passwords and keys in configurations are hidden unless a Super Admin made the key with *Include secrets*.

## Changing the network

NCM changes nothing on a device until a Super Admin allows it on the **VLANs** page. Only Super Admins can push a change, and each one is previewed, backed up before and after, checked and can be rolled back.

- **VLANs** shows where a VLAN runs and where it is missing on a link, and passes a new VLAN through Cisco, Arista, Huawei, H3C, Juniper, Aruba and Ruijie switches in one change. It only adds the VLAN, and checks spanning tree, MST regions, VTP and MPLS links first.
- **Ports** (⇄ on the Devices page) moves, copies or swaps the configuration of two ports on Cisco IOS and NX-OS, Arista, Huawei, H3C, Juniper, Ruijie, Dell OS10, Aruba CX and ProCurve.

Both are **beta**. Port changes are tested against a simulated Cisco switch, not yet on real hardware of every vendor. Try them on a lab switch or a spare port first.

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

## Roles

| | Super Admin | Admin | Operator | Viewer |
|---|:-:|:-:|:-:|:-:|
| View dashboards, devices, backups, health | ✓ | ✓ | ✓ | ✓ |
| Run backups, health checks, edit devices | ✓ | ✓ | ✓ | |
| Download configs with secrets | ✓ | ✓ | ✓ | |
| Manage users, cloud, AI, API keys, alerts, bulk login change, SSH keys of devices | ✓ | ✓* | | |
| Upgrade NCM, require two-step sign-in, set the default look | ✓ | | | |
| View the VLAN map, discover links (LLDP) | ✓ | ✓ | ✓ | view |
| **Change device configuration** (pass VLANs, move / copy / swap ports, roll back, turn LLDP on) | ✓ | | | |

\* Admins manage most things; only a Super Admin creates Super Admins, resets another Admin, makes API keys that show secrets, or changes allowed commands. Roles without download permission always see configs with secrets masked. Changing a device's configuration is reserved for Super Admins and is checked again on the server for every change.

## Upgrading

A Super Admin upgrades from **Updates** in the menu under your initials. NCM downloads the release, tests it on a copy of the database, keeps a copy to go back to, and restarts itself. Your settings, keys, database and backups are kept.

By hand, from a git checkout:

```bash
cd /opt/ncm/app
sudo -u ncm git pull
sudo -u ncm .venv/bin/pip install -r backend/requirements.txt
sudo systemctl restart ncm
```

Changes in each version are in [CHANGELOG.md](CHANGELOG.md).

## Security

2.9.0 fixed important security problems, so please do not run 2.8.0 or earlier. Report a vulnerability privately through GitHub Security Advisories, not in a public issue.

## License

[MIT](LICENSE) © Justin Thomas. Network Config Manager™ and NCM™ are trademarks of Justin Thomas.
