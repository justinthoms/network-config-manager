# Changelog

## 2.10.0 (January 2027)

**Added**
- **Telegram alerts** (menu, Automation, Alerts): backup failed, configuration changed, configuration not saved, device problem, SSH key changed.
  - Paste the token from @BotFather, press **Find chats**, and turn it on. Up to 10 chats or groups.
  - Events within 45 seconds come as one message. A problem is reported once, and once more when it is solved.
  - Hostnames, sites and short reasons go through Telegram; never configuration text or passwords. The bot token is stored encrypted.
- **SSH host key check**: NCM remembers the SSH key of each device at the first login and checks it before it sends the password.
  - When the key changes, NCM does not log in. The Devices page shows **SSH key changed**, and an Admin accepts the new key, or trusts both for two devices behind one address.
  - After the upgrade, the key of each device is learned at its next login. Changing a device's address forgets its key.
  - The Security page lists changed keys and devices that still use Telnet.
- **Unsaved changes** (menu, Configs): devices whose running configuration is not saved, with the lines a restart would lose. Read in the same session as the backup, with one extra read-only command. NCM never saves for you.
  - Compared by NCM: Cisco IOS / IOS-XE, NX-OS, ASA, Arista, Ruijie, Dell OS10, Aruba CX, H3C. Answered by the device: Huawei, ProCurve, Nokia. Always saved: Juniper, IOS-XR, FortiGate, PAN-OS, MikroTik.
  - Passwords and keys in those lines are hidden before they are stored. If a device does not answer, the state is "not read" and the backup still succeeds.
- **Last edited by**: who edited the device last and when, as the device reports it, on the same page and in the change timeline. Needs no syslog. Cisco IOS, IOS-XR, Huawei, Juniper, Nokia, VyOS and EdgeRouter.
- **Vulnerabilities** (menu, Devices): known CVEs per software version from NVD, flaws used in attacks (CISA list) first, and end of software support from endoflife.date for IOS-XE, FortiOS, PAN-OS and RouterOS.
  - **Off by default.** An Admin turns it on. Only product and version are sent; no hostname, IP or serial number. Checked weekly.
  - Hardware end-of-support dates can be entered per model.
  - Huawei, H3C, Nokia, ZTE and others are shown as "not covered", not as safe.
- New columns `backups.state`, `devices.host_keys` and `devices.host_key_new` (migrations 0008 and 0009).

**Security** (review of attacks from outside, without an account)
- Large requests are refused before they are read: 64 KB without a login, 2 MB with one. Before, one request could fill the server's memory.
- The sign-in limit also holds for attempts sent at the same moment. Before, about 40 passwords could be tried instead of 5. An IPv6 network (/64) counts as one address.
- A stranger can no longer keep a user locked out by failing on purpose: the address the user last signed in from is counted on its own.
- Blocked sign-ins are written to the audit log once a minute per address, so they cannot fill the database.
- Changing the password counts wrong current passwords like failed sign-ins.
- CSV exports of devices and config search write cells that start with `=`, `+`, `-` or `@` as text.
- Upgrades are downloaded over HTTPS only, unless a plain HTTP mirror is configured in `.env`.
- New tests: every route must ask for a login, and the attacks above.

**Fixed**
- Two backups of one device in the same second no longer write to the same file.

## 2.9.1 (December 2026)

**Fixed**
- **Find MAC / IP** did not use the LLDP/CDP links, so a trunk to another switch with few MACs behind it was shown as an access port and could be given as the answer. It is now shown as an uplink with the neighbour's name.
- **Port move, copy and swap** did not show the LLDP/CDP neighbour of the two ports, nor warn that the target port is connected to another switch right now. Both work now.
- `python3 -m app.reset_2fa` says when it cannot find the database instead of failing with an error (relative `DATABASE_URL`).

**Changed**
- `run-local.sh` makes `backend/.env` ready to use on the first run: its own encryption key, signing key, first admin password (printed once) and full paths. An existing `.env` is never touched.
- README and screenshots updated for 2.9: new menu, installation as a service, HTTPS, all settings, API, two-step sign-in.

## 2.9.0 (December 2026)

**Added**
- **Read-only API** at `/api/v1` for other applications (NOC dashboards, Zabbix, scripts), with API keys.
  - Find devices by hostname, IP, model, site or vendor; one device by ID or hostname.
  - Latest configuration (plain text or JSON), older backups, change timeline, diff of two backups, text search across all latest configurations.
  - Health of every device or one; inventory; where a MAC or IP is connected.
  - **Every route is GET.** A key is not accepted by the rest of NCM's API, and other methods answer 405, so a key can never change NCM or a device.
- **User menu → API keys** (Admin and Super Admin, new permission `api.manage`):
  - Name, scopes (`devices`, `configs`, `health`, `inventory`), optional IP / network allow-list, expiry (30 days to never).
  - The key (`ncm_…`) is shown once and stored only as a SHA-256 hash. Revoke at any time.
  - Passwords, keys and SNMP communities in configurations are masked. Only a Super Admin can make a key with **Include secrets**, and only a Super Admin can revoke one.
  - Last used, from which IP, and how many calls, per key. 120 calls a minute per key.
  - Audit log: `API_KEY_CREATE`, `API_KEY_REVOKE`, and `API_CONFIG_READ` for every configuration read through the API.
  - The page lists every route with curl examples for this server.
- New table `api_keys` (migration 0006).
- **New side menu** instead of the 12 items along the top: Devices, Configs, Network, Automation and Assistant groups with icons, in all six looks. Fold it to a narrow icon bar (remembered in the browser); on phones it opens as a drawer. **Find MAC / IP** has its own menu item. Every page is one click away.
- **Two-step sign-in** (My profile → Two-step sign-in) with Google Authenticator, Microsoft Authenticator or any TOTP app: scan the QR code, confirm one code, and save 10 one-time recovery codes.
  - Optional for everyone by default. A Super Admin can require it for admins or for everyone on the **Security** page; those users set it up at their next page load.
  - The secret is stored encrypted, recovery codes only as hashes. Each code works once, and wrong codes count towards the sign-in lockout.
  - Lost phone: use a recovery code, ask an Admin for **Reset two-step** on the Users page, or run `python3 -m app.reset_2fa <username>` in the `backend` folder on the server.
  - Audit log: `2FA_ENABLE`, `2FA_DISABLE`, `2FA_RESET`, `2FA_RECOVERY_CODES`, `2FA_POLICY`. New package `segno` (QR code, made on the server), migration 0007.

**Security** (review of the whole code; please upgrade)
- **Secret masking missed several line types**, so Viewers (config view, search, diff) and AI providers could see them: SNMP trap communities (`snmp-server host`, Huawei `securityname`, Junos `trap-group`), SNMPv3 passwords, HSRP / VRRP / GLBP / NHRP keys, WPA and MACsec keys, Palo Alto XML secrets, FortiGate `auth-pwd` / `priv-pwd`, ProCurve and Aruba `ciphertext` / `sha1` hashes, Extreme accounts. All are hidden now. Health check output is masked too.
- **An Operator could have a saved device password sent to another address** by editing the device's IP, port or protocol and testing it. Operators must now type the device password again for that change. Address changes are in the audit log.
- **The default `admin` account came back** with the password from `.env` at the next restart when it had been deleted or renamed, and a demoted one became Super Admin again. NCM now creates it only when there is no active Super Admin.
- Python packages updated: FastAPI, Starlette, Uvicorn, python-multipart and cryptography had known vulnerabilities; python-jose is replaced by PyJWT. Paramiko is pinned to 4.0.0, because 5.x can no longer connect to older switches (SHA-1 key exchange).
- AI providers: changing the base URL needs the API key again; link-local addresses (cloud metadata) are refused, and only Admins may use private or local addresses.
- Deleting a user also deletes their personal AI providers and settings, and old sign-in tokens cannot fit a new user with the same name.
- OneDrive: only files inside the NCM folder can be opened or downloaded. Google Drive sign-in checks the user's permission again when Google returns.
- Device names and addresses are checked for unsafe characters. Exported CSV cells cannot start a formula in Excel. Files opened with secrets in the file browser are in the audit log.

**Fixed**
- NOC Night: health events showed "[object Object]" instead of the problem.
- Port and VLAN changes: two clicks (or two tabs) could push the same plan twice.
- Port changes: rollback was offered when nothing had been pushed, could undo a change someone made later, and rewrote the source port of a copy. A failed backup after the push was shown as *Done* although the ports had not been checked.
- A description or VLAN name containing "failed" or "error:" no longer stops a push.
- A VLAN or port plan cannot run on a new device that got the id of a deleted one.
- With `uvicorn --workers N`, progress of bulk backups, login changes and MAC/ARP reading works from every worker.

**Tests**
- 385 tests (was 312), including port changes, rollback and login changes against a simulated Cisco switch over real SSH, and a check that every route needs a sign-in.

## 2.8.0 (December 2026)

**Added**
- **Inventory** page (new menu item): model, software version, **serial number** and uptime of every device, read during health checks.
  - *Software by model*: every version in use per model; the newest is highlighted, devices on an older version are counted and flagged. Click a version to list its devices.
  - Filter, "older software only", and **Export CSV**.
  - Serial numbers from `show version` / `show inventory` / `display esn` / `show chassis hardware` and the vendors' system commands. Huawei health checks now also run `display esn`, Juniper `show chassis hardware`.
- **Find MAC / IP** (Inventory → Find MAC / IP): enter a MAC (any format, or just its last digits) or an IP.
  - NCM reads the MAC address table and ARP table of each device in the same SSH session as the health check (or **Read all tables now**), for 20 vendors.
  - The answer is the switch and access port where the device is plugged in, with VLAN, IP, site, and since when it has been on that port. Uplinks (LLDP neighbour, aggregate, or more than 20 MACs behind the port) are listed below it.
  - Reading tables with health checks can be turned off (Health settings permission).
- **NCM server health** (top of the Health page, Admin and Super Admin): CPU (5-minute average), memory, storage of the backup and database disks, backup folder and database size, NCM's own memory, uptime, and a 24-hour history.
  - Warning at 80 % disk / 85 % memory or CPU, critical at 90 % / 95 %. Admins get a message at sign-in when the NCM disk is filling up.
- New tables `net_entries` (migration 0005). New dependency `psutil` (installed by the in-app upgrade; NCM falls back to /proc without it).

**Changed**
- Roadmap: MPLS L2VPN, device password rotation, auto-discovery and YAML vendor templates are on the in-app roadmap.

## 2.7.1 (December 2026)

**Added**
- **Change login on many devices at once** (Devices → **Change login**), for password rotations. Pick the devices by the username they log in with now (for example every device using `user1`), by site, or all; enter a new username, a new password, or both.
- **Test first (default):** NCM logs in to each device with the new login, 16 at a time, and saves it only where it works. Devices that reject it or cannot be reached keep the old login, so their backups keep working, and are listed with the reason (*New login rejected* / *Device not reachable*). **Save anyway on these** saves the new login on them without testing.
- Or save the new login on every matched device straight away without testing.
- NCM changes only the login it stores, not the users on the devices. The password is never shown, returned or logged; the audit log records `DEVICE_CREDENTIALS_BULK` with the device count, the new username and the filter.
- New permission `devices.credentials` (Super Admin and Admin).
- API: `GET /api/devices/credentials/usernames`, `POST /api/devices/credentials/preview`, `POST /api/devices/credentials`, `GET /api/devices/credentials/run/{id}`.
- **Move, copy or swap port configuration** on a device (Devices → ⇄ on the device row), for example `XGigabitEthernet0/0/10` ↔ `0/0/11`:
  - **Move**: the new port gets the old port's full configuration, the old port is cleared (optionally also shut down).
  - **Copy**: the new port gets the same configuration; the old port stays as it is or is shut down. Ports with an IP address cannot be copied (use Move).
  - **Swap**: the two ports exchange their configuration.
  - The new port's shutdown state follows the old port, or stays as it is.
  - Full port configuration (VLANs, mode, description, STP, storm control, LAG membership and the rest). Huawei, Cisco IOS/IOS-XE, NX-OS, Arista, Ruijie, Dell OS10, H3C, Juniper (Junos `set`), Aruba CX and HP ProCurve (including VLAN membership).
  - Preview first: both ports before and after, warnings (the target has its own configuration or a live LLDP neighbour, different port types, aggregate interfaces), the exact commands and the rollback.
  - Push: backup, a check that the ports have not changed since the preview, the commands in steps (stopping at the first rejected command; Junos changes are discarded), save, backup, and a check that the ports match the preview. **Roll back** puts both ports back as they were.
  - Super Admin only, only when configuration changes are turned on, the port name must be typed to confirm, and every push and rollback is in the audit log (`PORT_MOVE`, `PORT_COPY`, `PORT_SWAP`, `PORT_ROLLBACK`).
  - API: `GET /api/ports/device/{id}`, `POST /api/ports/plan`, `GET /api/ports/jobs`, `POST /api/ports/jobs/{id}/push`, `POST /api/ports/jobs/{id}/rollback`.

## 2.7.0 (December 2026)

People use NCM on a NOC wall, on a laptop in the morning, and to find their way around a network. One layout did not fit all of them, so NCM now has six looks and each user picks their own.

**Added**
- **Six looks:** Classic Light, Classic Dark, **NOC Night** (sidebar, KPI cards, backups per day, latest events, devices by site), **Paper Ops** (a morning summary in sentences, change timeline with the changed lines, devices by vendor, cloud copies), **Topology** (network map from LLDP/CDP links, device details beside it with health, spanning tree, MPLS, neighbours and the last change; without links, devices are listed by site with a Discover links button) and **Bento** (health ring, changed today, failing backups, 12-week change heatmap, AI change review, Ask NCM).
- A look changes navigation, colours, fonts, the Overview page and the styling of every page. Data, permissions and features are the same in all of them.
- **My profile → Appearance**: each user picks a look with a preview. It is saved on the server and follows the user to every browser. "Use the default" goes back to the default.
- **Super Admins set the default look** for users who have not chosen one (audited as `UI_DEFAULT_LOOK`).
- The user menu's Dark mode button is now **Appearance…**.
- API: `GET/PUT /api/ui/appearance`, `PUT /api/ui/appearance/default` (Super Admin).

**Changed**
- Roadmap: L2VPN across MPLS moves to 2.8, YAML vendor templates and VXLAN-EVPN to 2.9.

## 2.6.0 (December 2026)

NCM is used on very different networks, so the VLAN features now find out what kind of network each device is part of, from its backup, and adapt. Nobody has to tell NCM.

**Added**
- **Network detection** for every device: spanning tree mode (PVST+, Rapid-PVST, MSTP, RSTP, STP, off; vendor defaults when the config does not say, none on routers without switch ports), **MST region** (name, revision, VLAN-to-instance mapping, compared across vendors: Cisco, Arista, Huawei, H3C, Juniper, Aruba, ProCurve), bridge priorities per VLAN or instance, **MPLS** (LDP, segment routing, RSVP) with **PE / P** role and the L2VPN types in use (VPWS, VPLS, EVPN), and **VXLAN**.
- VLANs page: a **Network** strip with what was found (STP modes, MST regions, MPLS PE/P, VXLAN), and a red alert when an MST region is configured differently on some switches (they act as separate regions).
- VLAN map: routed / MPLS links are drawn in purple, nodes show their STP mode and a PE/P badge.
- **Spanning tree checks** when passing a VLAN:
  - PVST / Rapid-PVST: warns when no device is set as root for the new VLAN (root would be elected by lowest MAC) and suggests the device that is root for the other VLANs. Pick an **STP root** in the form and NCM adds `spanning-tree vlan <id> priority <p>` (Cisco, NX-OS, Ruijie, Dell; `vlan-id` on Arista) with its rollback.
  - MSTP: says which instance the VLAN lands in and that no region change is needed, or warns when the instance or the region differs between devices.
  - Mixed PVST and MST in one plan, and devices with spanning tree off, are flagged.
- **MPLS-aware paths:** Automatic mode builds the path over L2 links only. When the devices are joined only through a routed / MPLS core, NCM sets the VLAN up on both sides and reports the gap ("between PE-A and PE-B"). Ticking a routed MPLS core port explains that an L2VPN on the PEs is needed (coming in 2.7).
- `GET /api/vlans/network` returns the overview.

**Coming next**
- 2.7: L2VPN across MPLS (VPWS, VPLS, EVPN) on the PEs, with neighbour, MTU and ID checks and pseudowire verification.
- 2.8: vendor command templates in YAML so network engineers can add vendors and services without Python; VXLAN-EVPN.

## 2.5.2 (December 2026)

**Added**
- **Google Drive folder layout**, like OneDrive: **By device** (`<folder>/<hostname>/`, as before) or **By date** (`<folder>/YYYY/MM/DD/`). Choose it on the Cloud page next to the Drive folder name. The Drive file list walks every folder under your Drive folder, so files from both layouts show after a change. Changing the layout does not move files already in Drive.

## 2.5.1 (December 2026)

**Security**
- **Only Super Admins can change device configuration.** Passing a VLAN (preview and push), rolling a change back, turning LLDP on (by hand or automatically during discovery) and allowing configuration changes are now Super Admin only. Admins and operators keep the VLAN map and link discovery (read-only); viewers keep the map. The rule is enforced in the permission check, in each API endpoint and in the push engine itself, so a custom role table cannot widen it.

## 2.5.0 (December 2026)

**Added: VLANs page** (new tab)
- **VLAN map:** pick a VLAN and see which devices and ports carry it (tagged or untagged), read from the latest backups, drawn over the links NCM discovers with LLDP/CDP. A link where only one end carries the VLAN is shown as a red gap.
- **Pass a VLAN (beta):** create a VLAN and carry it through the network in **Manual** mode (pick devices, then tick ports as Tagged or Untagged next to each port's mode, current VLANs, LLDP neighbour and description) or **Automatic** mode (tick the devices it must reach; NCM finds the path over known links and ticks the trunk ports on both ends of every link).
- Works across vendors in one change: Cisco IOS/IOS-XE, NX-OS, Arista, Ruijie, Huawei, H3C/Comware, Juniper (EX/QFX, ELS), HPE Aruba CX and OS-Switch. Each device gets its own syntax; Huawei and H3C **hybrid** ports use hybrid commands and keep their PVID.
- **Checks before anything is sent:** VLAN ID range and Cisco reserved VLANs, port modes, access port moving from another VLAN, shut-down ports, both ends of every link, a VLAN that stops at a device outside the plan, **VTP client** (refused) and VTP server (warned), **MST** VLAN-to-instance mapping that differs between devices.
- **No disruption by design:** VLANs are only *added* to trunk allowed lists (never replaced); NCM never changes a port's mode, native VLAN/PVID or shutdown state. **Phase 1** creates the VLAN and adds it to trunks/hybrids on every device in parallel; **phase 2** sets access ports only after phase 1 worked everywhere.
- **Safe push:** configuration changes are off until a Super Admin turns them on; every push needs a fresh re-check, the VLAN ID typed to confirm, a backup before and after each device, verification against the new backup, and one-click **rollback** with the generated undo commands. Every step is in the audit log. History tab lists past changes with diffs.
- New permissions: `vlan.view` (all roles), `vlan.plan` (operator and above), `vlan.push` (admin and super admin), `vlan.manage` (super admin).
- **LLDP off? NCM can turn it on.** Discovery notices devices where LLDP is off (from the device's answer and its configuration: IOS without `lldp run`, NX-OS without `feature lldp`, Huawei `undo lldp enable`, Junos without `protocols lldp`, and so on) and lists them with the vendor's command (`lldp run`, `feature lldp`, `lldp enable`, `lldp global enable`, `set protocols lldp interface all`, ...). Turn it on with one click (type LLDP to confirm), or switch on **Turn LLDP on automatically during discovery**. Backups are taken before and after, and links are discovered again 40 seconds later, once neighbours have exchanged LLDP.

**Faster backups**
- **Back up all devices** now runs on the server with a pool of parallel SSH sessions (default 16 at a time, `BACKUP_CONCURRENCY` in `.env`, 1-64) and shows live progress, instead of three at a time from the browser. 100 devices at about 10 s each take roughly a minute instead of several.
- Scheduled backups that fall due together also run side by side, up to the same limit.
- Each backup is quicker: Netmiko's fast mode is on, Cisco and Arista paging no longer waits on fixed timers, and Arista's config read returns when the prompt does. A device that fails in fast mode is retried once in Netmiko's careful mode (not on a wrong password).
- SQLite runs in WAL mode with a busy timeout, so parallel backups do not hit "database is locked".

## 2.4.2 (November 2026)

**Added**
- 16 more vendor platforms (20 in total): Cisco NX-OS, IOS-XR and ASA; MikroTik RouterOS; Fortinet FortiGate; Palo Alto PAN-OS; HPE Aruba CX and OS-Switch (ProCurve); H3C / HPE Comware; Nokia SR OS; ZTE ZXROS; Ruijie; Dell OS10; Extreme EXOS; Ubiquiti EdgeRouter; VyOS. The new ones are marked *beta* until tested on real hardware.
- One vendor registry (`backend/app/services/vendors.py`) drives connection, config backup, read-only command allow-lists, default health check commands, interface parsing and timestamp-noise filtering. Adding a vendor is one entry there.
- Health checks read CPU, memory, version, model, uptime and interface state for the new vendors.
- Searchable vendor picker with categories in the device form; vendor badges with each vendor's colour and short name.
- Roadmap: **VLAN path map** and **VLAN provisioning** are listed as the next features.

**Security**
- MikroTik live commands are limited to `/… print` (no `/export`, `/user`, `/file`, `follow`, `file=`); FortiGate to `get`. Backup commands are never accepted as live commands.
- Secret masking also covers `key=value` secrets (RouterOS `password=`, `secret=`, `wpa2-pre-shared-key=`), RouterOS SNMP community names, FortiOS `ENC` values and `psksecret`.
- Telnet is refused for platforms whose driver has no Telnet support.

**Changed**
- Config fingerprints ignore more noise lines (IOS `Building configuration...` / `Current configuration : N bytes` / `! Last configuration change at`, NX-OS, IOS-XR, ASA, RouterOS, FortiOS, Nokia, ProCurve, EXOS headers). Existing backups are re-fingerprinted once in the background, so they are no longer shown as "changed" because of these lines.

## 2.4.1 (November 2026)

**Fixed**
- AI provider model picker: when a provider returns many models (e.g. FreeLLMAPI with hundreds), the dropdown showed only one. It is now a searchable list that shows every loaded model with a count, filters as you type, and shows free / tools tags.

## 2.4.0 (November 2026)

**Added**
- **FreeLLMAPI** is now a one-click choice in **AI review → Add provider**, alongside Gemini, OpenAI and the others. It is OpenAI-compatible, so NCM just needs the address of your self-hosted FreeLLMAPI (e.g. `http://<server-ip>:3001/v1`) and its unified key — no extra setup. (FreeLLMAPI itself is a separate project you run; NCM only talks to it over the network.)

## 2.3.3 (November 2026)

**Fixed**
- **Google Drive: an NCM install no longer shows another install's backups.** With the `drive.file` scope NCM can see every file its OAuth app created in the account, so two NCM servers sharing one Google account each saw the other's backups in the file list. The list is now scoped to the Drive folder configured on that server, so each install shows only its own backups. The 2.3.2 "move into this folder" button is removed, because with a shared account it could have moved another install's files.

**Note:** if several NCM servers share one Google account, give each a different **Drive folder name** on the Cloud page so their backups stay separate.

## 2.3.2 (November 2026)

**Added**
- Google Drive: a **"Move … into this folder"** button on the Cloud page moves every NCM backup that is in an older Drive folder into the folder you have configured now, so renaming the Drive folder a few times no longer leaves your backups scattered. It reorganises only files NCM created and deletes nothing.

## 2.3.1 (November 2026)

**Fixed**
- Google Drive file list showed "—" for the folder and could look empty or confusing after the Drive folder name was changed. The list now resolves each file's real folder from Drive (e.g. `NCM-Backups/KODAKARA`) and marks files that are in an older folder, not the one currently configured. The Cloud page also explains that renaming the Drive folder does not move files already uploaded.

## 2.3.0 (November 2026)

**Added**
- Cisco (IOS / IOS-XE) is now a supported vendor: config backup (`show running-config`), health checks (CPU, memory, environment, interfaces, logs) and live commands, with a built-in read-only command allow-list. Enable/privileged EXEC is handled automatically.
- Telnet, as an alternative to SSH per device, for legacy equipment. SSH stays the default; the device form warns that Telnet is not encrypted. A one-line database change adds the `protocol` column automatically at startup.
- Device vendor is now validated: only supported vendors are accepted.
- Clearer, redrawn device icons (switch / router).

## 2.2.0 (November 2026)

**Added**
- Anonymous usage reporting (telemetry), on by default: once a day NCM sends only its version, hostname and a random install id to `TELEMETRY_URL`. No IP addresses, device data, backups, user data or credentials are ever sent. The **Security** page shows exactly what is sent and lets a Super Admin turn it off; `TELEMETRY_ENABLED=false` in `backend/.env` does the same.

## 2.1.1 (November 2026)

**Fixed**
- NCM 2.1.0 did not start on Windows: the in-app updater used a Linux-only file lock. It now uses the Windows lock there.

## 2.1.0 (November 2026)

**Added**
- In-app upgrades: NCM checks GitHub releases (every 12 hours, can be turned off), shows a banner to Admins when a new version is out, and a Super Admin can upgrade from **Updates** after confirming their password. The new version is tested on a copy of the database before anything changes; the previous version and database are saved for one-click rollback (also from the command line: `python -m app.services.updater rollback`). `.env`, keys, the database, backups and custom vendor logos are kept.
- Version shown in the user menu; new permissions `system.view` (Admin, Super Admin) and `system.update` (Super Admin).
- New config viewer: line numbers, find with match count (Enter / Shift+Enter, Ctrl+F), `:120` to go to a line, jump to section (interface, vlan, router ...), wrap lines, copy, full screen, older/newer backup buttons and "Compare with previous".
- "Hide secrets" switch in the viewer (on by default, remembered per browser) so a config can be shown on a shared screen. Turning it off is written to the audit log.
- Config search page: find text in the latest backup of every device, with the line number and the section each match is in, click to open the config at that line, and export to CSV.
- "View latest config" button on the Devices page.
- Allowed command list for health checks and the assistant's live commands. Built-in read-only commands per vendor; only a Super Admin can allow extra ones, with a "Check a command" helper in Health settings.

**Security**
- Viewers (and any role without `backups.download`) now always see configs with secrets masked: in the backup viewer, the file browser, config comparisons, the config search and the dashboard change snippets. Before, the view endpoints returned the raw file.
- Health check and live commands that print the configuration, tech-support, users, files or secrets are refused, so they cannot reach the health output that every role can read.
- An Admin can no longer reset the password of, disable, or change the role of another Admin; only a Super Admin can.
- Single file and backup downloads are written to the audit log.
- Folder downloads are zipped to a temporary file instead of memory.
- An Admin can no longer change, disable or reset the password of a Super Admin.
- Fixed script injection through device hostnames, sites and file names in the web UI.
- A saved AI provider key is only sent to that provider's own address.
- OneDrive download and link only work for backups NCM uploaded, not other files in the drive.
- More secret forms are masked before text goes to an AI provider (NTP/OSPF `md5 7` keys, SNMPv3 `auth`/`priv` keys, Huawei `plain` and `%@%@` cipher text).
- A device hostname can no longer place backup files outside `BACKUP_ROOT`.
- Only a Super Admin can change the health check command lists.

**Reliability**
- Running with several worker processes (`--workers N`) is safe: only one process runs scheduled jobs, the others follow schedule changes within a minute, and first-start setup no longer races.
- Automatic Google Drive and OneDrive uploads go through one queue each instead of one thread and database connection per backup.
- Failed backup records older than 30 days are removed daily, and backups cut off by a restart are marked failed.
- The sign-in lockout counter no longer grows without limit.
- Deleting a device that has AI reviews no longer fails on PostgreSQL.

**Changed**
- Database changes are managed with Alembic (`backend/migrations`); existing databases are upgraded automatically. Run `pip install -r backend/requirements.txt` when upgrading.
- `passlib` was replaced by `bcrypt`; existing passwords keep working.
- Automated checks added in `backend/checks` (run `cd backend && pytest`).

## 2.0.0 (October 2026)

The first 2.x release. It brings together the work developed as 0.7, 0.8 and 0.9 (details below).

**Added**
- Automatic backup for all devices: every device is backed up daily from 01:00 server time, new devices are scheduled automatically, and start times are spread over 15 minutes.
- Device health checks: CPU, memory, hardware, alarms, interfaces and logs by syslog level from read-only commands, with OK / Warning / Critical status, history, a schedule and an optional AI summary in English or Malayalam.
- OneDrive as a second off-site backup target next to Google Drive.
- Security page with a self-check of the server's configuration.

**Security**
- A weak or placeholder `SECRET_KEY` is no longer used; NCM generates a random key in `backend/.secret_key`.
- Password policy, forced password change for weak, new and reset passwords, sign-in lockout, session revocation, *Sign out everywhere*, idle sign-out.
- Security headers, API docs off by default, private file permissions.

**Changed**
- Navigation labels *Config changes* and *File browser* are now *Changes* and *Files*.
- README rewritten with screenshots; release notes moved to this file.

**Upgrade notes**
- Keep your existing `backend/.env` (especially `DEVICE_ENCRYPTION_KEY`) and database. Set `DATABASE_URL` to a full path.
- On first start, devices without a schedule get a daily one; devices with their own schedule keep it.
- Users with weak passwords must set a new one at their next sign-in.
- Back up `backend/.secret_key` together with `.env`.

### 0.9: Automatic backup for all devices, and security hardening

#### Automatic backup for all devices
- **On by default after upgrading:** every device gets a backup schedule **every 24 hours, starting 01:00 server time**. Devices added later, by hand or by CSV import, are scheduled automatically.
- Devices start up to 15 minutes apart, so many devices do not connect at the same second.
- Devices that already had their own schedule keep it. Paused schedules are switched on. **Apply to all devices** on the Schedules page sets every device to the same frequency.
- Change the frequency, start time and how many backups to keep on the Schedules page. Turning it off keeps existing schedules but stops scheduling new devices.

#### Security
- **Signing key:** if `SECRET_KEY` in `.env` is a placeholder or shorter than 32 characters, NCM generates a random key in `backend/.secret_key` (mode 600) and uses that. Before this, a known key let anyone forge an admin login.
- **Password policy:** at least 10 characters, three of lower/upper/digits/symbols, not a common password, not containing the username.
- **Forced password change:** anyone signing in with a weak password, the default admin password, a new account, or a password reset by an admin must set a new password before doing anything else.
- **Sign-in lockout:** 5 failed sign-ins lock that username for 15 minutes (also for usernames that do not exist, so the lock does not reveal valid names); 20 from one address lock that address. A wrong username takes as long as a wrong password.
- **Sessions end** when the password changes, the role changes or the account is disabled. **Sign out everywhere** is in My profile. Browsers sign out after **30 minutes idle**.
- **Security headers:** Content-Security-Policy, X-Frame-Options DENY, nosniff, no-referrer, HSTS over HTTPS, no-store on API responses.
- **API docs** (`/docs`, `/redoc`, `/openapi.json`) are off unless `ENABLE_API_DOCS=true`.
- **File permissions:** `.env`, the database, `.secret_key` and the backup folder are made readable by the NCM user only; new files are created private.
- **Security page** (user menu, Admin and Super Admin): checks the items above, HTTPS, number of Super Admins, users who must change their password, and last sign-in time and address per account.
- All of this is in the audit log (`LOGIN` FAILED/BLOCKED, `PASSWORD_CHANGE`, `LOGOUT_ALL`, `BACKUP_POLICY`).

After upgrading, existing users with weak passwords are asked to change them at their next sign-in. Keep `backend/.secret_key` with your server backups; if it is lost, everyone just signs in again.

#### Recommended: HTTPS
NCM itself serves plain HTTP. On the server, put it behind nginx or Caddy with a certificate, and allow port 8000 only from localhost. Example Caddyfile:

```
ncm.example.local {
    reverse_proxy 127.0.0.1:8000
}
```
Then start NCM with `uvicorn app.main:app --host 127.0.0.1 --port 8000 --proxy-headers --forwarded-allow-ips 127.0.0.1`.

### 0.8: Device health checks

New **Health** page. NCM logs in over SSH and runs only read-only commands (`display` on Huawei, `show` on Juniper and Arista), then shows:

- **CPU and memory** with warning (75% / 80%) and critical (90%) levels, plus model, software version and uptime.
- **Hardware and alarms:** failed fans, power supplies, temperature problems and active Major/Minor alarms.
- **Interfaces:** up / down / admin-down counts, err-disabled ports and ports with error counters.
- **Logs by level:** every log line is sorted by syslog level (0 emergency ... 7 debug). Filter by level, search text, or show only the last N hours. Junos logs have no level by default, so NCM guesses it from the text and marks it `~` (add `explicit-priority` to the syslog file for exact levels).
- **Status per device:** OK, Warning, Critical, or Failed (SSH did not work). Critical and failed devices show as a count on the Health tab.
- **AI summary** (optional, uses the AI provider from the AI review page): explains what needs attention and which commands to run next. Choose English or Malayalam. Run on click, or automatically for Warning/Critical or for every check. Secrets are masked first.
- **Check now** from the Health page or the new pulse button on the Devices page, **Check all devices** (4 at a time), and an optional **schedule** (every 15 minutes to 7 days).
- **Command lists per vendor** can be changed in *Schedule & settings*. Only read-only commands are accepted (`reboot`, `reset`, `configure`, `write`, `| save` and similar are refused). Commands a device does not know are skipped and listed in the result.
- History: the last 50 checks per device are kept (configurable). Every check is in the audit log.

Default commands:

| Huawei | Juniper | Arista |
|---|---|---|
| display version, cpu-usage, memory-usage, device, fan, power, temperature all, alarm active, interface brief, logbuffer | show version, chassis routing-engine, chassis alarms, system alarms, chassis environment, interfaces terse, log messages \| last 500 | show version, processes top once, system environment all, interfaces status, interfaces counters errors, logging 500 |

Permissions: `health.view` (all roles), `health.run` (operator and above), `health.manage` settings and schedule (admin and super admin). The AI summary also needs `ai.run`.

Navigation labels "Config changes" and "File browser" are now "Changes" and "Files" to make room.

### 0.7: OneDrive backup

- **Microsoft OneDrive as a second off-site target.** The Google Drive page is now **Cloud**, with a Google Drive / OneDrive switch. Each provider has its own connection, automatic upload switch, folder name and pending count, so you can use one, the other, or both.
- **Device-code sign-in.** Click **Connect OneDrive**, open `microsoft.com/devicelogin` on any device and enter the code shown. No redirect URI or HTTPS is needed, so it works when NCM is opened by IP address. The refresh token is stored encrypted and rotated, so uploads keep working after restarts.
- **Folder layout.** `NCM-Backups/<hostname>/` (default) or `NCM-Backups/YYYY/MM/DD/`. Folders are created automatically. Files larger than 4 MB use an upload session.
- **Test upload** writes `_ncm-test.txt` to the OneDrive folder to check the connection.
- The Backups table now has a **Cloud** column showing Google Drive and OneDrive copies, with an upload button for each connected provider.

: choose your AI provider from the web

- **Multiple AI providers.** Add Google Gemini, OpenRouter, OpenAI, Groq, Mistral, Anthropic Claude, a local Ollama server, or any OpenAI-compatible endpoint, with API keys entered in the browser (stored encrypted).
- **Model picker.** "Load models" lists the models your key can use. Free models (for example OpenRouter `:free` models) are shown first and marked, and models without tool support are flagged, because the chat assistant needs tool calling. "Test" sends a tiny request before you save.
- **Shared and personal keys.** Admins add shared providers on the AI review page and choose the default for everyone. Every user can add personal API keys and choose their own provider and model in **My profile** (avatar menu).
- **Fallback.** If a provider hits its free limit, has no quota for the model, or fails, NCM tries the next enabled provider automatically (can be switched off).
- **My profile** also lets users change their display name, email and password.
- Upgrading: a `GEMINI_API_KEY` in `.env` is imported once as a shared "Google Gemini" provider. After that, manage keys in the web UI.

Free options to try: OpenRouter models ending in `:free`, Groq, Mistral's free plan, Gemini's free tier, or Ollama on your own server (no key, nothing leaves your network). Free tiers change often and may use submitted data for training; check each provider's terms.

## 0.5: NCM assistant (chat)

Click **Ask NCM** in the bottom-right corner and ask questions in English or Malayalam, for example:

- "Which VLANs were added in the last 7 days?"
- "What changed on TSR-CORE-R01 last time, which commands?"
- "Which devices still use SNMP community strings?"
- "Which backups failed this week and why?"
- "Which port went down last on CLT-ACC-SW07?" (needs live commands, see below)

The assistant uses Gemini function calling with NCM's own data: device list, backup status, recent changes with diffs, full diffs between backups, text search across the latest config of every device, and config sections. Every answer shows which lookups it made. Secrets are masked, and the IP-hiding option from the AI review page also applies.

**Live read-only commands (off by default).** Backups cannot tell you the current state of a port or the latest log messages. An admin can turn on *Let the assistant run live read-only commands* on the AI review page. The assistant may then run one `display` (Huawei) or `show` (Juniper, Arista) command at a time over SSH. Commands that change configuration, reboot, copy, delete, debug, ping and similar are refused, output filters are limited to match/include/exclude/count/last style pipes, and every command is written to the audit log. Only users who can test SSH (operator and above) can trigger live commands.

The conversation is kept in the browser tab only (cleared on sign-out). Each question uses one or a few Gemini requests depending on how many lookups are needed.

## 0.4: AI review with Google Gemini

- **AI config check.** On any successful backup (Backups page, or the backup viewer) click the AI button. Gemini audits the configuration and returns a score out of 100, what is done well, and findings by severity with the config line it saw, a recommendation and suggested vendor commands.
- **AI security review of changes.** On the Config changes page, compare two backups of a device and click **AI security review**. Gemini rates the change low, medium, high or critical risk, explains each change and its impact, lists findings and suggests rollback commands.
- **Automatic change review** (optional). Turn it on in the AI review tab and every backup whose configuration changed is reviewed in the background. Risk badges appear on the Overview and Backups pages.
- **Privacy.** Passwords, secrets, SNMP communities, keys, hashes and certificates are always masked before anything is sent. Well-known weak values (for example `public`) are still hidden but marked as weak so they can be reported. IP addresses can optionally be replaced by placeholders and are restored in the result.
- Results are saved, so opening a review again does not use another Gemini request. "Run again" forces a fresh check.

### Setup (v0.4/v0.5 only, see v0.6 for the web setup)

1. Create an API key at [Google AI Studio](https://aistudio.google.com) (Get API key).
2. Add it to `backend/.env` and restart NCM:
   ```
   GEMINI_API_KEY=your-key
   GEMINI_MODEL=gemini-3-flash-preview
   ```
   If the configured model is not available to your key, NCM automatically picks the newest Flash model it can use and shows it on the AI review page. You can still set `GEMINI_MODEL` to any model name shown in AI Studio.

Notes: the free tier has per-minute and per-day request limits; NCM shows a clear message when they are reached. On the free tier Google may use submitted content to improve its products. NCM masks secrets, and you can also hide IP addresses, but check your organisation's policy. AI results can be wrong; always verify suggested commands before running them.

Permissions: `ai.view` (all roles), `ai.run` (operator and above), `ai.manage` settings (admin and super admin).

## 0.3

- **New clean interface.** Light, enterprise-style layout with top navigation, global device search (press `/`), account menu, and an improved dark mode.
- **New overview.** Stats strip with 14-day sparklines, device table sorted by what needs attention, backup health donut, activity chart, and recent config changes with inline diff snippets. Range selector (7, 14, 30 days) and a "Back up all devices" button.
- **Vendor badges.** Each device shows a vendor-coloured badge with a router, switch or firewall icon (detected from model and hostname). To show your own logo images instead, put them in `backend/app/web/vendors/` as `<vendor>.svg|png|webp` (see the README in that folder).
- **App icon.** NCM now has its own icon, favicon and web app manifest, so it can be installed from the browser.
- **Better change detection.** The config fingerprint ignores timestamp and header lines (for example Huawei `!Last configuration was updated at`), so a backup is only marked "changed" when the configuration really changed. Older backups are re-fingerprinted automatically in the background at startup.

## 0.2

- **New interface.** Rack-faceplate overview where every device is a port with a status LED, 14-day backup activity chart, a "needs attention" list, mobile layout and an improved dark mode.
- **Config change tracking.** Per-device change timeline (`+added / −removed` for every backup versus the one before), side-by-side or unified diff with inline highlighting, folding of unchanged lines, "hide timestamp and header noise", ignore whitespace, compare across two different devices, and `.diff` download.
- **Web file browser.** Browse `BACKUP_ROOT` from the browser with breadcrumbs, search across all files, preview with find-in-file, download a file or a whole folder as ZIP, and tick any two files to compare them. Sandboxed to the backup directory.
- **Google Drive backup.** Connect a Google account with OAuth (`drive.file` scope: NCM only sees files it creates). Upload pending backups in one click, or turn on automatic upload after every successful backup. Files land in `NCM-Backups/<hostname>/<hostname>_YYYYmmdd_HHMMSS.conf`. Browse and download Drive copies from NCM.
- Backups now store size and SHA-256, so NCM knows whether the config changed. Single backups can be deleted (`backups.delete`).
- The UI now uses real role permissions from the backend (`/api/auth/me` returns `permissions`).

---

© 2026 Justin Thomas. Network Config Manager™ and NCM™ are trademarks of Justin Thomas.
