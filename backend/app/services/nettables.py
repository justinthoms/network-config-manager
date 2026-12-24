# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

"""MAC and ARP tables: where is this MAC or IP plugged in?

NCM reads the MAC address table and the ARP table of each device with read-only
commands (in the same SSH session as the health check, or on demand), keeps the
latest entries per device, and answers "where is 00:11:22:33:44:55 / 10.1.2.3?".

A MAC is usually learned on many switches: on the access port where it is plugged
in and on every uplink on the way. NCM ranks the ports: a port with an LLDP
neighbour, an aggregate, or many MACs behind it is an uplink; the access port with
the fewest MACs is the answer.
"""
from __future__ import annotations

import logging
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from app.core.timeutil import utcnow

logger = logging.getLogger("ncm.tables")

K_ENABLED = "tables.enabled"          # collect with every health check ("1" by default)
K_LAST = "tables.last_run"

# (MAC table command, ARP table command) per vendor; None when the device has no such table
COMMANDS = {
    "cisco": ("show mac address-table", "show ip arp"),
    "cisco_nxos": ("show mac address-table", "show ip arp vrf all"),
    "arista": ("show mac address-table", "show arp vrf all"),
    "ruijie": ("show mac-address-table", "show arp"),
    "dell_os10": ("show mac address-table", "show ip arp"),
    "huawei": ("display mac-address", "display arp all"),
    "h3c": ("display mac-address", "display arp"),
    "juniper": ("show ethernet-switching table", "show arp no-resolve"),
    "aruba_cx": ("show mac-address-table", "show arp all-vrfs"),
    "hp_procurve": ("show mac-address", "show arp"),
    "mikrotik": ("/interface bridge host print terse", "/ip arp print terse"),
    "zte": ("show mac", "show arp"),
    "cisco_xr": (None, "show arp"),
    "cisco_asa": (None, "show arp"),
    "fortinet": (None, "get system arp"),
    "paloalto": (None, "show arp all"),
    "vyos": (None, "show arp"),
    "ubiquiti": (None, "show arp"),
    "nokia_sros": (None, "show router arp"),
    "extreme": ("show fdb", "show iparp"),
}

_MAC = re.compile(r"(?<![0-9a-f])([0-9a-f]{4}[.\-][0-9a-f]{4}[.\-][0-9a-f]{4}|[0-9a-f]{2}(?:[:\-][0-9a-f]{2}){5}|"
                  r"[0-9a-f]{6}-[0-9a-f]{6})(?![0-9a-f])", re.I)
_IP = re.compile(r"(?<![\d.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?![\d.])")
_IFACE = re.compile(r"^(?:[A-Za-z][A-Za-z\-]*\.?\d[\w/.:\-]*|\d+/\d+(?:/\d+)*(?:[.:]\d+)?|Trk\d+|[A-Z]\d{1,2})$")
_VLAN = re.compile(r"^(\d{1,4})(?:/[-\d]+)*$")
_NOT_PORT = re.compile(r"^(cpu|router|switch|self|sup-eth\d*|drop|vpc|peer-link|local|static|dynamic|learned|"
                       r"permanent|arpa|interface|internet|ether(?:net)?ii)$", re.I)
_KV = re.compile(r"([\w\-]+)=(\"[^\"]*\"|\S+)")
_LAG = re.compile(r"^(port-channel|po\d|eth-trunk|bridge-aggregation|bagg|ae\d|lag|trk\d|bond)", re.I)


def norm_mac(s: str) -> str:
    return re.sub(r"[^0-9a-f]", "", (s or "").lower())


def fmt_mac(m: str) -> str:
    return ":".join(m[i:i + 2] for i in range(0, 12, 2)) if len(m) == 12 else m


def _vlan_of_iface(name: str):
    m = re.match(r"^(?:vlan-?if|vlanif|vlan|irb\.|vl|bvi)\s*(\d{1,4})$", name or "", re.I)
    return int(m.group(1)) if m else None


def _port(tokens):
    for t in reversed(tokens):
        t = t.strip(",")
        if _IFACE.match(t) and not _NOT_PORT.match(t) and not _IP.fullmatch(t) and not re.match(r"^\d+:\d+", t):
            return re.sub(r"\.0$", "", t)
    return None


def parse_mac_table(vendor: str, text: str) -> list[dict]:
    out = []
    for line in (text or "").splitlines():
        m = _MAC.search(line)
        if not m:
            continue
        mac = norm_mac(m.group(1))
        if len(mac) != 12 or mac in ("ffffffffffff", "000000000000") or int(mac[1], 16) & 1:
            continue                                             # broadcast / multicast
        if vendor == "mikrotik":
            kv = dict((k, v.strip('"')) for k, v in _KV.findall(line))
            if kv.get("local") == "yes" or " L " in f" {line} "[:12]:
                continue
            port = kv.get("on-interface") or kv.get("interface")
            vid = kv.get("vid")
            if port:
                out.append({"mac": mac, "vlan": vid, "port": port})
            continue
        before, after = line[:m.start()].split(), line[m.end():].split()
        if vendor == "hp_procurve":                                  # MAC  Port  VLAN
            if after:
                out.append({"mac": mac, "port": after[0], "vlan": after[1] if len(after) > 1 and after[1].isdigit() else None})
            continue
        port = _port(after) or _port(before)
        if not port:
            continue
        vlan = None
        if vendor == "juniper" and before and before[0] != port:
            vlan = before[0]                                       # Junos lists VLAN names
        else:
            for t in before + after:
                v = _VLAN.match(t)
                if v and 1 <= int(v.group(1)) <= 4094 and t != port:
                    vlan = v.group(1)
                    break
        out.append({"mac": mac, "vlan": vlan, "port": port})
    return out


def parse_arp_table(vendor: str, text: str) -> list[dict]:
    out = []
    for line in (text or "").splitlines():
        m, ip = _MAC.search(line), _IP.search(line)
        if not m or not ip:
            continue
        mac = norm_mac(m.group(1))
        if len(mac) != 12 or mac == "ffffffffffff":
            continue
        if vendor == "mikrotik":
            kv = dict((k, v.strip('"')) for k, v in _KV.findall(line))
            iface = kv.get("interface")
        else:
            rest = line[max(m.end(), ip.end()):].split()
            iface = _port(rest)
        vlan = _vlan_of_iface(iface or "")
        if vlan is None and vendor in ("huawei", "h3c"):
            for t in line.split():
                v = re.match(r"^(\d{1,4})/[-\d]+$", t)
                if v:
                    vlan = int(v.group(1))
                    break
        out.append({"mac": mac, "ip": ip.group(1), "port": iface, "vlan": str(vlan) if vlan else None})
    return out


def commands_for(vendor: str):
    return COMMANDS.get((vendor or "").lower(), (None, None))


def enabled(db) -> bool:
    from app.services import settings_store as store
    return store.get(db, K_ENABLED, "1") == "1"


def store_tables(db, device_id: int, macs: list[dict] | None, arps: list[dict] | None):
    """Replace a device's entries; an entry seen before keeps its first-seen time. None = not read, keep."""
    from app.models.net_entry import NetEntry
    now = utcnow()
    for kind, rows in (("mac", macs), ("arp", arps)):
        if rows is None:
            continue
        old = {(e.mac, e.ip or "", e.port or "", e.vlan or ""): e.first_seen
               for e in db.query(NetEntry).filter(NetEntry.device_id == device_id, NetEntry.kind == kind)}
        db.query(NetEntry).filter(NetEntry.device_id == device_id, NetEntry.kind == kind).delete()
        seen = set()
        for r in rows:
            k = (r["mac"], r.get("ip") or "", r.get("port") or "", r.get("vlan") or "")
            if k in seen:
                continue
            seen.add(k)
            db.add(NetEntry(device_id=device_id, kind=kind, mac=r["mac"], ip=r.get("ip"), port=(r.get("port") or "")[:100],
                            vlan=(r.get("vlan") or None) and str(r["vlan"])[:40], first_seen=old.get(k, now), last_seen=now))
    db.commit()


def collect(db, device) -> dict:
    """Read the MAC and ARP tables of one device now (its own SSH session)."""
    from app.services.network import run_show_commands
    mc, ac = commands_for(device.vendor)
    cmds = [c for c in (mc, ac) if c]
    if not cmds:
        return {"ok": False, "error": "NCM does not read MAC/ARP tables on this vendor"}
    res = run_show_commands(device, cmds, max_chars=3_000_000)
    return absorb(db, device, res["results"])


def absorb(db, device, results: list[dict]) -> dict:
    """Store the MAC/ARP tables found in command results (from collect or from a health check)."""
    mc, ac = commands_for(device.vendor)
    by = {r["command"]: r for r in results}
    macs = arps = None
    if mc and by.get(mc, {}).get("ok"):
        macs = parse_mac_table(device.vendor, by[mc]["output"])
    if ac and by.get(ac, {}).get("ok"):
        arps = parse_arp_table(device.vendor, by[ac]["output"])
    if macs is None and arps is None:
        errs = [by.get(c, {}).get("error") for c in (mc, ac) if c]
        return {"ok": False, "error": next((e for e in errs if e), "no table output")}
    store_tables(db, device.id, macs, arps)
    return {"ok": True, "macs": len(macs or []), "arps": len(arps or [])}


# ───────────────────────── refresh all ─────────────────────────

_state = {"running": False, "total": 0, "done": 0, "failed": 0, "started_at": None, "finished_at": None}
_lock = threading.Lock()


def _local() -> dict:
    with _lock:
        return dict(_state)


def state() -> dict:
    s = _local()
    if s["running"]:
        return s
    from app.services import runstate
    other = runstate.running("tables")               # being read by another worker process
    return other or s


def refresh_all(device_ids: list[int]) -> dict:
    from app.services import runstate
    if runstate.running("tables"):
        raise RuntimeError("MAC/ARP tables are already being read")
    with _lock:
        if _state["running"]:
            raise RuntimeError("MAC/ARP tables are already being read")
        _state.update(running=True, total=len(device_ids), done=0, failed=0, started_at=utcnow().isoformat(), finished_at=None)
    runstate.publish("tables", _local)

    def one(did):
        from app.core.database import SessionLocal
        from app.models.device import Device
        s = SessionLocal()
        try:
            d = s.get(Device, did)
            r = collect(s, d) if d else {"ok": False}
        except Exception as exc:
            logger.info("tables %s: %s", did, exc)
            r = {"ok": False}
        finally:
            s.close()
        with _lock:
            _state["done"] += 1
            _state["failed"] += 0 if r.get("ok") else 1

    def work():
        t0 = time.monotonic()
        with ThreadPoolExecutor(max_workers=8, thread_name_prefix="ncm-tables") as ex:
            list(ex.map(one, device_ids))
        with _lock:
            _state.update(running=False, finished_at=utcnow().isoformat(), seconds=round(time.monotonic() - t0, 1))
        runstate.flush("tables", _local)

    threading.Thread(target=work, name="ncm-tables", daemon=True).start()
    return state()


# ───────────────────────── search ─────────────────────────

def _query(q: str):
    q = (q or "").strip()
    ip = _IP.fullmatch(q)
    if ip:
        return "ip", q
    if re.fullmatch(r"[\d.]{3,15}", q) and q.count(".") >= 1:
        return "ip_prefix", q
    h = norm_mac(q)
    if len(h) >= 4 and re.fullmatch(r"[0-9a-fA-F:.\-\s]+", q):
        return "mac", h
    return None, q


def search(db, q: str, limit: int = 200) -> dict:
    """Find a MAC (full or part), an IP or the start of an IP. Returns the best location first."""
    from app.models.device import Device
    from app.models.net_entry import NetEntry
    from app.services.vlanops import neighbors_by_device
    from app.services.vlanparse import port_key
    kind, val = _query(q)
    if not kind:
        return {"query": q, "kind": None, "error": "Enter a MAC address (or its last digits) or an IP address"}
    qa = db.query(NetEntry)
    if kind == "ip":
        arps = qa.filter(NetEntry.kind == "arp", NetEntry.ip == val).all()
        macs = {a.mac for a in arps}
    elif kind == "ip_prefix":
        arps = qa.filter(NetEntry.kind == "arp", NetEntry.ip.like(val + "%")).limit(limit).all()
        macs = {a.mac for a in arps}
    else:
        like = f"%{val}%" if len(val) < 12 else val
        arps = qa.filter(NetEntry.kind == "arp", NetEntry.mac.like(like) if len(val) < 12 else NetEntry.mac == val).limit(limit).all()
        mq = qa.filter(NetEntry.kind == "mac", NetEntry.mac.like(like) if len(val) < 12 else NetEntry.mac == val).limit(limit * 5).all()
        macs = {a.mac for a in arps} | {m.mac for m in mq}
    if len(macs) > limit:
        macs = set(sorted(macs)[:limit])
    entries = qa.filter(NetEntry.kind == "mac", NetEntry.mac.in_(macs)).all() if macs else []
    arps = arps or (qa.filter(NetEntry.kind == "arp", NetEntry.mac.in_(macs)).all() if macs else [])
    devs = {d.id: d for d in db.query(Device).filter(Device.id.in_({e.device_id for e in entries} | {a.device_id for a in arps}))}
    # how many MACs sit behind each port: many = uplink / trunk
    from sqlalchemy import func
    counts = {}
    if entries:
        pairs = {(e.device_id, e.port) for e in entries}
        for did, port, n in (db.query(NetEntry.device_id, NetEntry.port, func.count(NetEntry.id))
                             .filter(NetEntry.kind == "mac", NetEntry.device_id.in_({p[0] for p in pairs}))
                             .group_by(NetEntry.device_id, NetEntry.port)):
            counts[(did, port)] = n
    nb = neighbors_by_device(db)
    results = []
    for mac in sorted(macs):
        locs = []
        for e in (x for x in entries if x.mac == mac):
            d = devs.get(e.device_id)
            n = nb.get(e.device_id, {}).get(port_key(e.port or ""))
            behind = counts.get((e.device_id, e.port), 1)
            uplink = bool(n) or bool(_LAG.match(e.port or "")) or behind > 20
            why = (f"LLDP neighbour {n['name']}" if n else "aggregate port" if _LAG.match(e.port or "")
                   else f"{behind} MACs on this port" if behind > 20 else "")
            locs.append({"device_id": e.device_id, "hostname": d.hostname if d else "?", "site": d.site if d else None,
                         "vendor": d.vendor if d else None, "port": e.port, "vlan": e.vlan, "macs_on_port": behind,
                         "uplink": uplink, "why": why, "first_seen": e.first_seen.isoformat() if e.first_seen else None,
                         "last_seen": e.last_seen.isoformat() if e.last_seen else None})
        locs.sort(key=lambda x: (x["uplink"], x["macs_on_port"], x["hostname"]))
        ips = [{"ip": a.ip, "device_id": a.device_id, "hostname": devs[a.device_id].hostname if a.device_id in devs else "?",
                "interface": a.port, "vlan": a.vlan, "last_seen": a.last_seen.isoformat() if a.last_seen else None}
               for a in arps if a.mac == mac]
        edge = next((l for l in locs if not l["uplink"]), None)
        results.append({"mac": fmt_mac(mac), "ips": ips, "best": edge or (locs[0] if locs else None),
                        "best_is_edge": bool(edge), "locations": locs})
    results.sort(key=lambda r: (r["best"] is None, r["mac"]))
    return {"query": q, "kind": kind, "results": results[:limit], "count": len(results)}


def stats(db) -> dict:
    from sqlalchemy import func
    from app.models.net_entry import NetEntry
    rows = dict(db.query(NetEntry.kind, func.count(NetEntry.id)).group_by(NetEntry.kind).all())
    devs = db.query(func.count(func.distinct(NetEntry.device_id))).scalar() or 0
    last = db.query(func.max(NetEntry.last_seen)).scalar()
    return {"macs": rows.get("mac", 0), "arps": rows.get("arp", 0), "devices": devs,
            "last_read": last.isoformat() if last else None, "refresh": state()}
