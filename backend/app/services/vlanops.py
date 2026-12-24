# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

"""VLAN map, link discovery, path finding, and VLAN provisioning.

Provisioning works the way an experienced engineer does it:
  1. check the plan against each device's latest backup (port modes, existing
     VLANs, both ends of every link) and stop on anything unsafe,
  2. show the exact commands and the rollback commands,
  3. back the device up, push, save, back up again and verify,
  4. keep the rollback ready.
Trunks only ever get the VLAN *added* to their allowed list; NCM never
replaces an allowed list, never converts an access port to a trunk (or the
reverse), never changes a native VLAN and never enables a shut-down port.
"""
from __future__ import annotations

import json
import logging
import re
from collections import deque
from app.core.timeutil import utcnow
from pathlib import Path

from app.core.config import settings
from app.models.backup import Backup
from app.models.device import Device
from app.services import settings_store as store
from app.services import netdetect
from app.services.vlanparse import DIALECT, LLDP_COMMANDS, carries, parse_config, parse_neighbors, port_key

logger = logging.getLogger("ncm.vlans")

K_WRITE = "config.write_enabled"
K_LINKS = "vlan.links"
K_LLDP_AUTO = "vlan.lldp_auto"

# Global "LLDP on" command per vendor (config mode). Pushed only with configuration changes allowed.
LLDP_ENABLE = {
    "cisco": ["lldp run"], "cisco_nxos": ["feature lldp"], "arista": ["lldp run"], "ruijie": ["lldp enable"],
    "huawei": ["lldp enable"], "h3c": ["lldp global enable"], "juniper": ["set protocols lldp interface all"],
    "aruba_cx": ["lldp"], "hp_procurve": ["lldp run"], "dell_os10": ["lldp enable"],
}
_LLDP_OFF_OUT = re.compile(r"LLDP is not enabled|LLDP is disabled|LLDP is not running|lldp not running|"
                           r"Global status of LLDP\s*:\s*Disable|LLDP.*has not been enabled|Error: LLDP is disabled", re.I)


def lldp_state(vendor: str, config: str | None, outputs: list[str] | None = None) -> tuple[bool | None, str]:
    """(on?, reason). None when NCM cannot tell."""
    v, cfg = (vendor or "").lower(), config or ""
    for o in outputs or []:
        if _LLDP_OFF_OUT.search(o or ""):
            return False, "the device says LLDP is off"
        if v == "cisco_nxos" and re.search(r"% Invalid command", o or ""):
            return False, "'feature lldp' is not enabled"
    has = lambda pat: re.search(pat, cfg, re.M | re.I) is not None
    if not cfg:
        return None, "no backup"
    rules = {
        "cisco": (lambda: has(r"^lldp run"), "'lldp run' is not in the configuration (IOS default is off)"),
        "cisco_nxos": (lambda: has(r"^feature lldp"), "'feature lldp' is not in the configuration"),
        "arista": (lambda: not has(r"^no lldp run"), "'no lldp run' is configured"),
        "ruijie": (lambda: not has(r"^no lldp enable"), "'no lldp enable' is configured"),
        "huawei": (lambda: not has(r"^undo lldp enable"), "'undo lldp enable' is configured"),
        "h3c": (lambda: not has(r"^undo lldp global enable"), "'undo lldp global enable' is configured"),
        "juniper": (lambda: has(r"^set protocols lldp"), "no 'protocols lldp' in the configuration"),
        "aruba_cx": (lambda: not has(r"^no lldp\s*$"), "'no lldp' is configured"),
        "hp_procurve": (lambda: not has(r"^no lldp run"), "'no lldp run' is configured"),
    }
    if v not in rules:
        return None, "unknown for this vendor"
    fn, why = rules[v]
    return (True, "") if fn() else (False, why)
PROVISION = {"cisco", "cisco_nxos", "arista", "ruijie", "huawei", "h3c", "juniper", "aruba_cx", "hp_procurve"}
NAME_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,32}$")


class VlanError(ValueError):
    pass


# ───────────────────────── inventory ─────────────────────────

def _latest(db, device_id):
    return (db.query(Backup).filter(Backup.device_id == device_id, Backup.status == "SUCCESS")
            .order_by(Backup.id.desc()).first())


def _read(b):
    if not b or not b.file_path:
        return None
    try:
        p = Path(b.file_path).resolve()
        p.relative_to(Path(settings.backup_root).resolve())
        return p.read_text(encoding="utf-8", errors="replace")
    except (OSError, ValueError):
        return None


def device_state(db, d):
    b = _latest(db, d.id)
    text = _read(b)
    parsed = parse_config(d.vendor, text or "") if text else {"supported": d.vendor in DIALECT, "vlans": {}, "ports": []}
    parsed["net"] = netdetect.facts(d.vendor, text or "")
    # A router with no switch ports runs no spanning tree, whatever the vendor default
    if parsed["net"]["stp"]["default"] and not any(p["mode"] in ("access", "trunk", "hybrid") for p in parsed.get("ports", [])):
        parsed["net"]["stp"]["mode"] = None
    parsed.update({"backup_id": b.id if b else None, "backup_at": b.created_at.isoformat() if b and b.created_at else None,
                   "has_backup": text is not None})
    return parsed


def ranges(v) -> str:
    if v == "all":
        return "all"
    v = sorted(v or [])
    out, i = [], 0
    while i < len(v):
        j = i
        while j + 1 < len(v) and v[j + 1] == v[j] + 1:
            j += 1
        out.append(str(v[i]) if i == j else f"{v[i]}-{v[j]}")
        i = j + 1
    return ",".join(out)


def write_enabled(db) -> bool:
    return store.get(db, K_WRITE, "0") == "1"


def links(db) -> dict:
    return store.get_json(db, K_LINKS, {}) or {"at": None, "links": [], "unmatched": 0}


def neighbor_index(db) -> dict:
    """{(device_id, port_key): {"device_id", "hostname", "port"}} from discovered links."""
    idx = {}
    for ln in links(db).get("links", []):
        idx[(ln["a"], port_key(ln["a_port"]))] = {"device_id": ln["b"], "hostname": ln["b_name"], "port": ln["b_port"]}
        idx[(ln["b"], port_key(ln["b_port"]))] = {"device_id": ln["a"], "hostname": ln["a_name"], "port": ln["a_port"]}
    return idx


def neighbors_by_device(db) -> dict:
    """{device_id: {port_key: {"name", "port"}}}: the same links, for looking up one device's ports."""
    out = {}
    for (did, key), n in neighbor_index(db).items():
        out.setdefault(did, {})[key] = {"name": n["hostname"], "port": n["port"]}
    return out


def net_summary(f: dict) -> dict:
    st, mp = f["stp"], f["mpls"]
    reg = st.get("region") or {}
    return {"stp": st["mode"], "stp_default": st["default"], "region": reg.get("name"), "revision": reg.get("revision"),
            "digest": reg.get("digest"), "mpls": mp["role"], "l2vpn": mp["l2vpn"], "vxlan": f["vxlan"],
            "root_prio": min([v for v in st["priority"].values()], default=None)}


PVST = ("pvst", "rapid-pvst")


def network_overview(db) -> dict:
    """What kinds of network NCM sees: STP modes, MST regions (and splits), MPLS roles, VXLAN."""
    modes, regions, mpls, vx = {}, {}, {"pe": [], "p": []}, []
    for d in db.query(Device).order_by(Device.hostname).all():
        st = device_state(db, d)
        if not st["has_backup"]:
            continue
        n = net_summary(st["net"])
        if n["stp"]:
            modes.setdefault(n["stp"], []).append(d.hostname)
        if n["stp"] == "mstp":
            regions.setdefault(n["region"] or "default (no name set)", {}).setdefault(n["digest"], []).append(d.hostname)
        if n["mpls"]:
            mpls[n["mpls"]].append(d.hostname)
        if n["vxlan"]:
            vx.append(d.hostname)
    regs = [{"name": k, "devices": sum(len(x) for x in v.values()), "consistent": len(v) == 1,
             "groups": [sorted(x) for x in v.values()]} for k, v in sorted(regions.items())]
    return {"stp": {k: sorted(v) for k, v in sorted(modes.items())}, "regions": regs, "mpls": mpls, "vxlan": vx}


def _states(db, ids=None):
    q = db.query(Device)
    if ids is not None:
        q = q.filter(Device.id.in_(list(ids)))
    return {d.id: (d, device_state(db, d)) for d in q.all()}


def link_kind(states: dict, ln: dict) -> str:
    """'l2' when both ends are switch ports, 'l3' when an end is routed (an MPLS / routed core link), else 'unknown'."""
    kinds = []
    for dev, port in ((ln["a"], ln["a_port"]), (ln["b"], ln["b_port"])):
        d, st = states.get(dev, (None, None))
        if not st:
            kinds.append("unknown"); continue
        p = next((x for x in st["ports"] if x["key"] == port_key(port)), None)
        if p is None:
            kinds.append("l3" if (st.get("net") or {}).get("mpls", {}).get("role") else "unknown")
        else:
            kinds.append("l3" if p["mode"] == "routed" else "l2")
    if "l3" in kinds:
        return "l3"
    return "l2" if kinds == ["l2", "l2"] else "unknown"


def inventory(db):
    nb = neighbor_index(db)
    out = []
    for d in db.query(Device).order_by(Device.hostname).all():
        st = device_state(db, d)
        out.append({
            "id": d.id, "hostname": d.hostname, "vendor": d.vendor, "model": d.model, "site": d.site, "enabled": d.enabled,
            "view": st["supported"], "provision": d.vendor in PROVISION, "has_backup": st["has_backup"],
            "backup_at": st["backup_at"], "vlans": {str(k): v for k, v in sorted(st["vlans"].items())},
            "net": net_summary(st["net"]),
            "ports": [{"name": p["name"], "mode": p["mode"], "access": p["access"], "allowed": ranges(p["allowed"]),
                       "native": p["native"], "desc": p["desc"], "shutdown": p["shutdown"],
                       "neighbor": nb.get((d.id, p["key"]))} for p in st["ports"]],
        })
    return out


def vlan_list(db):
    acc = {}
    for d in db.query(Device).all():
        st = device_state(db, d)
        for vid, name in st["vlans"].items():
            e = acc.setdefault(vid, {"id": vid, "names": set(), "devices": 0, "ports": 0})
            if name:
                e["names"].add(name)
            e["devices"] += 1
        for p in st["ports"]:
            if p["mode"] == "access" and p["access"] in acc:
                acc[p["access"]]["ports"] += 1
            elif p["mode"] == "trunk" and isinstance(p["allowed"], list):
                for v in p["allowed"]:
                    if v in acc:
                        acc[v]["ports"] += 1
    return [{**e, "names": sorted(e["names"])} for _, e in sorted(acc.items())]


# ───────────────────────── map ─────────────────────────

def vlan_map(db, vid: int):
    devs = db.query(Device).order_by(Device.hostname).all()
    nodes, by_dev, states = [], {}, {}
    for d in devs:
        st = device_state(db, d)
        ports = [{"name": p["name"], "how": carries(p, vid), "desc": p["desc"], "mode": p["mode"]} for p in st["ports"]]
        ports = [p for p in ports if p["how"]]
        by_dev[d.id] = {p_key: True for p_key in (port_key(p["name"]) for p in ports)}
        states[d.id] = (d, st)
        nodes.append({"id": d.id, "hostname": d.hostname, "vendor": d.vendor, "site": d.site, "view": st["supported"],
                      "net": net_summary(st["net"]),
                      "has_backup": st["has_backup"], "in_db": vid in st["vlans"], "name": st["vlans"].get(vid, ""),
                      "ports": ports, "all_trunks": [p["name"] for p in st["ports"] if p["mode"] == "trunk" and p["allowed"] == "all"]})
    edges = []
    for ln in links(db).get("links", []):
        a = by_dev.get(ln["a"], {}).get(port_key(ln["a_port"]), False)
        b = by_dev.get(ln["b"], {}).get(port_key(ln["b_port"]), False)
        kind = link_kind(states, ln)
        edges.append({**ln, "a_carries": a, "b_carries": b, "kind": kind,
                      "state": "routed" if kind == "l3" else ("carried" if a and b else ("gap" if a or b else "none"))})
    return {"vlan": vid, "nodes": nodes, "links": edges, "links_at": links(db).get("at")}


# ───────────────────────── discovery and path ─────────────────────────

def _norm_host(s):
    return (s or "").strip().lower().split(".")[0]


def discover(db, user=None):
    """Read LLDP/CDP neighbours from every enabled device NCM can parse (read-only)."""
    from app.services.network import run_show_commands
    devs = [d for d in db.query(Device).filter(Device.enabled.is_(True)).all() if d.vendor in DIALECT]
    by_name = {_norm_host(d.hostname): d for d in db.query(Device).all()}
    pairs, unmatched, errors, lldp_off = {}, 0, [], []
    for d in devs:
        cmds = LLDP_COMMANDS.get(DIALECT[d.vendor], [])
        if d.vendor not in ("cisco", "ruijie"):
            cmds = [c for c in cmds if "cdp" not in c]
        try:
            res = run_show_commands(d, cmds)
        except Exception as exc:
            errors.append({"device": d.hostname, "error": f"{type(exc).__name__}: {exc}"[:200]})
            continue
        outs = [r["output"] for r in res.get("results", []) if r.get("ok")]
        raw = [r.get("output") or r.get("error") or "" for r in res.get("results", [])]
        on, why = lldp_state(d.vendor, _read(_latest(db, d.id)), raw)
        if on is False:
            lldp_off.append({"id": d.id, "hostname": d.hostname, "vendor": d.vendor, "reason": why,
                             "commands": LLDP_ENABLE.get(d.vendor, [])})
        for n in parse_neighbors(d.vendor, outs):
            peer = by_name.get(_norm_host(n["remote_name"]))
            if not peer or peer.id == d.id:
                unmatched += 1
                continue
            if d.id < peer.id:
                a, a_port, b, b_port = d, n["local"], peer, n["remote_port"]
            else:
                a, a_port, b, b_port = peer, n["remote_port"], d, n["local"]
            key = (a.id, port_key(a_port), b.id, port_key(b_port))
            pairs.setdefault(key, {"a": a.id, "a_name": a.hostname, "a_port": a_port,
                                   "b": b.id, "b_name": b.hostname, "b_port": b_port})
    data = {"at": utcnow().isoformat(), "links": list(pairs.values()), "unmatched": unmatched, "errors": errors,
            "lldp_off": lldp_off}
    store.set_json(db, K_LINKS, data)
    return data


def _bfs(graph, root, target):
    prev, q = {root: None}, deque([root])
    while q:
        cur = q.popleft()
        if cur == target:
            break
        for nxt, ln in graph.get(cur, []):
            if nxt not in prev:
                prev[nxt] = (cur, ln)
                q.append(nxt)
    if target not in prev:
        return None
    path, cur = [], target
    while prev[cur] is not None:
        p, ln = prev[cur]
        path.append((p, cur, ln))
        cur = p
    return list(reversed(path))


def find_path(db, endpoint_ids: list[int]) -> dict:
    """Shortest L2 paths joining the endpoints. Where only a routed/MPLS core joins them,
    the L2 parts on each side are used and the crossing is reported as an MPLS gap (PE to PE)."""
    if len(endpoint_ids) < 2:
        raise VlanError("Pick at least two devices to connect")
    lks = links(db).get("links", [])
    states = _states(db)
    l2, full = {}, {}
    for ln in lks:
        k = link_kind(states, ln)
        ln = {**ln, "kind": k}
        for g in ([l2, full] if k != "l3" else [full]):
            g.setdefault(ln["a"], []).append((ln["b"], ln))
            g.setdefault(ln["b"], []).append((ln["a"], ln))
    name = {i: st[0].hostname for i, st in states.items()}
    root, used, devices, missing, gaps = endpoint_ids[0], [], {endpoint_ids[0]}, [], []
    for target in endpoint_ids[1:]:
        hops = _bfs(l2, root, target)
        if hops is None:
            hops = _bfs(full, root, target)
            if hops is None:
                missing.append(target)
                continue
        run = None
        for a, b, ln in hops:
            if ln["kind"] == "l3":
                run = run or a
                continue
            if run is not None:
                gaps.append({"from": run, "from_name": name.get(run), "to": a, "to_name": name.get(a)})
                run = None
            if ln not in used:
                used.append(ln)
            devices.update({a, b})
        if run is not None:
            gaps.append({"from": run, "from_name": name.get(run), "to": target, "to_name": name.get(target)})
        devices.add(target)
    return {"devices": sorted(devices), "links": used, "unreachable": missing, "mpls_gaps": gaps}


# ───────────────────────── plan, checks and commands ─────────────────────────

def _cmds(dialect, vid, name, create, tagged, untagged, old_access, jname, hybrid=frozenset()):
    """(commands, rollback) for one device. tagged/untagged are port names to change."""
    c, r = [], []
    if dialect == "ios":
        if create:
            c += [f"vlan {vid}"] + ([f" name {name}"] if name else []) + ["exit"]
        for p in tagged:
            c += [f"interface {p}", f" switchport trunk allowed vlan add {vid}", "exit"]
            r += [f"interface {p}", f" switchport trunk allowed vlan remove {vid}", "exit"]
        for p in untagged:
            c += [f"interface {p}", f" switchport access vlan {vid}", "exit"]
            o = old_access.get(p)
            r += [f"interface {p}", f" switchport access vlan {o}" if o and o != 1 else " no switchport access vlan", "exit"]
        if create:
            r += [f"no vlan {vid}"]
    elif dialect == "vrp":
        if create:
            c += [f"vlan {vid}"] + ([f"description {name}"] if name else []) + ["quit"]
        for p in tagged:
            if p in hybrid:
                c += [f"interface {p}", f"port hybrid tagged vlan {vid}", "quit"]
                r += [f"interface {p}", f"undo port hybrid vlan {vid}", "quit"]
            else:
                c += [f"interface {p}", f"port trunk allow-pass vlan {vid}", "quit"]
                r += [f"interface {p}", f"undo port trunk allow-pass vlan {vid}", "quit"]
        for p in [x for x in untagged if x in hybrid]:
            c += [f"interface {p}", f"port hybrid untagged vlan {vid}", "quit"]
            r += [f"interface {p}", f"undo port hybrid vlan {vid}", "quit"]
        for p in [x for x in untagged if x not in hybrid]:
            c += [f"interface {p}", f"port default vlan {vid}", "quit"]
            o = old_access.get(p)
            r += [f"interface {p}", f"port default vlan {o}" if o and o != 1 else "undo port default vlan", "quit"]
        if create:
            r += [f"undo vlan {vid}"]
    elif dialect == "comware":
        if create:
            c += [f"vlan {vid}"] + ([f"name {name}"] if name else []) + ["quit"]
        for p in tagged:
            if p in hybrid:
                c += [f"interface {p}", f"port hybrid vlan {vid} tagged", "quit"]
                r += [f"interface {p}", f"undo port hybrid vlan {vid}", "quit"]
            else:
                c += [f"interface {p}", f"port trunk permit vlan {vid}", "quit"]
                r += [f"interface {p}", f"undo port trunk permit vlan {vid}", "quit"]
        for p in [x for x in untagged if x in hybrid]:
            c += [f"interface {p}", f"port hybrid vlan {vid} untagged", "quit"]
            r += [f"interface {p}", f"undo port hybrid vlan {vid}", "quit"]
        for p in [x for x in untagged if x not in hybrid]:
            c += [f"interface {p}", f"port access vlan {vid}", "quit"]
            o = old_access.get(p)
            r += [f"interface {p}", f"port access vlan {o}" if o and o != 1 else "undo port access vlan", "quit"]
        if create:
            r += [f"undo vlan {vid}"]
    elif dialect == "junos":
        base = "unit 0 family ethernet-switching vlan members"
        if create:
            c += [f"set vlans {jname} vlan-id {vid}"]
        for p in tagged:
            c += [f"set interfaces {p} {base} {jname}"]
            r += [f"delete interfaces {p} {base} {jname}"]
        for p in untagged:
            c += [f"delete interfaces {p} {base}", f"set interfaces {p} {base} {jname}"]
            o = old_access.get(p)
            r += [f"delete interfaces {p} {base}"] + ([f"set interfaces {p} {base} {o}"] if o else [])
        if create:
            r += [f"delete vlans {jname}"]
    elif dialect == "aoscx":
        if create:
            c += [f"vlan {vid}"] + ([f"name {name}"] if name else []) + ["exit"]
        for p in tagged:
            c += [f"interface {p}", f"vlan trunk allowed {vid}", "exit"]
            r += [f"interface {p}", f"no vlan trunk allowed {vid}", "exit"]
        for p in untagged:
            c += [f"interface {p}", f"vlan access {vid}", "exit"]
            o = old_access.get(p) or 1
            r += [f"interface {p}", f"vlan access {o}", "exit"]
        if create:
            r += [f"no vlan {vid}"]
    elif dialect == "procurve":
        if create:
            c += [f'vlan {vid} name "{name or "VLAN" + str(vid)}"']
        if tagged:
            c += [f"vlan {vid} tagged {','.join(tagged)}"]
            r += [f"no vlan {vid} tagged {','.join(tagged)}"]
        for p in untagged:
            c += [f"vlan {vid} untagged {p}"]
            r += [f"vlan {old_access.get(p) or 1} untagged {p}"]
        if create:
            r += [f"no vlan {vid}"]
    return c, r


def _split_phases(dialect, cmds, untagged, hybrid):
    """Phase 1: create the VLAN and add it to trunks/hybrids (no user traffic yet).
    Phase 2: access ports, only after every device finished phase 1."""
    access = [p for p in untagged if p not in hybrid]
    if not access:
        return cmds, []
    p1, p2, cur, block = [], [], None, []

    def flush():
        (p2 if cur in access else p1).extend(block)

    if dialect == "junos":
        for c in cmds:
            (p2 if any(f"interfaces {p} " in c for p in access) else p1).append(c)
        return p1, p2
    if dialect == "procurve":
        for c in cmds:
            (p2 if any(c.endswith(f"untagged {p}") for p in access) else p1).append(c)
        return p1, p2
    for c in cmds:
        if c.startswith("interface "):
            flush()
            cur, block = c[len("interface "):], [c]
        elif cur is not None:
            block.append(c)
            if c.strip() in ("exit", "quit"):
                flush(); cur, block = None, []
        else:
            p1.append(c)
    flush()
    return p1, p2


def plan(db, data: dict) -> dict:
    """Validate a plan and build commands. data: {vlan, name, devices:[{id, tagged:[], untagged:[]}]}"""
    try:
        vid = int(data.get("vlan"))
    except (TypeError, ValueError):
        raise VlanError("VLAN ID must be a number")
    name = (data.get("name") or "").strip()
    checks, out, mst_seen = [], [], {}
    stp_root = data.get("stp_root")
    stp_seen = {}

    def chk(level, msg, device=None):
        checks.append({"level": level, "device": device, "msg": msg})

    if not 2 <= vid <= 4094:
        raise VlanError("VLAN ID must be between 2 and 4094 (VLAN 1 is the default VLAN and is never changed)")
    if name and not NAME_RE.match(name):
        raise VlanError("VLAN name: up to 32 letters, digits, dot, dash or underscore, no spaces")
    rows = data.get("devices") or []
    if not rows:
        raise VlanError("Pick at least one device")

    devs = {d.id: d for d in db.query(Device).filter(Device.id.in_([int(r["id"]) for r in rows])).all()}
    nb = neighbor_index(db)
    chosen = {}
    for r in rows:
        chosen[int(r["id"])] = {"t": {port_key(p) for p in r.get("tagged", [])}, "u": {port_key(p) for p in r.get("untagged", [])}}

    for r in rows:
        d = devs.get(int(r["id"]))
        if not d:
            raise VlanError(f"Device {r['id']} not found")
        host = d.hostname
        if d.vendor not in PROVISION:
            chk("error", "VLAN provisioning is not available for this vendor yet", host)
            continue
        if not d.enabled:
            chk("error", "Device is disabled in NCM", host)
        if 1002 <= vid <= 1005 and d.vendor in ("cisco", "cisco_nxos", "ruijie"):
            chk("error", "VLANs 1002-1005 are reserved on Cisco", host)
        st = device_state(db, d)
        if not st["has_backup"]:
            chk("error", "No successful backup yet: back the device up first so NCM can check its ports", host)
            continue
        ports = {p["key"]: p for p in st["ports"]}
        exists = vid in st["vlans"]
        cur_name = st["vlans"].get(vid, "")
        if exists and name and cur_name and cur_name != name:
            chk("warning", f"VLAN {vid} already exists here as '{cur_name}'; its name is left as it is", host)
        if 1 < vid and d.vendor == "juniper":
            jname = cur_name or name or f"VLAN{vid}"
        else:
            jname = ""
        tagged, untagged, old_access, hybrid = [], [], {}, set()
        stp = st.get("stp") or {}
        if stp.get("vtp") == "client" and not exists:
            chk("error", f"VTP client: VLAN {vid} must be created on the VTP server, not here", host)
        if stp.get("vtp") == "server" and not exists:
            chk("warning", f"VTP server: creating VLAN {vid} here also sends it to the VTP clients in the domain", host)
        if stp.get("mst"):
            mst_seen[host] = stp.get("mst_map", {}).get(vid, 0)
        nf = st.get("net") or netdetect.facts(d.vendor, "")
        stp_seen[d.id] = {"host": host, "vendor": d.vendor, "mode": nf["stp"]["mode"],
                          "prio": netdetect.stp_root_priority(nf, vid), "region": nf["stp"].get("region"),
                          "best": min(nf["stp"]["priority"].values(), default=None)}
        both = set(map(port_key, r.get("tagged", []))) & set(map(port_key, r.get("untagged", [])))
        for k in both:
            chk("error", f"{ports.get(k, {}).get('name', k)} is ticked as both tagged and untagged", host)
        for pn in r.get("tagged", []):
            p = ports.get(port_key(pn))
            if not p:
                chk("error", f"{pn}: port not found in the latest backup", host); continue
            if p["mode"] in ("routed",):
                if (st.get("net") or {}).get("mpls", {}).get("role"):
                    chk("error", f"{p['name']}: routed MPLS core link. A VLAN cannot be trunked across MPLS; it needs an L2VPN service (VPWS/VPLS/EVPN) on the PE routers, planned for a later NCM release", host)
                else:
                    chk("error", f"{p['name']}: routed port, cannot carry a VLAN", host)
                continue
            if p["mode"] not in ("trunk", "hybrid"):
                chk("error", f"{p['name']}: access port. NCM does not convert access ports to trunks; change the port mode first", host); continue
            if carries(p, vid):
                chk("info", f"{p['name']}: already carries VLAN {vid} (allowed {ranges(p['allowed'])}), nothing to change", host); continue
            if p["shutdown"]:
                chk("warning", f"{p['name']}: port is shut down; NCM will not enable it", host)
            tagged.append(p["name"])
            if p["mode"] == "hybrid":
                hybrid.add(p["name"])
            peer = nb.get((d.id, p["key"]))
            if peer:
                pc = chosen.get(peer["device_id"])
                if pc is None:
                    chk("warning", f"{p['name']} links to {peer['hostname']} {peer['port']}, which is not in this plan. The VLAN stops at that link unless the far end already carries it", host)
                elif port_key(peer["port"]) not in pc["t"]:
                    chk("warning", f"{p['name']} links to {peer['hostname']} {peer['port']}, but that end is not ticked as tagged", host)
        for pn in r.get("untagged", []):
            p = ports.get(port_key(pn))
            if not p:
                chk("error", f"{pn}: port not found in the latest backup", host); continue
            if p["mode"] == "trunk":
                chk("error", f"{p['name']}: trunk port. NCM does not change a trunk's native/untagged VLAN; pick an access port", host); continue
            if p["mode"] == "hybrid":
                if carries(p, vid):
                    chk("info", f"{p['name']}: hybrid port already carries VLAN {vid}", host); continue
                chk("warning", f"{p['name']}: hybrid port, VLAN {vid} is added as untagged. Its PVID (VLAN {p['native']}) is not changed", host)
                untagged.append(p["name"]); hybrid.add(p["name"]); continue
            if p["mode"] == "routed":
                chk("error", f"{p['name']}: routed port", host); continue
            if p["mode"] == "access" and p["access"] == vid:
                chk("info", f"{p['name']}: already an access port in VLAN {vid}", host); continue
            if p["mode"] == "access" and p["access"] not in (None, 1):
                chk("warning", f"{p['name']}: moves from VLAN {p['access']} to VLAN {vid}" + (f" ({p['desc']})" if p["desc"] else ""), host)
            if p["shutdown"]:
                chk("warning", f"{p['name']}: port is shut down; NCM will not enable it", host)
            if nb.get((d.id, p["key"])):
                peer = nb[(d.id, p["key"])]
                chk("warning", f"{p['name']}: a network device ({peer['hostname']}) is connected here; an access port to a switch is unusual", host)
            untagged.append(p["name"])
            old = p["access"]
            if d.vendor == "juniper" and old:
                old = st["vlans"].get(old) or old
            old_access[p["name"]] = old
        dialect = DIALECT[d.vendor]
        cmds, rb = _cmds(dialect, vid, name, not exists, tagged, untagged, old_access, jname, frozenset(hybrid))
        if stp_root and int(stp_root) == d.id:
            rc = netdetect.root_command(d.vendor, vid, _root_prio(stp_seen[d.id]))
            if not rc or stp_seen[d.id]["mode"] not in PVST:
                chk("error", "STP root: NCM can set a per-VLAN root only on Cisco/Arista/Ruijie/Dell switches running PVST or Rapid-PVST", host)
            elif stp_seen[d.id]["prio"] is None:
                cmds = cmds + rc
                rb = ["no " + rc[0].rsplit(" ", 1)[0]] + rb
        phase1, phase2 = _split_phases(dialect, cmds, untagged, hybrid)
        if not cmds:
            chk("info", "Nothing to change on this device", host)
        out.append({"id": d.id, "hostname": host, "vendor": d.vendor, "creates_vlan": not exists,
                    "tagged": tagged, "untagged": untagged, "commands": cmds, "rollback": rb,
                    "phase1": phase1, "phase2": phase2,
                    "backup_id": st["backup_id"], "backup_at": st["backup_at"]})
    _stp_checks(chk, vid, stp_seen, stp_root, devs)
    if len(set(mst_seen.values())) > 1:
        chk("warning", "MST: VLAN %d maps to different instances on these devices (%s). Fix the MST region first, or traffic may block during reconvergence"
            % (vid, ", ".join(f"{h}: MSTI {i}" for h, i in mst_seen.items())))
    errors = sum(1 for c in checks if c["level"] == "error")
    return {"vlan": vid, "name": name, "checks": checks, "devices": out, "ok": errors == 0,
            "changes": sum(1 for d in out if d["commands"]), "stp": _stp_summary(vid, stp_seen, stp_root)}


def _root_prio(s):
    """Priority for a new VLAN's root: the device's best configured priority, else 4096."""
    return s["best"] if s.get("best") and s["best"] <= 24576 else 4096


def _stp_suggest(stp_seen):
    pv = [(s["best"], i) for i, s in stp_seen.items() if s["mode"] in PVST and s["best"] is not None]
    return min(pv)[1] if pv else None


def _stp_summary(vid, stp_seen, stp_root):
    modes = sorted({s["mode"] or "unknown" for s in stp_seen.values()})
    roots = [s["host"] for s in stp_seen.values() if s["prio"] is not None and s["mode"] in PVST]
    sug = _stp_suggest(stp_seen)
    return {"modes": modes, "configured_roots": roots, "suggested_root": sug,
            "suggested_root_name": stp_seen[sug]["host"] if sug else None, "chosen_root": stp_root}


def _stp_checks(chk, vid, stp_seen, stp_root, devs):
    if stp_root and int(stp_root) not in stp_seen:
        chk("error", "The STP root you chose is not one of the devices in this plan")
    pv = {i: s for i, s in stp_seen.items() if s["mode"] in PVST}
    ms = {i: s for i, s in stp_seen.items() if s["mode"] in ("mstp", "rstp", "stp")}
    if pv and not stp_root and not any(s["prio"] is not None for s in pv.values()):
        sug = _stp_suggest(stp_seen)
        chk("warning", f"Spanning tree (PVST): VLAN {vid} gets its own spanning tree and no device here is set as its root, "
                       f"so the root is elected by the lowest MAC address and traffic may take an unplanned path."
                       + (f" Choose an STP root: NCM suggests {stp_seen[sug]['host']}, the root for other VLANs." if sug else " Choose an STP root."))
    elif pv:
        r = [s["host"] for s in pv.values() if s["prio"] is not None]
        if r:
            chk("info", f"Spanning tree (PVST): VLAN {vid} root priority is already set on {', '.join(r)}")
    if pv and ms:
        chk("warning", "Mixed spanning tree: PVST/Rapid-PVST devices (" + ", ".join(s["host"] for s in pv.values())
            + ") meet MSTP/RSTP devices (" + ", ".join(s["host"] for s in ms.values())
            + "). PVST and MST interoperate through the CIST only; keep the root for this VLAN inside the MST region or the PVST side consistently")
    groups = {}
    for s in ms.values():
        if s["mode"] == "mstp" and s["region"]:
            groups.setdefault(s["region"]["name"] or "default (no name set)", {}).setdefault(s["region"]["digest"], []).append(s["host"])
    for name, by in groups.items():
        if len(by) > 1:
            chk("warning", f"MST region '{name}' is not the same on all devices (name, revision or VLAN mapping differ): "
                + "; ".join(", ".join(h) for h in by.values()) + ". These switches form separate regions; fix the region before relying on it")
        else:
            inst = next(iter(ms.values()))["region"]["map"].get(vid, 0) if ms else 0
            chk("info", f"MSTP region '{name}': VLAN {vid} runs in instance {inst} on every device; no region change is needed")
    for s in stp_seen.values():
        if s["mode"] == "none":
            chk("warning", f"Spanning tree is off on {s['host']}: make sure this VLAN cannot form a loop", s["host"])


# ───────────────────────── push and rollback ─────────────────────────

def _send(device, commands: list[str]) -> str:
    """Push commands in config mode and save. Returns the session output."""
    from netmiko import ConnectHandler
    from app.services.network import netmiko_params
    conn = ConnectHandler(**netmiko_params(device))
    try:
        if device.vendor in ("cisco", "cisco_nxos", "arista", "ruijie", "hp_procurve"):
            try:
                if not conn.check_enable_mode():
                    conn.enable()
            except Exception:
                pass
        out = conn.send_config_set(commands, read_timeout=90, cmd_verify=False)
        if device.vendor == "juniper":
            out += conn.commit(comment="NCM VLAN change")
            conn.exit_config_mode()
        else:
            try:
                out += "\n" + conn.save_config()
            except NotImplementedError:
                out += "\n" + conn.send_command_timing("write memory", read_timeout=60)
        return out
    finally:
        try:
            conn.disconnect()
        except Exception:
            pass


_ERR = re.compile(r"% ?Invalid|% ?Incomplete|% ?Ambiguous|Error:|error:|Unrecognized command|syntax error|"
                  r"Wrong parameter|not exist|Invalid input|failed", re.I)


MAX_PARALLEL = 8


def _work(device_id: int, cmds: list[str], backup_before: bool, backup_after: bool) -> dict:
    """One device, one SSH session: optional backup, push + save, optional backup. Own DB session (runs in a thread)."""
    from app.core.database import SessionLocal
    from app.services.ai_review import mask_secrets
    from app.services.backup import run_backup
    db = SessionLocal()
    r = {"at": utcnow().isoformat()}
    try:
        device = db.get(Device, device_id)
        if backup_before:
            pre = run_backup(device, db)
            if not pre.get("success"):
                return {**r, "status": "failed", "error": "Backup before the change failed, so nothing was pushed: " + str(pre.get("error"))[:200]}
            r["backup_before"] = pre.get("backup_id")
        out = _send(device, cmds)
        r["output"] = mask_secrets(out)[-6000:]
        answer = out
        for c in cmds:                              # a VLAN or port name such as "failed-link" is not an error
            answer = answer.replace(c, "")
        if _ERR.search(answer):
            return {**r, "status": "failed", "error": "The device rejected a command; see the output"}
        if backup_after:
            post = run_backup(device, db)
            r["backup_after"] = post.get("backup_id")
        return {**r, "status": "ok"}
    except Exception as exc:
        return {**r, "status": "failed", "error": f"{type(exc).__name__}: {exc}"[:400]}
    finally:
        db.close()


def _parallel(jobs):
    """jobs: [(key, fn, args)] -> {key: result}, at most MAX_PARALLEL SSH sessions at once."""
    from concurrent.futures import ThreadPoolExecutor
    out = {}
    with ThreadPoolExecutor(max_workers=MAX_PARALLEL) as ex:
        futs = {ex.submit(fn, *args): key for key, fn, args in jobs}
        for f, key in futs.items():
            out[key] = f.result()
    return out


def _require_super_admin(user):
    if getattr(user, "role", None) != "super_admin":
        raise PermissionError("Only a Super Admin can change device configuration")


def run_job(db, job, user, rollback=False) -> dict:
    """Push (two phases, devices in parallel) or roll back a previewed job."""
    _require_super_admin(user)
    from app.services.audit import record_audit
    data = json.loads(job.preview)
    results = json.loads(job.results or "{}")
    devs = {str(d["id"]): d for d in data["devices"]}

    def log(dv, cmds, res, action):
        record_audit(db, user, action, "device", dv["id"], status="SUCCESS" if res["status"] == "ok" else "FAILED",
                     details=f"VLAN {data['vlan']}: " + "; ".join(cmds)[:900])

    if rollback:
        todo = [(k, _work, (dv["id"], dv["rollback"], False, True)) for k, dv in devs.items()
                if dv["rollback"] and (results.get(k) or {}).get("status") in ("ok", "verify_failed", "phase1")]
        for k, res in _parallel(todo).items():
            results[k] = {**results.get(k, {}), "rollback": res}
            log(devs[k], devs[k]["rollback"], res, "VLAN_ROLLBACK")
        job.status, job.rolled_back_at = "rolled_back", utcnow()
        job.results = json.dumps(results)
        db.commit()
        return results

    # phase 1: VLAN database + trunks/hybrids everywhere (backup first); no user traffic yet
    p1 = [(k, _work, (dv["id"], dv.get("phase1", dv["commands"]), True, not dv.get("phase2"))) for k, dv in devs.items() if dv["commands"]]
    for k, dv in devs.items():
        if not dv["commands"]:
            results[k] = {"status": "skipped", "note": "nothing to change"}
    for k, res in _parallel(p1).items():
        results[k] = {**res, "status": "ok" if res["status"] == "ok" and not devs[k].get("phase2") else ("phase1" if res["status"] == "ok" else "failed")}
        log(devs[k], devs[k].get("phase1", []), res, "VLAN_PUSH")
    job.results = json.dumps(results)
    db.commit()
    failed = [k for k, r in results.items() if r.get("status") == "failed"]

    # phase 2: access ports, only when the whole path is ready
    if not failed:
        p2 = [(k, _work, (dv["id"], dv["phase2"], False, True)) for k, dv in devs.items() if dv.get("phase2")]
        for k, res in _parallel(p2).items():
            results[k] = {**results[k], **{x: y for x, y in res.items() if x != "at"}, "status": res["status"]}
            log(devs[k], devs[k]["phase2"], res, "VLAN_PUSH")
    else:
        for k, dv in devs.items():
            if dv.get("phase2") and results.get(k, {}).get("status") == "phase1":
                results[k]["note"] = "Access ports were not changed because another device failed in phase 1"

    # verify against the fresh backups
    for k, dv in devs.items():
        r = results.get(k, {})
        if r.get("status") != "ok":
            continue
        st = device_state(db, db.get(Device, dv["id"]))
        ports = {p["key"]: p for p in st["ports"]}
        bad = [p for p in dv["tagged"] + dv["untagged"] if not carries(ports.get(port_key(p), {}), data["vlan"])]
        if bad:
            r["status"], r["error"] = "verify_failed", "After the change these ports do not carry the VLAN: " + ", ".join(bad)
    sts = [v.get("status") for v in results.values()]
    job.status = "failed" if ("failed" in sts or "phase1" in sts) else ("verify_failed" if "verify_failed" in sts else "done")
    job.pushed_at = utcnow()
    job.results = json.dumps(results)
    db.commit()
    return results


# ───────────────────────── turn LLDP on ─────────────────────────

def lldp_enable(db, user, device_ids: list[int]) -> dict:
    """Push the global LLDP command to these devices (backup before/after, in parallel)."""
    _require_super_admin(user)
    from app.services.audit import record_audit
    devs = [d for d in db.query(Device).filter(Device.id.in_(device_ids)).all() if d.enabled and d.vendor in LLDP_ENABLE]
    jobs = [(str(d.id), _work, (d.id, LLDP_ENABLE[d.vendor], True, True)) for d in devs]
    res = _parallel(jobs)
    out = []
    for d in devs:
        r = res.get(str(d.id), {})
        record_audit(db, user, "LLDP_ENABLE", "device", d.id, status="SUCCESS" if r.get("status") == "ok" else "FAILED",
                     details="; ".join(LLDP_ENABLE[d.vendor]))
        out.append({"id": d.id, "hostname": d.hostname, "status": r.get("status"), "error": r.get("error"),
                    "backup_before": r.get("backup_before"), "backup_after": r.get("backup_after")})
    # forget the "off" marks for the devices that are on now
    data = links(db)
    done = {o["id"] for o in out if o["status"] == "ok"}
    data["lldp_off"] = [x for x in data.get("lldp_off", []) if x["id"] not in done]
    store.set_json(db, K_LINKS, data)
    return {"results": out, "ok": len(done), "failed": len(out) - len(done)}


def rediscover_later(seconds: int = 40):
    """LLDP needs one or two hello intervals before neighbours show: discover again in the background."""
    import threading
    import time

    def job():
        time.sleep(seconds)
        from app.core.database import SessionLocal
        s = SessionLocal()
        try:
            discover(s)
        except Exception:
            logger.exception("Background LLDP rediscovery failed")
        finally:
            s.close()
    threading.Thread(target=job, name="ncm-rediscover", daemon=True).start()
