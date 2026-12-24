# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

"""Copy, move or swap the configuration of two ports on one device.

Typical uses: a port went bad and its cable moves to the next port (move), a
customer gets the same settings on another port (copy), two cables are swapped
in the rack (swap).

Like the VLAN engine it works from the latest backup:
  1. read both ports' configuration from the backup and check the plan,
  2. show the before/after of each port, the exact commands and the rollback,
  3. back the device up, check the ports still look like the preview, push in
     steps (stop at the first rejected command), save, back up again and verify,
  4. keep the rollback ready (it puts back both ports as they were).

Only Super Admins, and only when configuration changes are turned on.
"""
from __future__ import annotations

import json
import re

from app.core.timeutil import utcnow
from app.models.backup import Backup
from app.models.device import Device
from app.services.vlanparse import DIALECT, _blocks, parse_config, port_key

# How a port is put back to its default configuration, per vendor
CLEAR = {
    "cisco": "default", "cisco_nxos": "default", "arista": "default",   # default interface X
    "ruijie": "negate", "dell_os10": "negate", "aruba_cx": "negate",    # 'no' each line, last first
    "huawei": "vrp",          # clear configuration interface X  (confirm Y)
    "h3c": "comware",         # interface X / default  (confirm Y)
    "juniper": "junos",       # delete interfaces X
    "hp_procurve": "procurve",
}
SUPPORTED = set(CLEAR)
LAG = re.compile(r"^(port-channel|po\d|eth-trunk|bridge-aggregation|bagg|ae\d|lag\s?\d|trk\d)", re.I)
IP_LINE = re.compile(r"^(ip(v6)? address|unit \d+ family inet6? address|ip-address)\b", re.I)
SKIP_LINES = {"exit", "quit", "!", "#", "end"}


class PortError(ValueError):
    pass


def _sp(dialect):
    """(shutdown line, 'no shutdown' line) inside the interface."""
    return {"vrp": ("shutdown", "undo shutdown"), "comware": ("shutdown", "undo shutdown"),
            "junos": ("disable", None), "procurve": ("disable", "enable")}.get(dialect, ("shutdown", "no shutdown"))


def _is_admin(dialect, line):
    s, n = _sp(dialect)
    return line.strip().lower() in {s, n or "", "no shutdown", "undo shutdown", "enable"} - {""}


# ───────────────────────── reading ports from a backup ─────────────────────────

def _procurve_members(text):
    """port -> {"u": vid | None, "t": [vids]} from the VLAN blocks."""
    def expand(spec):
        out = []
        for part in spec.replace(" ", "").split(","):
            m = re.match(r"^([A-Za-z]*)(\d+)-([A-Za-z]*)(\d+)$", part)
            if m and m.group(1) == m.group(3):
                out += [m.group(1) + str(i) for i in range(int(m.group(2)), int(m.group(4)) + 1)]
            elif part:
                out.append(part)
        return out
    mem = {}
    for head, body in _blocks(text, re.compile(r"^vlan\s+\d+", re.I)):
        vid = int(head.split()[1])
        for b in body:
            bl = b.lower()
            if bl.startswith("untagged "):
                for n in expand(b.split(None, 1)[1]):
                    mem.setdefault(n.lower(), {"u": None, "t": []})["u"] = vid
            elif bl.startswith("tagged "):
                for n in expand(b.split(None, 1)[1]):
                    mem.setdefault(n.lower(), {"u": None, "t": []})["t"].append(vid)
    return mem


def port_blocks(vendor: str, text: str) -> dict:
    """port_key -> {"name", "lines"} for every interface in the configuration.
    lines are the body lines as written in the backup (Junos: the part after 'set interfaces <name> ')."""
    d = DIALECT.get((vendor or "").lower())
    out = {}
    if not text or d is None:
        return out
    if d == "junos":
        for raw in text.splitlines():
            m = re.match(r"^set interfaces (\S+) (.+)$", raw.strip())
            if m and m.group(1) != "interface-range":
                out.setdefault(port_key(m.group(1)), {"name": m.group(1), "lines": []})["lines"].append(m.group(2))
        return out
    for head, body in _blocks(text, re.compile(r"^interface\s+", re.I)):
        name = head.split(None, 1)[1].strip() if len(head.split()) > 1 else ""
        if not name:
            continue
        out[port_key(name)] = {"name": name, "lines": [b for b in body if b.strip().lower() not in SKIP_LINES]}
    if d == "procurve":
        for n, m in _procurve_members(text).items():
            b = out.setdefault(port_key(n), {"name": n, "lines": []})
            b["vlans"] = m
    return out


def _latest(db, device_id):
    return (db.query(Backup).filter(Backup.device_id == device_id, Backup.status == "SUCCESS")
            .order_by(Backup.id.desc()).first())


def _text(db, device):
    from app.services.vlanops import _read
    b = _latest(db, device.id)
    return b, (_read(b) if b else None)


def ports(db, device) -> dict:
    """Ports of a device with their configuration, for the picker."""
    from app.services.ai_review import mask_secrets
    from app.services.vlanops import neighbors_by_device
    b, text = _text(db, device)
    vendor = (device.vendor or "").lower()
    if vendor not in SUPPORTED:
        return {"supported": False, "ports": [], "backup_at": None}
    blocks = port_blocks(vendor, text or "")
    parsed = {p["key"]: p for p in parse_config(vendor, text or "").get("ports", [])}
    nb = neighbors_by_device(db).get(device.id, {}) if text else {}
    out = []
    for key, p in parsed.items():
        if LAG.match(p["name"]):
            continue
        blk = blocks.get(key, {"lines": []})
        n = nb.get(key)
        out.append({"name": p["name"], "key": key, "mode": p["mode"], "access": p["access"], "native": p["native"],
                    "allowed": p["allowed"], "desc": p["desc"], "shutdown": p["shutdown"],
                    "lines": mask_secrets("\n".join(blk["lines"])).splitlines() if blk["lines"] else [],
                    "vlans": blk.get("vlans"), "neighbor": f"{n['name']} {n.get('port', '')}".strip() if n else None})
    return {"supported": True, "dialect": DIALECT[vendor], "ports": out, "has_backup": text is not None,
            "backup_at": b.created_at.isoformat() if b and b.created_at else None}


# ───────────────────────── commands ─────────────────────────

def _negate(dialect, line):
    l = line.strip()
    if dialect == "ios" and l.lower().startswith("switchport trunk allowed vlan add"):
        return None
    if l.lower().startswith("switchport trunk allowed vlan"):
        return "no switchport trunk allowed vlan"
    return l[3:] if l.lower().startswith("no ") else "no " + l


def _clear(vendor, dialect, name, blk):
    """Commands that put the port back to its default configuration. ('confirm', cmd) asks Y/N."""
    how = CLEAR[vendor]
    lines = (blk or {}).get("lines", [])
    if how == "default":
        return [f"default interface {name}"]
    if how == "vrp":
        return [("confirm", f"clear configuration interface {name}")]
    if how == "comware":
        return [f"interface {name}", ("confirm", "default"), "quit"]
    if how == "junos":
        return [f"delete interfaces {name}"] if lines else []
    if how == "procurve":
        c = []
        v = (blk or {}).get("vlans") or {}
        for t in v.get("t", []):
            c.append(f"no vlan {t} tagged {name}")
        if v.get("u") and v["u"] != 1:
            c.append(f"vlan 1 untagged {name}")
        neg = [x for x in (_negate(dialect, l) for l in reversed(lines) if not _is_admin(dialect, l)) if x]
        return c + ([f"interface {name}"] + neg + ["exit"] if neg else [])
    neg = [x for x in (_negate(dialect, l) for l in reversed(lines) if not _is_admin(dialect, l)) if x]
    return [f"interface {name}"] + neg + ["exit"] if neg else []


def _set(vendor, dialect, name, blk, shut: bool):
    """Commands that give port <name> the configuration in blk, and the admin state shut."""
    lines = [l for l in (blk or {}).get("lines", []) if not _is_admin(dialect, l)]
    s_on, s_off = _sp(dialect)
    if dialect == "junos":
        return [f"set interfaces {name} {l}" for l in lines] + ([f"set interfaces {name} disable"] if shut else [])
    c = []
    if dialect == "procurve":
        v = (blk or {}).get("vlans") or {}
        if v.get("u"):
            c.append(f"vlan {v['u']} untagged {name}")
        c += [f"vlan {t} tagged {name}" for t in v.get("t", [])]
    end = "quit" if dialect in ("vrp", "comware") else "exit"
    return c + [f"interface {name}"] + lines + [s_on if shut else s_off] + [end]


def _shut(dialect):
    return re.compile(r"^(shutdown|disable)$", re.I)


def _is_shut(dialect, blk):
    return any(_shut(dialect).match(l.strip()) for l in (blk or {}).get("lines", []))


def _norm(dialect, blk):
    return [l.strip() for l in (blk or {}).get("lines", []) if not _is_admin(dialect, l)], (blk or {}).get("vlans")


# ───────────────────────── plan ─────────────────────────

OPS = ("copy", "move", "swap")
SOURCE_AFTER = ("keep", "shutdown", "clear", "clear_shutdown")


def plan(db, device_id: int, op: str, source: str, target: str, source_after: str = "keep",
         target_admin: str = "source") -> dict:
    from app.services.ai_review import mask_secrets
    from app.services.vlanops import neighbors_by_device
    device = db.get(Device, device_id)
    if not device:
        raise PortError("Device not found")
    vendor = (device.vendor or "").lower()
    if vendor not in SUPPORTED:
        raise PortError(f"Port copy / move / swap is not available for this vendor ({device.vendor}) yet")
    if op not in OPS:
        raise PortError("Choose copy, move or swap")
    if op == "copy" and source_after not in ("keep", "shutdown"):
        source_after = "keep"
    if op == "move" and source_after not in ("clear", "clear_shutdown"):
        source_after = "clear"
    if target_admin not in ("source", "keep"):
        target_admin = "source"
    dialect = DIALECT[vendor]
    b, text = _text(db, device)
    if not text:
        raise PortError("NCM has no backup of this device to read the ports from. Back it up first.")
    blocks = port_blocks(vendor, text)
    known = {p["key"]: p for p in parse_config(vendor, text).get("ports", [])}
    sk, tk = port_key(source), port_key(target)
    checks = []

    def chk(level, msg):
        checks.append({"level": level, "msg": msg})

    if not source.strip() or not target.strip():
        raise PortError("Choose both ports")
    if sk == tk:
        raise PortError("Choose two different ports")
    for n in (source, target):
        if LAG.match(n.strip()):
            chk("error", f"{n} is an aggregate interface. Copy, move and swap are for physical ports.")
        if not re.match(r"^\w[\w\-/:. ]{0,60}$", n.strip()):
            chk("error", f"{n} is not a valid port name")
    src = blocks.get(sk)
    tgt = blocks.get(tk)
    sname = (src or {}).get("name") or (known.get(sk) or {}).get("name") or source.strip()
    tname = (tgt or {}).get("name") or (known.get(tk) or {}).get("name") or target.strip()
    if sk not in known and not src:
        chk("error", f"{source} is not in the latest backup of {device.hostname}")
    if tk not in known and not tgt:
        if dialect == "junos":
            chk("warn", f"{target} has no configuration in the backup (Junos lists configured interfaces only). Check the name.")
        else:
            chk("error", f"{target} is not in the latest backup of {device.hostname}")
    sv = (src or {}).get("vlans") or {}
    if (sk in known or src) and not _norm(dialect, src)[0] and not sv.get("t") and not sv.get("u"):
        chk("warn" if op == "swap" else "error", f"{sname} has no configuration to {op}")
    pre_s, pre_t = re.match(r"^[A-Za-z\-]+", sname), re.match(r"^[A-Za-z\-]+", tname)
    if pre_s and pre_t and pre_s.group(0).lower() != pre_t.group(0).lower():
        chk("warn", f"{sname} and {tname} are different port types. Speed, duplex or media lines may not apply to the other port.")
    if op in ("copy",) and any(IP_LINE.match(l.strip()) for l in (src or {}).get("lines", [])):
        chk("error", f"{sname} has an IP address, and the same address cannot be on two ports. Use Move instead.")
    nb = neighbors_by_device(db).get(device.id, {})
    if op != "swap" and nb.get(tk):
        chk("warn", f"{tname} is connected to {nb[tk]['name']} ({nb[tk].get('port', '')}) right now. Its configuration will be replaced.")
    if op != "swap" and tgt and _norm(dialect, tgt)[0]:
        chk("warn", f"{tname} has its own configuration now ({len(_norm(dialect, tgt)[0])} lines). It will be replaced.")
    if op == "move" and nb.get(sk):
        chk("info", f"{sname} is connected to {nb[sk]['name']} now. Move the cable to {tname} after the change.")
    if CLEAR[vendor] in ("negate", "procurve"):
        chk("info", f"{device.vendor} has no single 'default interface' command here; NCM removes each line of the old configuration.")

    s_shut, t_shut = _is_shut(dialect, src), _is_shut(dialect, tgt)
    new_t_shut = s_shut if target_admin == "source" else t_shut
    if op == "swap":
        new_s_shut = t_shut if target_admin == "source" else s_shut
        steps = [_clear(vendor, dialect, sname, src), _clear(vendor, dialect, tname, tgt),
                 _set(vendor, dialect, sname, tgt, new_s_shut), _set(vendor, dialect, tname, src, new_t_shut)]
        after = {sname: tgt, tname: src}
        after_shut = {sname: new_s_shut, tname: new_t_shut}
    else:
        steps = [_clear(vendor, dialect, tname, tgt), _set(vendor, dialect, tname, src, new_t_shut)]
        after = {tname: src}
        after_shut = {tname: new_t_shut}
        if source_after in ("clear", "clear_shutdown"):
            steps.append(_clear(vendor, dialect, sname, src))
            end = "quit" if dialect in ("vrp", "comware") else "exit"
            on, off = _sp(dialect)
            steps.append([f"set interfaces {sname} disable"] if dialect == "junos" and source_after == "clear_shutdown" else
                         [] if dialect == "junos" else [f"interface {sname}", on if source_after == "clear_shutdown" else off, end])
            after[sname] = {"lines": [], "vlans": None}
            after_shut[sname] = source_after == "clear_shutdown"
        elif source_after == "shutdown":
            steps.append(_set(vendor, dialect, sname, src, True))
            after_shut[sname] = True
    steps = [s for s in steps if s]
    # rollback: both ports back as they were
    rb = [_clear(vendor, dialect, sname, after.get(sname, src)) if sname in after else [],
          _clear(vendor, dialect, tname, after.get(tname)),
          _set(vendor, dialect, sname, src, s_shut), _set(vendor, dialect, tname, tgt, t_shut)]
    if sname not in after_shut:              # a copy that left the source alone: so does its rollback
        rb[2] = []
    rb = [s for s in rb if s]

    def show(cmd):
        return ("[confirm Y] " + cmd[1]) if isinstance(cmd, tuple) else cmd

    def view(blk, shut):
        lines = list(_norm(dialect, blk)[0])
        v = (blk or {}).get("vlans") or {}
        if v.get("u"):
            lines.insert(0, f"(vlan {v['u']} untagged)")
        if v.get("t"):
            lines.insert(0, f"(vlan {','.join(map(str, v['t']))} tagged)")
        if shut:
            lines.append(_sp(dialect)[0])
        return mask_secrets("\n".join(lines)).splitlines()

    ports_view = []
    for nm, blk, shut in ((sname, src, s_shut), (tname, tgt, t_shut)):
        a_blk = after.get(nm, blk)
        a_shut = after_shut.get(nm, shut)
        ports_view.append({"name": nm, "before": view(blk, shut), "after": view(a_blk, a_shut),
                           "changed": nm in after_shut})
    flat = [show(c) for s in steps for c in s]
    return {
        "ok": not any(c["level"] == "error" for c in checks),
        "device": {"id": device.id, "hostname": device.hostname, "vendor": vendor, "dialect": dialect},
        "op": op, "source": sname, "target": tname, "source_after": source_after, "target_admin": target_admin,
        "checks": checks, "ports": ports_view,
        "commands": mask_secrets("\n".join(flat)).splitlines(),
        "rollback": mask_secrets("\n".join(show(c) for s in rb for c in s)).splitlines(),
        "backup_id": b.id if b else None,
        # raw, for the push (never sent to the browser)
        "_steps": [[list(c) if isinstance(c, tuple) else c for c in s] for s in steps],
        "_rollback": [[list(c) if isinstance(c, tuple) else c for c in s] for s in rb],
        "_expect_before": {sk: _norm(dialect, src), tk: _norm(dialect, tgt)},
        "_expect_after": {port_key(n): _norm(dialect, blk) for n, blk in after.items()},
    }


def public(p: dict) -> dict:
    return {k: v for k, v in p.items() if not k.startswith("_")}


# ───────────────────────── push ─────────────────────────

_CONFIRM = re.compile(r"\[Y/N\]|continue\?|\(y/n\)", re.I)


def _push(device, steps) -> tuple[str, str | None]:
    """Push the steps in one SSH session; stop at the first rejected command. Save only when all worked."""
    from netmiko import ConnectHandler
    from app.services.network import netmiko_params
    from app.services.vlanops import _ERR
    conn = ConnectHandler(**netmiko_params(device))
    out, err = "", None
    try:
        if device.vendor in ("cisco", "cisco_nxos", "arista", "ruijie", "hp_procurve", "dell_os10"):
            try:
                if not conn.check_enable_mode():
                    conn.enable()
            except Exception:
                pass
        conn.config_mode()
        for i, step in enumerate(steps, 1):
            for c in step:
                if isinstance(c, list):            # ["confirm", cmd]
                    o = conn.send_command_timing(c[1], strip_prompt=False, strip_command=False, read_timeout=60)
                    if _CONFIRM.search(o):
                        o += conn.send_command_timing("Y", strip_prompt=False, strip_command=False, read_timeout=60)
                else:
                    o = conn.send_config_set([c], read_timeout=90, cmd_verify=False, exit_config_mode=False, enter_config_mode=False)
                out += o if o.endswith("\n") else o + "\n"
                # not the echoed command: a description such as "failed-link" is not an error
                if _ERR.search(o.replace(c if isinstance(c, str) else c[1], "")):
                    err = f"The device rejected a command in step {i}: {c if isinstance(c, str) else c[1]}"
                    break
            if err:
                break
        if device.vendor == "juniper":
            if err:
                out += conn.send_config_set(["rollback 0"], cmd_verify=False, exit_config_mode=False, enter_config_mode=False)
                conn.exit_config_mode()
            else:
                out += conn.commit(comment="NCM port change")
                conn.exit_config_mode()
        else:
            conn.exit_config_mode()
            if not err:
                try:
                    out += "\n" + conn.save_config()
                except NotImplementedError:
                    out += "\n" + conn.send_command_timing("write memory", read_timeout=60)
        return out, err
    finally:
        try:
            conn.disconnect()
        except Exception:
            pass


def _ports_now(db, device, backup_id):
    from app.services.vlanops import _read
    b = db.get(Backup, backup_id) if backup_id else None
    return port_blocks(device.vendor, _read(b) or "") if b else None


def was_pushed(job) -> bool:
    """Did the push reach the device? If not there is nothing to roll back."""
    r = json.loads(job.results or "{}").get("push")
    if not r:
        return job.status == "running"
    return bool(r.get("pushed", "output" in r or r.get("status") != "failed"))


def run(db, job, user, rollback=False, was: str | None = None) -> dict:
    """Push (or roll back) a previewed port job. Backup before, check, push, save, backup after, verify."""
    from app.services.ai_review import mask_secrets
    from app.services.audit import record_audit
    from app.services.backup import run_backup
    from app.services.vlanops import _require_super_admin
    _require_super_admin(user)
    p = json.loads(job.preview)
    was = was or job.status
    device = db.get(Device, job.device_id)
    if device is None or (device.vendor or "").lower() != p["device"]["vendor"]:
        raise PortError("The device of this plan was deleted or changed vendor")
    dialect = p["device"]["dialect"]
    res = {"at": utcnow().isoformat()}
    pre = run_backup(device, db)
    if not pre.get("success"):
        res.update(status="failed", error="Backup before the change failed, so nothing was pushed: " + str(pre.get("error"))[:200])
    else:
        res["backup_before"] = pre.get("backup_id")
        now = _ports_now(db, device, pre.get("backup_id")) or {}
        if not rollback:
            changed = [k for k, exp in p["_expect_before"].items()
                       if list(_norm(dialect, now.get(k))[0]) != list(exp[0]) or _norm(dialect, now.get(k))[1] != exp[1]]
            if changed:
                res.update(status="failed", error="The ports changed on the device since the preview, so nothing was pushed. Make a new preview.")
        elif was == "done":
            changed = [k for k, exp in p["_expect_after"].items()
                       if set(_norm(dialect, now.get(k))[0]) != set(exp[0])]
            if changed:
                res.update(status="failed", error="These ports were changed again after the push, and the rollback would undo "
                                                  "that too, so nothing was pushed. Make a new plan instead.")
        if "status" not in res:
            try:
                res["pushed"] = True               # from here on the device may have been changed
                out, err = _push(device, p["_rollback"] if rollback else p["_steps"])
                res["output"] = mask_secrets(out)[-8000:]
                if err:
                    res.update(status="failed", error=err + ". The configuration was not saved" +
                               ("; the change was discarded." if device.vendor == "juniper" else "; use Rollback to put the ports back."))
                else:
                    post = run_backup(device, db)
                    res["backup_after"] = post.get("backup_id")
                    res["status"] = "ok"
                    if not rollback and not post.get("success"):
                        res.update(status="verify_failed", error="The change was pushed and saved, but the backup after it "
                                                                 "failed, so the ports could not be checked.")
                    elif not rollback:
                        now = _ports_now(db, device, post.get("backup_id")) or {}
                        bad = [k for k, exp in p["_expect_after"].items()
                               if set(_norm(dialect, now.get(k))[0]) != set(exp[0])]
                        if bad:
                            res.update(status="verify_failed",
                                       error="After the change these ports do not match the preview: " + ", ".join(bad))
            except Exception as exc:
                res.update(status="failed", error=f"{type(exc).__name__}: {exc}"[:400])
    results = json.loads(job.results or "{}")
    results["rollback" if rollback else "push"] = res
    job.results = json.dumps(results)
    if rollback:
        job.status = was if was != "running" else "failed"
        if res["status"] == "ok":
            job.status, job.rolled_back_at = "rolled_back", utcnow()
    else:
        job.status = {"ok": "done"}.get(res["status"], res["status"])
        job.pushed_at = utcnow()
    db.commit()
    cmds = [c if isinstance(c, str) else c[1] for s in (p["_rollback"] if rollback else p["_steps"]) for c in s]
    record_audit(db, user, "PORT_ROLLBACK" if rollback else "PORT_" + p["op"].upper(), "device", device.id,
                 status="SUCCESS" if res["status"] == "ok" else "FAILED",
                 details=f"{p['source']} -> {p['target']}: " + mask_secrets("; ".join(cmds))[:850])
    return res
