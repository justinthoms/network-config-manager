# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

"""Read VLANs, switch ports and LLDP/CDP neighbours out of device text.

Everything here is pure text parsing (no SSH), so it is cheap to test and runs
on backed-up configurations.

Port dictionary:
  {"name", "key", "mode": access|trunk|routed|other, "access": int|None,
   "allowed": "all" | sorted list of ints (trunk), "native": int|None,
   "desc": str, "shutdown": bool}
"""
from __future__ import annotations

import re

# Config dialect per vendor (vendors without a dialect have no VLAN view yet)
DIALECT = {
    "cisco": "ios", "cisco_nxos": "ios", "arista": "ios", "ruijie": "ios", "dell_os10": "ios",
    "huawei": "vrp", "h3c": "comware", "juniper": "junos", "aruba_cx": "aoscx", "hp_procurve": "procurve",
}

MAX_VLAN = 4094


# ───────────────────────── VLAN lists ─────────────────────────

def parse_vlan_list(text: str) -> list[int] | str:
    """'10,20-22' / '10 20 to 22' / 'all' / '1-4094' -> sorted ints or 'all'."""
    t = (text or "").strip().lower()
    if not t or t == "none":
        return []
    if t in ("all", "1-4094", "1-4095", "1 to 4094"):
        return "all"
    t = re.sub(r"\s+to\s+", "-", t)
    out: set[int] = set()
    for part in re.split(r"[,\s]+", t):
        if not part:
            continue
        m = re.match(r"^(\d+)-(\d+)$", part)
        if m:
            a, b = int(m.group(1)), int(m.group(2))
            if b - a > MAX_VLAN:
                continue
            out.update(range(a, b + 1))
        elif part.isdigit():
            out.add(int(part))
    if len(out) >= MAX_VLAN - 1:
        return "all"
    return sorted(v for v in out if 1 <= v <= MAX_VLAN)


def carries(port: dict, vlan: int) -> str | None:
    """'tagged' / 'untagged' / None: how this port carries the VLAN."""
    if port.get("mode") == "access" and port.get("access") == vlan:
        return "untagged"
    if port.get("mode") == "hybrid":
        if vlan in (port.get("untagged") or []):
            return "untagged"
        allowed = port.get("allowed")
        if allowed == "all" or (isinstance(allowed, list) and vlan in allowed):
            return "tagged"
        return None
    if port.get("mode") == "trunk":
        allowed = port.get("allowed")
        if allowed == "all" or (isinstance(allowed, list) and vlan in allowed):
            return "untagged" if port.get("native") == vlan else "tagged"
    return None


# ───────────────────────── interface names ─────────────────────────

_PREFIX = [  # longest first
    ("twentyfivegige", "twe"), ("hundredgige", "hu"), ("hundredgigabitethernet", "hu"), ("fortygigabitethernet", "fo"),
    ("tengigabitethernet", "te"), ("xgigabitethernet", "xge"), ("gigabitethernet", "gi"), ("fastethernet", "fa"),
    ("port-channel", "po"), ("ethernet", "eth"), ("eth-trunk", "eth-trunk"), ("bridge-aggregation", "bagg"),
    ("ten-gigabitethernet", "te"), ("m-gigabitethernet", "mge"),
    ("twe", "twe"), ("hu", "hu"), ("fo", "fo"), ("te", "te"), ("xge", "xge"), ("gi", "gi"), ("ge", "gi"), ("fa", "fa"),
    ("po", "po"), ("et", "eth"), ("eth", "eth"), ("e", "eth"),
]


def port_key(name: str) -> str:
    """Normalise 'GigabitEthernet1/0/1', 'Gi1/0/1', 'GE1/0/1' -> 'gi1/0/1' so LLDP names match config names."""
    n = (name or "").strip().strip('"').lower().replace(" ", "")
    m = re.match(r"^([a-z\-]+)(.*)$", n)
    if not m:
        return n
    pre, rest = m.group(1), m.group(2)
    for long, short in _PREFIX:
        if pre == long:
            return short + rest
    return n


# ───────────────────────── config parsing ─────────────────────────

def _blocks(text: str, starter: re.Pattern):
    """Yield (header, [body lines]) for indented blocks such as 'interface X'."""
    head, body = None, []
    for raw in (text or "").splitlines():
        line = raw.rstrip()
        if not line.strip():
            continue
        if not raw[:1].isspace():
            if head is not None:
                yield head, body
            head, body = (line, []) if starter.match(line) else (None, [])
            if head is None and line.strip() not in ("!", "#"):
                pass
        elif head is not None:
            body.append(line.strip())
    if head is not None:
        yield head, body


def _new_port(name):
    return {"name": name, "key": port_key(name), "mode": "other", "access": None, "allowed": [],
            "native": None, "desc": "", "shutdown": False, "untagged": []}


def _parse_ios(text):
    vlans, ports = {}, []
    for head, body in _blocks(text, re.compile(r"^(vlan|interface)\s+", re.I)):
        h = head.split()
        if h[0].lower() == "vlan":
            ids = parse_vlan_list(" ".join(h[1:]))
            name = next((b.split(None, 1)[1].strip().strip('"') for b in body if b.lower().startswith("name ")), "")
            for v in ids if isinstance(ids, list) else []:
                vlans.setdefault(v, name)
            continue
        name = " ".join(h[1:])
        if re.match(r"^(vlan|loopback|tunnel|mgmt|management|null|nve|bdi|bvi)", name, re.I) or "." in name:
            continue
        p = _new_port(name)
        mode_set, trunk_cfg = None, False
        for b in body:
            bl = b.lower()
            if bl.startswith("description "):
                p["desc"] = b.split(None, 1)[1].strip().strip('"')
            elif bl == "shutdown":
                p["shutdown"] = True
            elif bl.startswith("switchport mode "):
                mode_set = bl.split()[2]
            elif bl.startswith("switchport access vlan "):
                p["access"] = int(bl.split()[3])
            elif bl.startswith("switchport trunk allowed vlan "):
                rest = b.split(None, 4)[4]
                rl = rest.lower()
                if rl.startswith("add "):
                    cur = p["allowed"] if isinstance(p["allowed"], list) else []
                    add = parse_vlan_list(rest[4:])
                    p["allowed"] = "all" if add == "all" else sorted(set(cur) | set(add))
                elif rl.startswith("remove "):
                    pass
                elif rl.startswith("except "):
                    p["allowed"] = "all"
                else:
                    p["allowed"] = parse_vlan_list(rest)
                trunk_cfg = True
            elif bl.startswith("switchport trunk native vlan "):
                p["native"] = int(bl.split()[4])
            elif bl == "no switchport" or bl.startswith("ip address ") and mode_set is None:
                if bl == "no switchport":
                    p["mode"] = "routed"
        if mode_set == "trunk":
            p["mode"] = "trunk"
            if not trunk_cfg:
                p["allowed"] = "all"
        elif mode_set == "access" or (p["access"] and mode_set is None):
            p["mode"] = "access"
        elif p["mode"] != "routed" and mode_set is None and not trunk_cfg:
            p["mode"] = "access" if p["access"] else "other"
        if p["mode"] == "access" and p["access"] is None:
            p["access"] = 1
        ports.append(p)
    return vlans, ports


def _parse_vrp(text, comware=False):
    vlans, ports = {}, []
    for raw in (text or "").splitlines():
        m = re.match(r"^vlan batch\s+(.+)$", raw.strip(), re.I)
        if m:
            v = parse_vlan_list(m.group(1))
            for x in v if isinstance(v, list) else []:
                vlans.setdefault(x, "")
    for head, body in _blocks(text, re.compile(r"^(vlan|interface)\s+", re.I)):
        h = head.split()
        if h[0].lower() == "vlan":
            if len(h) > 1 and h[1].isdigit():
                nm = next((b.split(None, 1)[1].strip() for b in body if re.match(r"^(name|description)\s", b, re.I)), "")
                vlans[int(h[1])] = nm or vlans.get(int(h[1]), "")
            continue
        name = " ".join(h[1:])
        if re.match(r"^(vlanif|vlan-interface|loopback|null|meth|nve|tunnel|m-gigabitethernet)", name, re.I) or "." in name:
            continue
        p = _new_port(name)
        ltype = None
        for b in body:
            bl = b.lower()
            if bl.startswith("description "):
                p["desc"] = b.split(None, 1)[1].strip()
            elif bl == "shutdown":
                p["shutdown"] = True
            elif bl.startswith("port link-type "):
                ltype = bl.split()[2]
            elif re.match(r"^port (default|access) vlan \d+", bl):
                p["access"] = int(bl.split()[3])
            elif re.match(r"^port trunk (allow-pass|permit) vlan ", bl):
                v = parse_vlan_list(b.split(None, 4)[4])
                cur = p["allowed"] if isinstance(p["allowed"], list) else []
                p["allowed"] = "all" if (v == "all" or p["allowed"] == "all") else sorted(set(cur) | set(v))
            elif re.match(r"^port trunk pvid vlan \d+", bl):
                p["native"] = int(bl.split()[4])
            elif re.match(r"^port hybrid (tagged|untagged) vlan ", bl):          # Huawei hybrid
                v = parse_vlan_list(b.split(None, 4)[4])
                field = "allowed" if bl.split()[2] == "tagged" else "untagged"
                cur = p[field] if isinstance(p[field], list) else []
                p[field] = "all" if v == "all" else sorted(set(cur) | set(v))
            elif re.match(r"^port hybrid vlan .+ (tagged|untagged)$", bl):      # Comware hybrid
                kind = bl.split()[-1]
                v = parse_vlan_list(" ".join(b.split()[3:-1]))
                field = "allowed" if kind == "tagged" else "untagged"
                cur = p[field] if isinstance(p[field], list) else []
                p[field] = "all" if v == "all" else sorted(set(cur) | set(v))
            elif re.match(r"^port hybrid pvid vlan \d+", bl):
                p["native"] = int(bl.split()[4])
            elif bl.startswith("undo portswitch") or bl.startswith("ip address "):
                p["mode"] = "routed"
        if p["mode"] != "routed":
            if ltype == "hybrid":
                p["mode"] = "hybrid"
                if p["native"] is None:
                    p["native"] = 1
            elif ltype == "trunk":
                p["mode"] = "trunk"
                if p["native"] is None:
                    p["native"] = 1
            elif ltype == "access" or p["access"] is not None or comware:
                p["mode"] = "access"
                p["access"] = p["access"] or 1
            else:
                p["mode"] = "access" if re.match(r"^(gigabit|xgigabit|ten|ethernet|ge|25ge|40ge|100ge)", name, re.I) else "other"
                if p["mode"] == "access":
                    p["access"] = p["access"] or 1
        ports.append(p)
    return vlans, ports


def _parse_junos(text):
    """Junos 'display set' (ELS: family ethernet-switching)."""
    vlans, names, ports = {}, {}, {}
    for raw in (text or "").splitlines():
        t = raw.strip().split()
        if len(t) >= 4 and t[0] == "set" and t[1] == "vlans" and t[3] == "vlan-id" and len(t) >= 5 and t[4].isdigit():
            vlans[int(t[4])] = t[2]
            names[t[2]] = int(t[4])
    for raw in (text or "").splitlines():
        t = raw.strip().split()
        if len(t) < 4 or t[0] != "set" or t[1] != "interfaces":
            continue
        ifn = t[2]
        if "." in ifn or re.match(r"^(irb|lo0|vme|em|fxp|me)\b", ifn):
            continue
        p = ports.setdefault(ifn, _new_port(ifn))
        rest = t[3:]
        if rest[:1] == ["description"]:
            p["desc"] = " ".join(rest[1:]).strip('"')
        if rest[:1] == ["disable"]:
            p["shutdown"] = True
        if "ethernet-switching" in rest:
            i = rest.index("ethernet-switching")
            tail = rest[i + 1:]
            if tail[:1] in (["interface-mode"], ["port-mode"]):
                p["mode"] = "trunk" if tail[1] == "trunk" else "access"
            if tail[:2] == ["vlan", "members"]:
                mem = " ".join(tail[2:]).strip("[]").split()
                ids = []
                for m in mem:
                    if m == "all":
                        p["allowed"] = "all"
                    elif m.isdigit():
                        ids.append(int(m))
                    elif m in names:
                        ids.append(names[m])
                    elif re.match(r"^\d+-\d+$", m):
                        ids += parse_vlan_list(m) if isinstance(parse_vlan_list(m), list) else []
                p.setdefault("_members", []).extend(ids)
            if tail[:1] == ["native-vlan-id"]:
                p["native"] = int(tail[1])
        if rest[:1] == ["native-vlan-id"]:
            p["native"] = int(rest[1])
        if "inet" in rest:
            p["mode"] = "routed"
    out = []
    for p in ports.values():
        mem = p.pop("_members", [])
        if p["mode"] == "trunk" and p["allowed"] != "all":
            p["allowed"] = sorted(set(mem))
        elif p["mode"] in ("access", "other") and mem:
            p["mode"], p["access"] = "access", mem[0]
        out.append(p)
    return vlans, out


def _parse_aoscx(text):
    vlans, ports = {}, []
    for head, body in _blocks(text, re.compile(r"^(vlan|interface)\s+", re.I)):
        h = head.split()
        if h[0].lower() == "vlan":
            ids = parse_vlan_list(" ".join(h[1:]))
            nm = next((b.split(None, 1)[1].strip() for b in body if b.lower().startswith("name ")), "")
            for v in ids if isinstance(ids, list) else []:
                vlans.setdefault(v, nm)
            continue
        name = " ".join(h[1:])
        if not re.match(r"^(\d+/\d+/\d+|lag\s*\d+)", name, re.I):
            continue
        p = _new_port(name)
        routed = False
        for b in body:
            bl = b.lower()
            if bl.startswith("description "):
                p["desc"] = b.split(None, 1)[1].strip()
            elif bl == "shutdown":
                p["shutdown"] = True
            elif bl.startswith("vlan access "):
                p["mode"], p["access"] = "access", int(bl.split()[2])
            elif bl.startswith("vlan trunk allowed "):
                v = parse_vlan_list(b.split(None, 3)[3])
                cur = p["allowed"] if isinstance(p["allowed"], list) else []
                p["mode"] = "trunk"
                p["allowed"] = "all" if v == "all" else sorted(set(cur) | set(v))
            elif bl.startswith("vlan trunk native "):
                p["mode"], p["native"] = "trunk", int(bl.split()[3])
            elif bl == "routing" or bl.startswith("ip address "):
                routed = True
        if routed:
            p["mode"] = "routed"
        elif p["mode"] == "other":
            p["mode"], p["access"] = "access", 1
        ports.append(p)
    return vlans, ports


def _parse_procurve(text):
    """ProCurve / OS-Switch: VLAN-centric ('vlan 10' block with 'tagged 1-4' / 'untagged 5')."""
    vlans, ports = {}, {}

    def expand(spec):
        out = []
        for part in spec.replace(" ", "").split(","):
            m = re.match(r"^([A-Za-z]*)(\d+)-([A-Za-z]*)(\d+)$", part)
            if m and m.group(1) == m.group(3):
                out += [m.group(1) + str(i) for i in range(int(m.group(2)), int(m.group(4)) + 1)]
            elif part:
                out.append(part)
        return out

    for head, body in _blocks(text, re.compile(r"^(vlan|interface)\s+", re.I)):
        h = head.split()
        if h[0].lower() == "interface":
            p = ports.setdefault(h[1], _new_port(h[1]))
            for b in body:
                if b.lower().startswith("name "):
                    p["desc"] = b.split(None, 1)[1].strip('"')
                if b.lower() == "disable":
                    p["shutdown"] = True
            continue
        if len(h) < 2 or not h[1].isdigit():
            continue
        vid = int(h[1])
        vlans[vid] = next((b.split(None, 1)[1].strip('"') for b in body if b.lower().startswith("name ")), "")
        for b in body:
            bl = b.lower()
            if bl.startswith("untagged "):
                for n in expand(b.split(None, 1)[1]):
                    p = ports.setdefault(n, _new_port(n))
                    p["_u"] = vid
            elif bl.startswith("tagged "):
                for n in expand(b.split(None, 1)[1]):
                    p = ports.setdefault(n, _new_port(n))
                    p.setdefault("_t", []).append(vid)
    out = []
    for p in ports.values():
        u, tg = p.pop("_u", None), p.pop("_t", [])
        if tg:
            p["mode"], p["allowed"], p["native"] = "trunk", sorted(set(tg + ([u] if u else []))), u
        elif u:
            p["mode"], p["access"] = "access", u
        out.append(p)
    return vlans, out


def stp_facts(dialect: str, text: str) -> dict:
    """VTP mode and MST VLAN-to-instance mapping, for the pre-checks."""
    t = text or ""
    f = {"vtp": None, "mst": False, "mst_map": {}}
    m = re.search(r"^vtp mode (\w+)", t, re.M | re.I)
    if m:
        f["vtp"] = m.group(1).lower()
    if re.search(r"^spanning-tree mode mst|^stp mode mstp|^stp mode mst|^spanning-tree mode mstp|protocols mstp", t, re.M | re.I):
        f["mst"] = True
    for m in re.finditer(r"^\s*instance (\d+) vlan(?:s)?\s+(.+)$", t, re.M | re.I):
        v = parse_vlan_list(m.group(2))
        for x in v if isinstance(v, list) else []:
            f["mst_map"][x] = int(m.group(1))
    for m in re.finditer(r"^set protocols mstp msti (\d+) vlan (\S+)", t, re.M):
        v = parse_vlan_list(m.group(2))
        for x in v if isinstance(v, list) else []:
            f["mst_map"][x] = int(m.group(1))
    return f


def parse_config(vendor: str, text: str) -> dict:
    d = DIALECT.get((vendor or "").lower())
    if d is None:
        return {"supported": False, "vlans": {}, "ports": []}
    fn = {"ios": _parse_ios, "vrp": _parse_vrp, "comware": lambda t: _parse_vrp(t, comware=True),
          "junos": _parse_junos, "aoscx": _parse_aoscx, "procurve": _parse_procurve}[d]
    vlans, ports = fn(text or "")
    facts = stp_facts(d, text or "")
    for p in ports:
        if p["mode"] == "access" and p["access"]:
            vlans.setdefault(p["access"], vlans.get(p["access"], ""))
    return {"supported": True, "dialect": d, "vlans": vlans, "ports": ports, "stp": facts}


# ───────────────────────── LLDP / CDP ─────────────────────────

LLDP_COMMANDS = {
    "ios": ["show lldp neighbors detail", "show cdp neighbors detail"],
    "vrp": ["display lldp neighbor"],
    "comware": ["display lldp neighbor-information verbose"],
    "junos": ["show lldp neighbors"],
    "aoscx": ["show lldp neighbor-info"],
    "procurve": ["show lldp info remote-device"],
}


def _clean_name(s: str) -> str:
    return (s or "").strip().strip('"').split(".")[0].strip()


def parse_neighbors(vendor: str, outputs: list[str]) -> list[dict]:
    """[{local, remote_name, remote_port}] from LLDP/CDP command output."""
    d = DIALECT.get((vendor or "").lower())
    found = []
    for text in outputs:
        text = text or ""
        if d in ("ios",):
            # LLDP detail (IOS / NX-OS) and CDP detail, block by block
            if "Device ID:" in text:                       # CDP
                starter = r"(?=Device ID:)"
            elif "Local Intf:" in text:                    # IOS / IOS-XE LLDP
                starter = r"(?=Local Intf:)"
            else:                                          # NX-OS LLDP
                starter = r"(?=Chassis id:)"
            for blk in re.split(starter, text):
                local = re.search(r"Local (?:Intf|Port id|Interface)\s*:\s*(\S+)", blk) or re.search(r"Interface:\s*([^,\s]+),", blk)
                name = re.search(r"System Name\s*:\s*(\S+)", blk) or re.search(r"Device ID\s*:\s*(\S+)", blk)
                port = re.search(r"Port id\s*:\s*(\S+)", blk, re.I) or re.search(r"Port ID \(outgoing port\):\s*(\S+)", blk)
                if local and name:
                    found.append({"local": local.group(1).rstrip(","), "remote_name": _clean_name(name.group(1)),
                                  "remote_port": (port.group(1) if port else "")})
            # Arista: "Interface Ethernet1 detected 1 LLDP neighbors:"
            for blk in re.split(r"\n(?=Interface \S+ detected)", text):
                lm = re.search(r"^Interface (\S+) detected", blk.strip())
                nm = re.search(r'System Name:\s*"?([^"\n]+)"?', blk)
                pm = re.search(r'Port ID\s*:\s*"?([^"\n]+)"?', blk)
                if lm and nm:
                    found.append({"local": lm.group(1), "remote_name": _clean_name(nm.group(1)),
                                  "remote_port": pm.group(1).strip() if pm else ""})
        elif d == "vrp":
            for blk in re.split(r"\n(?=\S+ has \d+ neighbor)", text):
                lm = re.search(r"^(\S+) has \d+ neighbor", blk.strip())
                nm = re.search(r"System name\s*:\s*(\S+)", blk, re.I)
                pm = re.search(r"Port ID\s*:\s*(\S+)", blk, re.I)
                if lm and nm:
                    found.append({"local": lm.group(1), "remote_name": _clean_name(nm.group(1)), "remote_port": pm.group(1) if pm else ""})
        elif d == "comware":
            for blk in re.split(r"\n(?=LLDP neighbor-information of port)", text):
                lm = re.search(r"of port \d+\[(\S+)\]", blk)
                nm = re.search(r"System name\s*:\s*(\S+)", blk, re.I)
                pm = re.search(r"Port ID\s*:\s*(\S+)", blk, re.I)
                if lm and nm:
                    found.append({"local": lm.group(1), "remote_name": _clean_name(nm.group(1)), "remote_port": pm.group(1) if pm else ""})
        elif d == "junos":
            for line in text.splitlines():
                t = line.split()
                if len(t) >= 5 and re.match(r"^(ge|xe|et|mge|ae)-?\d", t[0]) and re.match(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$", t[2], re.I):
                    found.append({"local": t[0], "remote_name": _clean_name(t[-1]), "remote_port": " ".join(t[3:-1])})
        elif d == "aoscx":
            for line in text.splitlines():
                t = line.split()
                if len(t) >= 4 and re.match(r"^\d+/\d+/\d+$", t[0]):
                    found.append({"local": t[0], "remote_name": _clean_name(t[-1]), "remote_port": t[2]})
        elif d == "procurve":
            for line in text.splitlines():
                if "|" not in line:
                    continue
                left, right = line.split("|", 1)
                t = right.split()
                if left.strip() and re.match(r"^[A-Za-z]?\d+$", left.strip()) and len(t) >= 2:
                    found.append({"local": left.strip(), "remote_name": _clean_name(t[-1]), "remote_port": t[1] if len(t) > 2 else ""})
    seen, out = set(), []
    for n in found:
        k = (port_key(n["local"]), n["remote_name"].lower())
        if k not in seen and n["remote_name"]:
            seen.add(k)
            out.append(n)
    return out
