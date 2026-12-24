# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

"""Work out what kind of network a device is part of, from its configuration.

NCM is used on very different networks: plain STP/RSTP, Cisco PVST/Rapid-PVST,
MSTP regions, MPLS cores with L2VPN, VXLAN-EVPN fabrics. VLAN features adapt
to what is found here, so nobody has to tell NCM what their network is.

facts(vendor, text) -> {
  "stp": {"mode": pvst|rapid-pvst|mstp|rstp|stp|none|None, "default": bool,
          "region": {"name", "revision", "map": {vlan: instance}} | None,
          "priority": {vlan_or_"mst<n>": priority}, "root_vlans": [..]},
  "mpls": {"ldp": bool, "sr": bool, "l2vpn": [...types], "role": "pe"|"p"|None},
  "vxlan": bool,
}
"""
from __future__ import annotations

import hashlib
import re

from app.services.vlanparse import parse_vlan_list

# STP mode a vendor runs when the configuration does not say
DEFAULT_STP = {
    "cisco": "pvst", "cisco_nxos": "rapid-pvst", "arista": "mstp", "ruijie": "mstp", "dell_os10": "rapid-pvst",
    "huawei": "mstp", "h3c": "mstp", "juniper": None, "aruba_cx": "mstp", "hp_procurve": "mstp",
}


def _has(t, pat):
    return re.search(pat, t, re.M | re.I) is not None


def _stp(vendor: str, t: str) -> dict:
    v = (vendor or "").lower()
    mode, explicit = None, True
    m = (re.search(r"^spanning-tree mode (\S+)", t, re.M | re.I) or re.search(r"^stp mode (\S+)", t, re.M | re.I))
    if m:
        mode = m.group(1).lower()
    elif v == "juniper":
        mode = ("mstp" if _has(t, r"^set protocols mstp") else "rstp" if _has(t, r"^set protocols rstp")
                else "vstp" if _has(t, r"^set protocols vstp") else None)
    elif v == "hp_procurve":
        mm = re.search(r"^spanning-tree force-version (\S+)", t, re.M | re.I)
        mode = {"rstp-operation": "rstp", "stp-compatible": "stp"}.get(mm.group(1).lower(), "mstp") if mm else None
    if mode is None:
        mode, explicit = DEFAULT_STP.get(v), False
    mode = {"rapid-pvst": "rapid-pvst", "rpvst": "rapid-pvst", "pvst": "pvst", "mst": "mstp", "mstp": "mstp",
            "rstp": "rstp", "stp": "stp", "none": "none", "vstp": "rapid-pvst", "vbst": "rapid-pvst"}.get(mode, mode)
    if _has(t, r"^(undo stp enable|no spanning-tree\s*$|spanning-tree mode none|stp disable)"):
        mode = "none"

    # MST region
    region = None
    if mode == "mstp":
        name = rev = None
        mp = {}
        nm = (re.search(r"^\s*name\s+(\S+)", _block(t, r"^spanning-tree mst configuration"), re.M)
              or re.search(r"^\s*region-name\s+(\S+)", _block(t, r"^stp region-configuration"), re.M)
              or re.search(r"^set protocols mstp configuration-name\s+(\S+)", t, re.M)
              or re.search(r"^spanning-tree config-name\s+\"?([^\"\s]+)", t, re.M))
        rv = (re.search(r"^\s*revision\s+(\d+)", _block(t, r"^spanning-tree mst configuration"), re.M)
              or re.search(r"^\s*revision-level\s+(\d+)", _block(t, r"^stp region-configuration"), re.M)
              or re.search(r"^set protocols mstp revision-level\s+(\d+)", t, re.M)
              or re.search(r"^spanning-tree config-revision\s+(\d+)", t, re.M))
        name, rev = (nm.group(1) if nm else ""), (int(rv.group(1)) if rv else 0)
        for mi in re.finditer(r"^\s*(?:spanning-tree\s+)?instance\s+(\d+)\s+vlans?\s+(.+)$", t, re.M | re.I):
            ids = parse_vlan_list(mi.group(2))
            for x in ids if isinstance(ids, list) else []:
                mp[x] = int(mi.group(1))
        for mi in re.finditer(r"^set protocols mstp msti (\d+) vlan (\S+)", t, re.M):
            ids = parse_vlan_list(mi.group(2).strip("[]"))
            for x in ids if isinstance(ids, list) else []:
                mp[x] = int(mi.group(1))
        region = {"name": name, "revision": rev, "map": mp,
                  "digest": hashlib.sha1(f"{name}|{rev}|{sorted(mp.items())}".encode(), usedforsecurity=False).hexdigest()[:12]}

    # Bridge priorities: per VLAN (PVST) or per MST instance
    prio = {}
    for m in re.finditer(r"^spanning-tree vlan(?:-id)? (\S+) priority (\d+)", t, re.M | re.I):
        ids = parse_vlan_list(m.group(1))
        for x in ids if isinstance(ids, list) else []:
            prio[x] = int(m.group(2))
    for m in re.finditer(r"^spanning-tree vlan (\S+) root (primary|secondary)", t, re.M | re.I):
        ids = parse_vlan_list(m.group(1))
        for x in ids if isinstance(ids, list) else []:
            prio[x] = 24576 if m.group(2).lower() == "primary" else 28672
    for m in re.finditer(r"^(?:spanning-tree mst|stp instance) (\S+) priority (\d+)", t, re.M | re.I):
        ids = parse_vlan_list(m.group(1))
        for x in ids if isinstance(ids, list) else []:
            prio[f"mst{x}"] = int(m.group(2))
    for m in re.finditer(r"^(?:spanning-tree mst|stp instance) (\S+) root primary|^stp root primary", t, re.M | re.I):
        prio.setdefault("mst0", 0)
    m = re.search(r"^stp priority (\d+)|^spanning-tree priority (\d+)", t, re.M | re.I)
    if m:
        prio.setdefault("mst0", int(m.group(1) or m.group(2)))
    for m in re.finditer(r"^set protocols mstp msti (\d+) bridge-priority (\S+)", t, re.M):
        prio[f"mst{m.group(1)}"] = _k(m.group(2))
    m = re.search(r"^set protocols (?:rstp|mstp) bridge-priority (\S+)", t, re.M)
    if m:
        prio["mst0"] = _k(m.group(1))
    return {"mode": mode, "default": not explicit, "region": region, "priority": prio}


def _k(s):
    s = s.lower()
    return int(float(s[:-1]) * 1024) if s.endswith("k") else int(s)


def _block(t, head_pat):
    m = re.search(head_pat + r".*?$", t, re.M | re.I)
    if not m:
        return ""
    out = []
    for line in t[m.end():].splitlines()[1:]:
        if line and not line[:1].isspace() and line.strip() not in ("!",):
            if not line.lower().startswith(("instance", "region-name", "revision", "active")):
                break
        out.append(line)
    return "\n".join(out)


def _mpls(vendor: str, t: str) -> dict:
    ldp = _has(t, r"^mpls ldp|^\s*mpls ldp|^set protocols ldp|^mpls lsr-id|^\s+ldp\s*$|^mpls\s*$")
    sr = _has(t, r"^segment-routing|^set protocols (?:isis|ospf) .*source-packet-routing|^\s+segment-routing mpls")
    rsvp = _has(t, r"^set protocols rsvp|^mpls traffic-eng|^\s*rsvp-te")
    types = set()
    if _has(t, r"^\s*xconnect\s|^l2vpn\b.*\n(?:.*\n)*?\s+xconnect group|^\s*mpls l2vc|^set routing-instances \S+ instance-type l2vpn|^\s+epipe\s"):
        types.add("vpws")
    if _has(t, r"^\s*l2 vfi|^\s+bridge group|^vsi\s|^set routing-instances \S+ instance-type vpls|^\s+vpls\s+\d+"):
        types.add("vpls")
    if _has(t, r"^evpn\b|^\s+evpn\s*$|^set routing-instances \S+ instance-type evpn|^set protocols evpn|^\s*evpn\s+\d+"):
        types.add("evpn")
    l3vpn = _has(t, r"^vrf definition|^vrf \S+\s*$|^ip vpn-instance|^set routing-instances \S+ instance-type vrf|^\s+vprn\s")
    mpls_on = ldp or sr or rsvp
    role = ("pe" if mpls_on and (types or l3vpn) else "p" if mpls_on else None)
    return {"ldp": ldp, "sr": sr, "rsvp": rsvp, "l2vpn": sorted(types), "l3vpn": l3vpn, "role": role}


def facts(vendor: str, text: str | None) -> dict:
    t = text or ""
    return {"stp": _stp(vendor, t), "mpls": _mpls(vendor, t),
            "vxlan": _has(t, r"^interface nve|^interface vxlan|^\s*vxlan\s|^set switch-options vtep|^vxlan\s")}


def stp_root_priority(f: dict, vid: int, region_map: dict | None = None) -> int | None:
    """Configured bridge priority for this VLAN on a device (PVST: per VLAN; MSTP: its instance)."""
    st = f.get("stp", {})
    if st.get("mode") in ("pvst", "rapid-pvst"):
        return st["priority"].get(vid)
    if st.get("mode") in ("mstp", "rstp", "stp"):
        inst = (st.get("region") or {}).get("map", {}).get(vid, 0)
        return st["priority"].get(f"mst{inst}")
    return None


def root_command(vendor: str, vid: int, priority: int) -> list[str]:
    """Command that makes a device root for one VLAN (PVST family only)."""
    v = (vendor or "").lower()
    if v in ("cisco", "cisco_nxos", "ruijie", "dell_os10"):
        return [f"spanning-tree vlan {vid} priority {priority}"]
    if v == "arista":
        return [f"spanning-tree vlan-id {vid} priority {priority}"]
    return []
