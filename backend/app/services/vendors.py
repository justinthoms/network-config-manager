# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

"""Everything NCM knows about each supported vendor, in one place.

A vendor entry says how to connect (Netmiko driver, Telnet support, enable),
how to read the configuration, which read-only commands are safe, which health
commands to run by default, how its interface list looks, and which lines in
its configuration change on every backup without a real change.

To add a vendor: add an entry here, run `cd backend && pytest`. The checks in
checks/check_vendors.py verify every entry (driver exists, commands are
read-only and on the allowed list, ...).
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Vendor:
    key: str                      # value stored in Device.vendor
    label: str                    # "Cisco NX-OS"
    os: str                       # shown under the label in the device form
    netmiko: str                  # Netmiko device_type for SSH
    category: str                 # "Routers & switches" | "Firewalls" | "Data centre" | "Service provider"
    color: str                    # badge colour
    short: str                    # 1-3 letters on the badge
    kind: str = "switch"          # default icon: router | switch | fw
    telnet: bool = False          # Netmiko has a <netmiko>_telnet driver
    enable: bool = False          # needs enable / privileged EXEC
    verbs: tuple = ("show",)      # first word of a read-only command
    verb_rule: str = "verb"       # "verb" or "routeros" (/path ... print)
    backup: tuple = ("show running-config",)    # tried in order
    paging: tuple = ()            # extra commands after login, before anything else
    live_suffix: str = ""         # appended to live commands (Junos "| no-more")
    iface: str = "updown"         # interface output parser used by health checks
    builtin: tuple = ()           # read-only commands allowed for health checks / assistant
    health: tuple = ()            # default health check commands
    volatile: tuple = ()          # regexes for lines that change without a config change
    beta: bool = False            # not yet tested on real hardware by the maintainers
    weak_passwords: tuple = field(default_factory=tuple)


_CISCO_LIKE_SHOW = (
    "show version", "show clock", "show inventory", "show interfaces", "show ip interface", "show ip route",
    "show ipv6 route", "show arp", "show ip arp", "show mac address-table", "show vlan", "show lldp neighbors",
    "show spanning-tree", "show logging", "show ntp",
)

VENDORS: dict[str, Vendor] = {}


def _add(v: Vendor):
    VENDORS[v.key] = v


# ───────────────────────── existing vendors (behaviour unchanged) ─────────────────────────

_add(Vendor(
    key="cisco", label="Cisco", os="IOS / IOS-XE", netmiko="cisco_ios", category="Routers & switches",
    color="#1ba0d7", short="C", kind="router", telnet=True, enable=True, iface="cisco",
    volatile=(r"^\s*Building configuration\.\.\.", r"^\s*Current configuration\s*:\s*\d+\s*bytes",
              r"^\s*!\s*Last configuration change at", r"^\s*!\s*NVRAM config last updated at",
              r"^\s*!\s*No configuration change since last restart"),
    weak_passwords=("cisco", "cisco123"),
))
_add(Vendor(
    key="huawei", label="Huawei", os="VRP", netmiko="huawei", category="Routers & switches",
    color="#c7202f", short="H", kind="router", telnet=True, verbs=("display",),
    backup=("display current-configuration",), iface="huawei", weak_passwords=("huawei", "huawei@123", "admin@huawei"),
))
_add(Vendor(
    key="juniper", label="Juniper", os="Junos", netmiko="juniper_junos", category="Routers & switches",
    color="#0b7a6c", short="J", kind="router", telnet=True, live_suffix=" | no-more",
    backup=("show configuration | no-more | display set",), iface="juniper", weak_passwords=("juniper", "juniper123"),
))
_add(Vendor(
    key="arista", label="Arista", os="EOS", netmiko="arista_eos", category="Data centre",
    color="#2b5aa8", short="A", telnet=True, enable=True, iface="arista",
    backup=("show running-config | no-more",), weak_passwords=("arista", "arista123"),
))

# ───────────────────────── Cisco family ─────────────────────────

_add(Vendor(
    key="cisco_nxos", label="Cisco NX-OS", os="Nexus", netmiko="cisco_nxos", category="Data centre",
    color="#0d7fb0", short="NX", telnet=True, iface="cisco", beta=True,
    paging=("terminal length 0",),
    builtin=_CISCO_LIKE_SHOW + (
        "show system resources", "show environment", "show interface", "show interface status",
        "show interface brief", "show cdp neighbors", "show port-channel summary", "show vpc", "show hsrp",
        "show vrrp", "show ip ospf neighbors", "show ip bgp summary", "show bgp", "show module", "show hardware",
        "show system uptime", "show ip interface brief", "show bfd neighbors",
    ),
    health=("show version", "show system resources", "show environment", "show interface status",
            "show logging last 300"),
    volatile=(r"^\s*!\s*Command:\s*show running-config", r"^\s*!\s*Running configuration last done at",
              r"^\s*!\s*Time:"),
))
_add(Vendor(
    key="cisco_xr", label="Cisco IOS-XR", os="ASR / NCS", netmiko="cisco_xr", category="Service provider",
    color="#11678f", short="XR", kind="router", telnet=True, iface="brief", beta=True,
    builtin=(
        "show version", "show clock", "show inventory", "show platform", "show processes cpu", "show memory summary",
        "show environment", "show interfaces", "show ipv4 interface", "show ipv6 interface", "show route",
        "show arp", "show lldp neighbors", "show cdp neighbors", "show bundle", "show ospf neighbor", "show bgp",
        "show isis adjacency", "show mpls ldp neighbor", "show mpls forwarding", "show bfd session", "show logging",
        "show redundancy", "show install active", "show l2vpn xconnect", "show vrrp", "show ntp",
    ),
    health=("show version", "show processes cpu", "show memory summary", "show environment",
            "show ipv4 interface brief", "show logging last 300"),
    volatile=(r"^\s*Building configuration\.\.\.", r"^\s*!!\s*IOS XR Configuration",
              r"^\s*!!\s*Last configuration change at",
              r"^\s*(Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+\w{3}\s+\d+\s+\d\d:\d\d:\d\d(\.\d+)?\s+\S+\s*$"),
))
_add(Vendor(
    key="cisco_asa", label="Cisco ASA", os="ASA / Firepower (ASA)", netmiko="cisco_asa", category="Firewalls",
    color="#0b5b80", short="ASA", kind="fw", enable=True, iface="brief", beta=True,
    builtin=(
        "show version", "show clock", "show inventory", "show cpu usage", "show memory", "show environment",
        "show interface", "show interface ip brief", "show route", "show arp", "show failover",
        "show conn count", "show xlate count", "show vpn-sessiondb summary", "show logging", "show traffic",
        "show asp drop", "show ospf neighbor", "show bgp summary", "show perfmon", "show resource usage",
        "show ntp",
    ),
    health=("show version", "show cpu usage", "show memory", "show environment", "show interface ip brief",
            "show failover", "show logging"),
    volatile=(r"^\s*:\s*(Saved|Written by|Serial Number|Hardware)\b", r"^\s*Cryptochecksum:",
              r"^\s*:\s*\d\d:\d\d:\d\d\.\d+\s+\w+\s+\w{3}\s+\w{3}\s+\d+\s+\d{4}"),
))

# ───────────────────────── ISP favourites ─────────────────────────

_add(Vendor(
    key="mikrotik", label="MikroTik", os="RouterOS", netmiko="mikrotik_routeros", category="Routers & switches",
    color="#293239", short="MT", kind="router", verbs=("/",), verb_rule="routeros", iface="mikrotik",
    backup=("/export terse", "/export"),
    builtin=(
        "/system resource print", "/system routerboard print", "/system health print", "/system identity print",
        "/system clock print", "/system package print", "/system license print", "/interface print",
        "/interface ethernet print", "/interface vlan print", "/interface bridge print", "/interface bonding print",
        "/ip address print", "/ip route print", "/ip arp print", "/ip neighbor print", "/ip dhcp-server lease print",
        "/routing bgp peer print", "/routing bgp session print", "/routing ospf neighbor print", "/log print",
        "/ipv6 route print", "/ipv6 address print", "/interface pppoe-server print", "/ppp active print",
    ),
    health=("/system resource print", "/system routerboard print", "/system health print",
            "/interface print terse", "/log print"),
    volatile=(r"^\s*#.*\bby RouterOS\b",),
    weak_passwords=("mikrotik",),
))
_add(Vendor(
    key="zte", label="ZTE", os="ZXROS", netmiko="zte_zxros", category="Service provider",
    color="#0066b3", short="ZTE", kind="router", telnet=True, enable=True, iface="updown", beta=True,
    builtin=(
        "show version", "show clock", "show processor", "show interface", "show interface brief",
        "show ip interface brief", "show ip route", "show arp", "show vlan", "show lldp neighbor",
        "show ip ospf neighbor", "show ip bgp summary", "show mpls ldp neighbor", "show logging alarm",
        "show lacp", "show ntp",
    ),
    health=("show version", "show processor", "show interface brief", "show logging alarm"),
    volatile=(r"^\s*Building configuration\.\.\.", r"^\s*!\s*(last modif\w* time|current time)\b"),
    weak_passwords=("zte", "zte123"),
))
_add(Vendor(
    key="h3c", label="H3C / HPE Comware", os="Comware", netmiko="hp_comware", category="Routers & switches",
    color="#c8102e", short="H3", kind="router", telnet=True, verbs=("display",), iface="huawei", beta=True,
    backup=("display current-configuration",),
    builtin=(
        "display version", "display clock", "display cpu-usage", "display memory", "display device",
        "display fan", "display power", "display environment", "display interface", "display ip interface",
        "display ip routing-table", "display arp", "display mac-address", "display vlan",
        "display lldp neighbor-information", "display stp", "display link-aggregation", "display ospf peer",
        "display bgp peer", "display irf", "display logbuffer", "display transceiver", "display alarm",
        "display ntp-service status",
    ),
    health=("display version", "display cpu-usage", "display memory", "display device", "display fan",
            "display power", "display environment", "display interface brief", "display logbuffer"),
    weak_passwords=("h3c", "h3capadmin"),
))
_add(Vendor(
    key="ruijie", label="Ruijie", os="RGOS", netmiko="ruijie_os", category="Routers & switches",
    color="#d71920", short="RJ", telnet=True, enable=True, iface="cisco", beta=True,
    builtin=_CISCO_LIKE_SHOW + (
        "show cpu", "show memory", "show interfaces status", "show ip interface brief", "show mac-address-table",
        "show aggregateport summary", "show ip ospf neighbor", "show ip bgp summary", "show power", "show fan",
        "show temperature", "show manuinfo",
    ),
    health=("show version", "show cpu", "show memory", "show interfaces status", "show power", "show fan",
            "show logging"),
    volatile=(r"^\s*Building configuration\.\.\.", r"^\s*Current configuration\s*:\s*\d+\s*bytes"),
))
_add(Vendor(
    key="ubiquiti", label="Ubiquiti EdgeRouter", os="EdgeOS", netmiko="ubiquiti_edgerouter",
    category="Routers & switches", color="#0559c9", short="UB", kind="router", iface="edgeos", beta=True,
    backup=("show configuration commands",),
    builtin=(
        "show version", "show system uptime", "show system memory", "show system storage", "show hardware cpu",
        "show interfaces", "show ip route", "show arp", "show dhcp leases", "show ip bgp summary",
        "show ip ospf neighbor", "show log tail", "show ubnt discover", "show ntp",
    ),
    health=("show version", "show system uptime", "show system memory", "show interfaces", "show log tail 200"),
    weak_passwords=("ubnt",),
))
_add(Vendor(
    key="vyos", label="VyOS", os="VyOS", netmiko="vyos", category="Routers & switches",
    color="#2c3e66", short="VY", kind="router", iface="edgeos", beta=True,
    backup=("show configuration commands",),
    builtin=(
        "show version", "show system uptime", "show system memory", "show system storage", "show interfaces",
        "show ip route", "show arp", "show ip bgp summary", "show ip ospf neighbor", "show log tail",
        "show vrrp", "show lldp neighbors", "show ntp",
    ),
    health=("show version", "show system uptime", "show system memory", "show interfaces", "show log tail 200"),
    weak_passwords=("vyos",),
))

# ───────────────────────── firewalls ─────────────────────────

_add(Vendor(
    key="fortinet", label="Fortinet FortiGate", os="FortiOS", netmiko="fortinet", category="Firewalls",
    color="#da291c", short="FG", kind="fw", verbs=("get",), iface="fortinet", beta=True,
    backup=("show",),
    builtin=(
        "get system status", "get system performance status", "get hardware status", "get system interface physical",
        "get system arp", "get router info routing-table all", "get router info routing-table details",
        "get router info bgp summary", "get router info ospf neighbor", "get system ha status",
        "get vpn ipsec tunnel summary", "get system session status", "get system performance top",
        "get hardware nic", "get system ntp",
    ),
    health=("get system status", "get system performance status", "get hardware status",
            "get system interface physical"),
    volatile=(r"^\s*#(config-version|conf_file_ver|buildno|global_vdom)=",),
    weak_passwords=("fortinet",),
))
_add(Vendor(
    key="paloalto", label="Palo Alto Networks", os="PAN-OS", netmiko="paloalto_panos", category="Firewalls",
    color="#fa582d", short="PA", kind="fw", telnet=True, iface="panos", beta=True,
    backup=("show config running",),
    builtin=(
        "show system info", "show system resources", "show system environmentals", "show system disk-space",
        "show interface all", "show interface hardware", "show routing route", "show routing protocol bgp summary",
        "show routing protocol ospf neighbor", "show arp all", "show session info", "show high-availability state",
        "show counter global", "show clock", "show jobs all", "show log system", "show ntp",
        "show vpn ike-sa", "show vpn ipsec-sa",
    ),
    health=("show system info", "show system resources", "show system environmentals", "show interface all"),
    weak_passwords=("paloalto",),
))

# ───────────────────────── HPE / Aruba ─────────────────────────

_add(Vendor(
    key="aruba_cx", label="HPE Aruba CX", os="AOS-CX", netmiko="aruba_aoscx", category="Routers & switches",
    color="#ff8300", short="CX", iface="updown", beta=True,
    builtin=(
        "show version", "show clock", "show system", "show system resource-utilization", "show environment fan",
        "show environment power-supply", "show environment temperature", "show interface", "show interface brief",
        "show ip route", "show arp", "show mac-address-table", "show vlan", "show lldp neighbor-info",
        "show spanning-tree", "show lacp aggregates", "show ip ospf neighbors", "show bgp all summary",
        "show vsx status", "show logging", "show module", "show ntp",
    ),
    health=("show version", "show system resource-utilization", "show environment fan",
            "show environment power-supply", "show interface brief", "show logging -r"),
    volatile=(r"^\s*Current configuration:\s*$", r"^\s*!\s*Version ArubaOS-CX", r"^\s*!\s*export-password:"),
))
_add(Vendor(
    key="hp_procurve", label="HPE Aruba OS-Switch", os="ProCurve / OS-Switch", netmiko="hp_procurve",
    category="Routers & switches", color="#01a982", short="HP", telnet=True, enable=True, iface="updown", beta=True,
    builtin=(
        "show version", "show system", "show cpu", "show modules", "show system power-supply", "show system fans",
        "show system temperature", "show interfaces", "show interfaces brief", "show ip route", "show arp",
        "show mac-address", "show vlans", "show lldp info remote-device", "show spanning-tree", "show trunks",
        "show lacp", "show logging", "show time", "show power-over-ethernet", "show sntp",
    ),
    health=("show system", "show cpu", "show system power-supply", "show system fans",
            "show interfaces brief", "show logging -r"),
    volatile=(r"^\s*Running configuration:\s*$", r"^\s*;\s*\S+ Configuration Editor; Created on release"),
))

# ───────────────────────── others ─────────────────────────

_add(Vendor(
    key="nokia_sros", label="Nokia SR OS", os="7750 / 7250 / 7210", netmiko="nokia_sros",
    category="Service provider", color="#124191", short="NK", kind="router", telnet=True, iface="updown", beta=True,
    backup=("admin display-config", "admin show configuration"),
    builtin=(
        "show version", "show time", "show system information", "show system cpu", "show system memory-pools",
        "show system ntp", "show chassis", "show card", "show mda", "show port", "show lag",
        "show router interface", "show router route-table", "show router arp", "show router bgp summary",
        "show router ospf neighbor", "show router isis adjacency", "show router ldp session",
        "show router bfd session", "show service service-using", "show log log-id",
    ),
    health=("show version", "show system cpu", "show system memory-pools", "show chassis", "show port",
            "show log log-id 99 count 200"),
    volatile=(r"^\s*#\s*(Generated|Finished)\s+\w{3}\s+\w{3}\s+\d+", r"^\s*#\s*TiMOS-"),
))
_add(Vendor(
    key="dell_os10", label="Dell EMC", os="OS10", netmiko="dell_os10", category="Data centre",
    color="#007db8", short="DL", iface="cisco", beta=True,
    backup=("show running-configuration",),
    builtin=_CISCO_LIKE_SHOW + (
        "show system", "show environment", "show interface status", "show ip interface brief",
        "show port-channel summary", "show ip ospf neighbor", "show ip bgp summary", "show vlt",
        "show processes node-id", "show logging", "show uptime",
    ),
    health=("show version", "show system", "show environment", "show interface status"),
    volatile=(r"^\s*!\s*Version\s+\d", r"^\s*!\s*Last configuration change at"),
))
_add(Vendor(
    key="extreme", label="Extreme Networks", os="EXOS / Switch Engine", netmiko="extreme_exos",
    category="Routers & switches", color="#7b2cbf", short="EX", telnet=True, iface="updown", beta=True,
    backup=("show configuration",),
    builtin=(
        "show version", "show switch", "show cpu-monitoring", "show memory", "show fans", "show power",
        "show temperature", "show ports", "show vlan", "show iproute", "show iparp", "show fdb",
        "show lldp neighbors", "show sharing", "show ospf neighbor", "show bgp neighbor", "show log",
        "show stacking", "show slot",
    ),
    health=("show version", "show switch", "show cpu-monitoring", "show memory", "show fans", "show power",
            "show temperature", "show log messages memory-buffer"),
    volatile=(r"^\s*#\s*Configuration generated\b", r"^\s*#\s*Module devmgr configuration generated"),
))

CATEGORIES = ("Routers & switches", "Firewalls", "Data centre", "Service provider")


# ───────────────────────── helpers ─────────────────────────

def get(key: str) -> Vendor | None:
    return VENDORS.get((key or "").lower())


def label(key: str) -> str:
    """Human name for prompts and messages, e.g. 'Cisco NX-OS (Nexus)'."""
    v = get(key)
    return f"{v.label} ({v.os})" if v else (key or "unknown vendor")


def all_volatile() -> list[str]:
    out = []
    for v in VENDORS.values():
        for p in v.volatile:
            if p not in out:
                out.append(p)
    return out


def public_list() -> list[dict]:
    """What the web UI needs to show and pick vendors."""
    return [{"key": v.key, "label": v.label, "os": v.os, "category": v.category, "color": v.color,
             "short": v.short, "kind": v.kind, "telnet": v.telnet, "beta": v.beta,
             "read_verb": "/… print" if v.verb_rule == "routeros" else v.verbs[0],
             "example": (v.builtin or v.health or ("",))[0]}
            for v in VENDORS.values()]
