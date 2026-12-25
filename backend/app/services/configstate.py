# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

"""Who last edited a device, and is its running configuration saved?

Both are read in the same session as the config backup, with one extra read-only
command, and stored with the backup:

* Last edit: many systems print "Last configuration change at ... by <user>" in the
  configuration, or list commits. It is the *last* edit on the device; earlier edits
  between two backups may have been made by someone else.
* Unsaved: devices with a separate startup configuration lose edits that were not
  saved when they restart. NCM compares the running configuration with the saved one,
  or asks the device where it can answer that itself.

Nothing here can make a backup fail: when a device does not answer, the state is unknown.
"""
from __future__ import annotations

import json
import logging
import re
from collections import Counter
from difflib import SequenceMatcher

logger = logging.getLogger("ncm.configstate")

K_ENABLED = "backup.check_saved"      # "1" by default
MAX_LINES = 200

# The saved configuration as text, compared by NCM
STARTUP = {
    "cisco": "show startup-config",
    "cisco_nxos": "show startup-config",
    "cisco_asa": "show startup-config",
    "arista": "show startup-config | no-more",
    "ruijie": "show startup-config",
    "dell_os10": "show startup-configuration",
    "aruba_cx": "show startup-config",
    "h3c": "display saved-configuration",
}
# The device says itself whether something is unsaved: (command, unsaved, saved)
ASK = {
    "huawei": ("compare configuration", r"\bnot the same as\b", r"\bis the same as\b"),
    "hp_procurve": ("show config status", r"needs to be saved|has been changed|not the same|differs", r"\bsame as\b|has not been changed"),
    "nokia_sros": ("show system information", r"Changes Since Last Save\s*:\s*Yes", r"Changes Since Last Save\s*:\s*No"),
}
# A change is always permanent (commit, or written at once)
ALWAYS_SAVED = {"juniper", "cisco_xr", "paloalto", "fortinet", "mikrotik"}
COMMITS = {"juniper": "show system commit | no-more", "vyos": "show system commit", "ubiquiti": "show system commit"}

_BY = r"(?P<at>.+?)(?:\s+by\s+(?P<by>\S+))?\s*$"
_EDIT = {
    "cisco": re.compile(r"^!\s*Last configuration change at\s+" + _BY, re.M | re.I),
    "cisco_xr": re.compile(r"^!!\s*Last configuration change at\s+" + _BY, re.M | re.I),
    "dell_os10": re.compile(r"^!\s*Last configuration change at\s+" + _BY, re.M | re.I),
    "ruijie": re.compile(r"^!\s*Last configuration change at\s+" + _BY, re.M | re.I),
    "cisco_nxos": re.compile(r"^!\s*Running configuration last done at:\s*" + _BY, re.M | re.I),
    "huawei": re.compile(r"^!\s*Last configuration was updated at\s+" + _BY, re.M | re.I),
}
_COMMIT = re.compile(r"^\s*0\s+(?P<at>\d{4}-\d\d-\d\d.*?)\s+by\s+(?P<by>\S+)", re.M)
_REFUSED = re.compile(r"invalid input|unrecognized|unknown command|syntax error|incomplete command|ambiguous command|"
                      r"not authorized|authorization failed|permission denied|invalid command|wrong parameter|not present", re.I)

# Lines that differ between the two outputs without a real change
_NOISE = re.compile(r"^\s*(!.*|#.*|:.*|;.*|Using \d+ .*|Building configuration.*|Current configuration.*|Startup configuration.*|"
                    r"ntp clock-period .*|Cryptochecksum.*|end|return|exit|show (running|startup)-config.*|"
                    r"display (current|saved)-configuration.*|\S+[>#]|<[^>]+>)?\s*$", re.I)


def enabled(db) -> bool:
    from app.services import settings_store as store
    return store.get(db, K_ENABLED, "1") == "1"


def _lines(text: str) -> list[str]:
    """Configuration lines that count. Certificates are left out: IOS prints them in full in one
    configuration and as a file name in the other."""
    out, cert = [], False
    for raw in (text or "").splitlines():
        line = raw.rstrip()
        if re.match(r"^crypto pki certificate (chain|pool)\b", line):
            cert = True
            continue
        if cert:
            if not line or line[0].isspace() or line.strip() in ("quit", "!"):
                continue
            cert = False
        if len(line) > 1000 or not _NOISE.match(line):
            out.append(line)
    return out


def compare(saved: str, running: str) -> tuple[int, list[str]]:
    """(number of lines that differ, the lines). '+' is only in the running configuration: a restart loses it."""
    a, b = _lines(saved), _lines(running)
    if a == b:
        return 0, []
    i = 0                                      # the same lines at both ends need no comparison
    while i < min(len(a), len(b)) and a[i] == b[i]:
        i += 1
    j = 0
    while j < min(len(a), len(b)) - i and a[-1 - j] == b[-1 - j]:
        j += 1
    while i and b[i - 1][:1].isspace():        # keep the section heading above the first difference
        i -= 1
    i = max(0, i - 1)
    a, b = a[i:len(a) - j], b[i:len(b) - j]
    if len(a) * len(b) > 25_000_000:           # very different and very long: count, do not align
        only_a, only_b = Counter(a) - Counter(b), Counter(b) - Counter(a)
        return (only_a + only_b).total(), ["- " + x for x in only_a.elements()] + ["+ " + x for x in only_b.elements()]
    out, n, section = [], 0, None
    for tag, i1, i2, j1, j2 in SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if tag == "equal":
            continue
        n += (i2 - i1) + (j2 - j1)
        head = next((b[k] for k in range(min(j1, len(b) - 1), -1, -1) if b[k] and not b[k][0].isspace()), None) if b else None
        if head and head != section and j1 < len(b) and b[j1][:1].isspace():
            out.append("  " + head)
        section = head
        out += ["- " + x for x in a[i1:i2]] + ["+ " + x for x in b[j1:j2]]
    return n, out


def _masked(diff: list[str]) -> list[str]:
    """The lines without passwords and keys: this text is stored in the database."""
    from app.services.redact import mask
    body = mask("\n".join(x[2:] for x in diff)).split("\n")
    if len(body) != len(diff):                        # a key or certificate over several lines was cut out
        return ["  (not shown: the changed lines contain a key or certificate)"]
    return [d[:2] + b for d, b in zip(diff, body)]


def last_edit(vendor: str, running: str) -> dict:
    rx = _EDIT.get(vendor)
    head = "\n".join(x[:200] for x in (running or "")[:6000].splitlines()) if rx else ""
    m = rx.search(head) if rx else None
    return {"at": m.group("at").strip()[:60], "by": (m.group("by") or "")[:60] or None} if m else {}


def read(conn, vendor: str, running: str) -> dict:
    """The state of the device this session is connected to. {} = nothing known. Never raises."""
    vendor = (vendor or "").lower()
    out: dict = {}
    try:
        out.update(last_edit(vendor, running))
        if vendor in ALWAYS_SAVED:
            out["unsaved"] = False
        if vendor in COMMITS:
            m = _COMMIT.search("\n".join(x[:200] for x in (conn.send_command(COMMITS[vendor], read_timeout=30) or "")[:4000].splitlines()))
            if m:
                out.update(at=m.group("at").strip()[:60], by=m.group("by")[:60])
        elif vendor in ASK:
            cmd, bad, good = ASK[vendor]
            text = conn.send_command(cmd, read_timeout=60) or ""
            if re.search(bad, text, re.I):
                out["unsaved"] = True
            elif re.search(good, text, re.I):
                out["unsaved"] = False
            if vendor == "nokia_sros":
                by, at = re.search(r"User Last Modified\s*:\s*(\S+)", text), re.search(r"Time Last Modified\s*:\s*([^\n]+)", text)
                if at:
                    out.update(at=at.group(1).strip()[:60], by=by.group(1)[:60] if by else None)
        elif vendor in STARTUP:
            text = conn.send_command(STARTUP[vendor], read_timeout=90) or ""
            if _REFUSED.search(text[:300]) or len(_lines(text)) < 3:
                if re.search(r"startup-config is not present", text[:300], re.I):
                    out.update(unsaved=True, never_saved=True)
            else:
                n, diff = compare(text, running)
                out["unsaved"] = bool(n)
                if n:
                    out["lines"] = n
                    out["diff"] = _masked(diff[:MAX_LINES])
    except Exception as exc:
        logger.info("config state (%s): %s: %s", vendor, type(exc).__name__, exc)
    return out


def load(raw: str | None) -> dict:
    try:
        v = json.loads(raw or "{}")
        return v if isinstance(v, dict) else {}
    except ValueError:
        return {}


def supported(vendor: str) -> bool:
    v = (vendor or "").lower()
    return v in STARTUP or v in ASK or v in ALWAYS_SAVED


def overview(db) -> dict:
    """One row per enabled device, from its latest successful backup."""
    from sqlalchemy import func
    from app.models.backup import Backup
    from app.models.device import Device
    latest = db.query(func.max(Backup.id)).filter(Backup.status == "SUCCESS").group_by(Backup.device_id)
    last = {b.device_id: b for b in db.query(Backup).filter(Backup.id.in_(latest))}
    rows = []
    for d in db.query(Device).filter(Device.enabled.is_(True)).order_by(Device.hostname):
        b = last.get(d.id)
        s = load(b.state) if b else {}
        rows.append({"device_id": d.id, "hostname": d.hostname, "vendor": d.vendor, "site": d.site, "ip": d.management_ip,
                     "backup_id": b.id if b else None, "read_at": b.created_at.isoformat() if b and b.created_at else None,
                     "supported": supported(d.vendor), "by": s.get("by"), "at": s.get("at"), "unsaved": s.get("unsaved"),
                     "never_saved": bool(s.get("never_saved")), "lines": s.get("lines"), "diff": s.get("diff") or []})
    rows.sort(key=lambda r: (r["unsaved"] is not True, r["unsaved"] is not None, r["hostname"].lower()))
    return {"enabled": enabled(db), "devices": rows,
            "counts": {"unsaved": sum(r["unsaved"] is True for r in rows), "saved": sum(r["unsaved"] is False for r in rows),
                       "unknown": sum(r["unsaved"] is None for r in rows)}}
