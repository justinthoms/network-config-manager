# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

"""Known vulnerabilities (CVE) and end of support, per software version.

Off until an admin turns it on, because it needs the internet: NCM asks the US National
Vulnerability Database (NVD) about each software version in the inventory, and
endoflife.date about each release train. Only the product and version are sent, never a
hostname, IP or serial number.

A CVE listed here means "NVD says this version is affected". Whether a device is really
exposed depends on its model and on the features in use, and "none known" is not proof of
safety, so the page says so. Hardware end-of-support dates are not public for all vendors:
an admin enters them per model.
"""
from __future__ import annotations

import hashlib
import logging
import re
import threading
import time
from datetime import date
from urllib.parse import quote

import httpx

from app.core.timeutil import utcnow
from app.services import settings_store as store

logger = logging.getLogger("ncm.vulns")

NVD = "https://services.nvd.nist.gov/rest/json"
EOL = "https://endoflife.date/api/v1/products/"
K_ENABLED, K_KEY, K_LAST, K_MODELS, K_EOL = "vulns.enabled", "vulns.nvd_key", "vulns.last_run", "vulns.model_eol", "vulns.eol"
MAX_AGE_DAYS = 7
MAX_CVES = 300
SOON_DAYS = 365
# NVD allows 5 requests in 30 seconds, 50 with a key
PAUSE, PAUSE_KEY = 6.5, 0.8
EOL_PRODUCT = {"ios_xe": "cisco-ios-xe", "fortios": "fortios", "pan-os": "panos", "routeros": "routeros"}
_SEV = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}


# ───────────────────────── version → product name in NVD ─────────────────────────

def _q(s: str) -> str:
    """Quote a CPE 2.3 component."""
    return re.sub(r"([^a-z0-9._\-])", r"\\\1", s.lower())


def product(vendor: str, version: str | None):
    """(NVD vendor, NVD product, version, update), or None when NVD cannot be asked about this vendor."""
    v, text = (vendor or "").lower(), (version or "").strip()
    m = re.search(r"\d[\w.()\-:]*", text)
    if not m:
        return None
    ver = m.group(0).rstrip(".,)") + (")" if m.group(0).endswith(")") else "")
    if v == "cisco":
        major = int(re.match(r"\d+", ver).group(0))
        if major >= 16:
            ver = ".".join(re.sub(r"^0+(?=\d)", "", p) for p in ver.split("."))     # 16.09.04 = 16.9.4
            return "cisco", "ios_xe", ver, "*"
        return ("cisco", "ios", ver, "*") if "(" in ver else None
    if v == "cisco_nxos":
        return "cisco", "nx-os", ver, "*"
    if v == "cisco_xr":
        return "cisco", "ios_xr", ver, "*"
    if v == "cisco_asa":
        return "cisco", "adaptive_security_appliance_software", re.sub(r"[()]+", ".", ver).strip("."), "*"
    if v == "juniper":
        j = re.match(r"(\d+\.\d+)([RXFB]\d+[\w\-]*)", ver, re.I)
        return ("juniper", "junos", j.group(1), j.group(2).lower()) if j else None
    if v == "arista":
        return "arista", "eos", ver, "*"
    if v == "fortinet":
        return "fortinet", "fortios", re.match(r"[\d.]+", ver).group(0).strip("."), "*"
    if v == "paloalto":
        base, _, fix = ver.partition("-")
        return "paloaltonetworks", "pan-os", base, fix or "-"
    if v == "mikrotik":
        return "mikrotik", "routeros", re.match(r"[\d.]+", ver).group(0).strip("."), "*"
    if v == "aruba_cx":
        return "arubanetworks", "arubaos-cx", ver, "*"
    if v == "dell_os10":
        return "dell", "smartfabric_os10", ver, "*"
    return None


def cpe(p) -> str:
    ven, prod, ver, upd = p
    return f"cpe:2.3:o:{_q(ven)}:{_q(prod)}:{_q(ver)}:{upd if upd in ('*', '-') else _q(upd)}:*:*:*:*:*:*"


def _ck(name: str) -> str:
    return "vulns.cpe." + hashlib.sha256(name.encode()).hexdigest()[:24]


# ───────────────────────── reading ─────────────────────────

class _Limited(RuntimeError):
    pass


def _get(client, url, params=None, headers=None):
    for wait in (12, 30, 60, None):
        r = client.get(url, params=params, headers=headers)
        if r.status_code not in (403, 429, 503):
            r.raise_for_status()
            return r.json()
        if wait is None:
            raise _Limited(f"{httpx.URL(url).host} refused the request ({r.status_code}): too many requests, or the API key is wrong")
        time.sleep(wait)


def parse_cve(c: dict) -> dict:
    score = sev = None
    metrics = c.get("metrics") or {}
    for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        ms = sorted(metrics.get(k) or [], key=lambda m: m.get("type") != "Primary")
        if ms:
            d = ms[0].get("cvssData") or {}
            score, sev = d.get("baseScore"), d.get("baseSeverity") or ms[0].get("baseSeverity")
            break
    text = next((d.get("value", "") for d in c.get("descriptions") or [] if d.get("lang") == "en"), "")
    sev = str(sev or "").upper()
    return {"id": str(c.get("id") or "")[:40], "score": score if isinstance(score, (int, float)) else None,
            "severity": sev if sev in _SEV else None, "exploited": bool(c.get("cisaExploitAdd")),
            "published": str(c.get("published") or "")[:10], "text": " ".join(text.split())[:320]}


def fetch_cves(client, name: str, key: str | None, pause=None) -> dict:
    pause = pause or (lambda: time.sleep(PAUSE_KEY if key else PAUSE))
    headers = {"apiKey": key} if key else {}
    items, start, total = [], 0, 0
    while True:
        # isVulnerable and noRejected are flags without a value
        try:
            j = _get(client, f"{NVD}/cves/2.0?cpeName={quote(name, safe=':*')}&isVulnerable&noRejected"
                             f"&resultsPerPage=2000&startIndex={start}", headers=headers)
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code != 404:
                raise
            j = {}                             # NVD answers 404 for a name it cannot use
        got = j.get("vulnerabilities") or []
        items += [parse_cve(x.get("cve") or {}) for x in got]
        total = j.get("totalResults") or len(items)
        start += len(got)
        pause()
        if not got or start >= total:
            break
    known = True
    if not items:                              # nothing found: does NVD know this version at all?
        j = _get(client, f"{NVD}/cpes/2.0", params={"cpeMatchString": name, "resultsPerPage": 1}, headers=headers)
        known = bool(j.get("totalResults"))
        pause()
    items.sort(key=lambda x: (not x["exploited"], -(x["score"] or 0), x["id"] or ""))
    return {"cpe": name, "known": known, "total": total, "checked_at": utcnow().isoformat(), "cves": items[:MAX_CVES],
            "counts": {s: sum(1 for x in items if x["severity"] == s) for s in _SEV},
            "exploited": sum(1 for x in items if x["exploited"])}


def fetch_eol(client, slug: str) -> list[dict]:
    j = _get(client, EOL + slug + "/")
    rel = ((j.get("result") or {}).get("releases")) or []
    return [{"name": str(r.get("name")), "eol": r.get("eolFrom"), "is_eol": bool(r.get("isEol"))} for r in rel]


def train(releases: list[dict], version: str) -> dict | None:
    """The release train a version belongs to: 7.2.8 → 7.2 (the longest match)."""
    best = None
    for r in releases or []:
        n = r["name"].lower()
        if (version == n or version.startswith(n + ".")) and (best is None or len(n) > len(best["name"])):
            best = r
    return best


# ───────────────────────── run ─────────────────────────

_state = {"running": False, "finished_at": None}
_lock = threading.Lock()


def _local():
    with _lock:
        return dict(_state)


def state() -> dict:
    s = _local()
    if s["running"]:
        return s
    from app.services import runstate
    return runstate.running("vulns") or s


def enabled(db) -> bool:
    return store.get(db, K_ENABLED, "0") == "1"


def versions(db) -> dict:
    """cpe name → product, for every version in the inventory."""
    from app.services.inventory import device_rows
    out = {}
    for r in device_rows(db):
        p = product(r["vendor"], r["version"])
        if p:
            out[cpe(p)] = p
    return out


def refresh() -> dict:
    """Ask NVD and endoflife.date again, in the background."""
    from app.core.database import SessionLocal
    from app.services import runstate
    if runstate.running("vulns"):
        raise RuntimeError("A vulnerability check is already running")
    db = SessionLocal()
    try:
        todo = versions(db)
        key = store.get_secret(db, K_KEY)
    finally:
        db.close()
    with _lock:
        if _state["running"]:
            raise RuntimeError("A vulnerability check is already running")
        _state.update(running=True, total=len(todo), done=0, failed=0, error=None, started_at=utcnow().isoformat(), finished_at=None)
    runstate.publish("vulns", _local)

    def work():
        s = SessionLocal()
        try:
            with httpx.Client(timeout=60, headers={"User-Agent": "NetworkConfigManager"}) as client:
                eol = store.get_json(s, K_EOL) or {}
                for slug in sorted({EOL_PRODUCT[p[1]] for p in todo.values() if p[1] in EOL_PRODUCT}):
                    try:
                        eol[slug] = fetch_eol(client, slug)
                    except Exception as exc:
                        logger.info("endoflife %s: %s", slug, exc)
                        with _lock:
                            _state["error"] = f"endoflife.date: {type(exc).__name__}"
                store.set_json(s, K_EOL, eol)
                for name in todo:
                    err = None
                    try:
                        store.set_json(s, _ck(name), fetch_cves(client, name, key))
                    except _Limited as exc:
                        err = str(exc)
                    except Exception as exc:
                        s.rollback()
                        err = f"NVD: {type(exc).__name__}"
                        logger.info("nvd %s: %s", name, exc)
                    with _lock:
                        _state["done"] += 1
                        if err:
                            _state["failed"] += 1
                            _state["error"] = err
                    if err and _state["failed"] >= 3 and _state["failed"] == _state["done"]:
                        break                              # no internet: do not wait for every version
            if not todo or _state["failed"] < len(todo):
                store.set(s, K_LAST, utcnow().isoformat())
        except Exception:
            logger.exception("Vulnerability check failed")
            with _lock:
                _state["error"] = "The check stopped because of an error; see the NCM log"
        finally:
            s.close()
            with _lock:
                _state.update(running=False, finished_at=utcnow().isoformat())
            runstate.flush("vulns", _local)

    threading.Thread(target=work, name="ncm-vulns", daemon=True).start()
    return state()


def refresh_if_due():
    """Called once a day by the process that runs the schedules."""
    from datetime import datetime, timedelta
    from app.core.database import SessionLocal
    db = SessionLocal()
    try:
        if not enabled(db):
            return
        last = store.get(db, K_LAST)
        if last and datetime.fromisoformat(last) > utcnow() - timedelta(days=MAX_AGE_DAYS):
            return
    finally:
        db.close()
    try:
        refresh()
    except RuntimeError:
        pass


# ───────────────────────── view ─────────────────────────

def _when(day: str | None, is_eol: bool = False):
    """'ended' | 'soon' | 'ok' | None for an end-of-support date."""
    try:
        d = date.fromisoformat(day or "")
    except ValueError:
        return "ended" if is_eol else None
    left = (d - utcnow().date()).days
    return "ended" if left < 0 else "soon" if left <= SOON_DAYS else "ok"


def model_key(vendor: str, model: str | None) -> str:
    return f"{(vendor or '').lower()}|{(model or '').strip().lower()}"


def view(db) -> dict:
    from app.services.inventory import device_rows
    eol, models = store.get_json(db, K_EOL) or {}, store.get_json(db, K_MODELS) or {}
    cache, sw, hw, devices = {}, {}, {}, []
    for r in device_rows(db):
        p = product(r["vendor"], r["version"])
        name = cpe(p) if p else None
        if name and name not in cache:
            cache[name] = store.get_json(db, _ck(name))
        d = cache.get(name) if name else None
        status = ("no_version" if not r["version"] else "not_covered" if not p else "not_checked" if not d
                  else "unknown_version" if not d["known"] else "checked")
        t = train(eol.get(EOL_PRODUCT.get(p[1], "")), p[2]) if p else None
        k = (r["vendor"], r["version"] or "")
        g = sw.get(k)
        if g is None:
            g = sw[k] = {"vendor": r["vendor"], "version": r["version"], "product": p[1] if p else None, "status": status, "devices": [],
                         "counts": (d or {}).get("counts") or {}, "total": (d or {}).get("total") or 0, "exploited": (d or {}).get("exploited") or 0,
                         "checked_at": (d or {}).get("checked_at"), "key": _ck(name)[10:] if d else None,
                         "support": {"train": t["name"], "until": t["eol"], "state": _when(t["eol"], t["is_eol"])} if t else None}
        g["devices"].append(r["hostname"])
        if r["model"]:
            mk = model_key(r["vendor"], r["model"])
            e = models.get(mk) or {}
            h = hw.setdefault(mk, {"vendor": r["vendor"], "model": r["model"], "devices": [], "until": e.get("until"),
                                   "note": e.get("note"), "state": _when(e.get("until"))})
            h["devices"].append(r["hostname"])
        devices.append(g)
    software = sorted(sw.values(), key=lambda g: (-g["exploited"], -g["counts"].get("CRITICAL", 0), -g["counts"].get("HIGH", 0),
                                                  -g["total"], g["vendor"], g["version"] or ""))
    order = {"ended": 0, "soon": 1, "ok": 2, None: 3}
    return {"enabled": enabled(db), "has_key": bool(store.get(db, K_KEY)), "last_run": store.get(db, K_LAST), "run": state(),
            "software": software, "hardware": sorted(hw.values(), key=lambda h: (order[h["state"]], h["until"] or "", h["model"])),
            "counts": {"exploited": sum(1 for g in devices if g["exploited"]), "critical": sum(1 for g in devices if g["counts"].get("CRITICAL")),
                       "support_ended": len({x for g in software if (g["support"] or {}).get("state") == "ended" for x in g["devices"]}
                                            | {x for h in hw.values() if h["state"] == "ended" for x in h["devices"]}),
                       "not_covered": sum(1 for g in devices if g["status"] in ("not_covered", "no_version", "unknown_version"))}}


def detail(db, key: str) -> dict | None:
    return store.get_json(db, "vulns.cpe." + key) if re.fullmatch(r"[0-9a-f]{24}", key) else None
