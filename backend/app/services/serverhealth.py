# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

"""Health of the server NCM runs on: CPU, memory, storage, and NCM's own use.

A background thread takes a sample every minute and keeps the last 24 hours in
memory for the charts. Uses psutil when it is installed, otherwise /proc (Linux),
so it works in the Docker image without extra packages.
"""
from __future__ import annotations

import os
import shutil
import sys
import threading
import time
from collections import deque
from pathlib import Path

from app.core.timeutil import utcnow

try:
    import psutil  # type: ignore
except Exception:          # pragma: no cover - optional
    psutil = None

INTERVAL = 60
HISTORY = deque(maxlen=24 * 60)
WARN = {"cpu": 85, "memory": 85, "disk": 80}
CRIT = {"cpu": 95, "memory": 95, "disk": 90}
_started = False
_lock = threading.Lock()
_prev_cpu = None
_sizes = {"at": 0.0, "backups_bytes": None, "backup_files": None}
_BOOT = time.time()


def _proc_cpu_times():
    try:
        with open("/proc/stat") as fh:
            v = [int(x) for x in fh.readline().split()[1:]]
        idle = v[3] + (v[4] if len(v) > 4 else 0)
        return sum(v), idle
    except Exception:
        return None


def cpu_percent() -> float | None:
    """CPU use since the previous call (first call: over 0.25 s)."""
    global _prev_cpu
    if psutil is not None:
        try:
            first = _prev_cpu is None
            _prev_cpu = "psutil"
            return round(float(psutil.cpu_percent(interval=0.25 if first else None)), 1)
        except Exception:
            pass
    a = _proc_cpu_times()
    if a is None:
        return None
    if not isinstance(_prev_cpu, tuple):
        time.sleep(0.25)
        b = _proc_cpu_times()
        prev, a = a, b
    else:
        prev = _prev_cpu
    _prev_cpu = a
    dt, di = a[0] - prev[0], a[1] - prev[1]
    return round(100.0 * (dt - di) / dt, 1) if dt > 0 else 0.0


def memory() -> dict:
    if psutil is not None:
        try:
            m, s = psutil.virtual_memory(), psutil.swap_memory()
            return {"total": m.total, "used": m.total - m.available, "percent": round(m.percent, 1),
                    "swap_total": s.total, "swap_used": s.used}
        except Exception:
            pass
    try:
        info = {}
        with open("/proc/meminfo") as fh:
            for line in fh:
                k, v = line.split(":", 1)
                info[k] = int(v.split()[0]) * 1024
        total, avail = info["MemTotal"], info.get("MemAvailable", info.get("MemFree", 0))
        return {"total": total, "used": total - avail, "percent": round(100 * (total - avail) / total, 1),
                "swap_total": info.get("SwapTotal", 0), "swap_used": info.get("SwapTotal", 0) - info.get("SwapFree", 0)}
    except Exception:
        return {"total": None, "used": None, "percent": None}


def _proc_rss() -> int | None:
    if psutil is not None:
        try:
            return psutil.Process().memory_info().rss
        except Exception:
            pass
    try:
        with open("/proc/self/status") as fh:
            for line in fh:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) * 1024
    except Exception:
        return None


def _uptime() -> int | None:
    if psutil is not None:
        try:
            return int(time.time() - psutil.boot_time())
        except Exception:
            pass
    try:
        with open("/proc/uptime") as fh:
            return int(float(fh.read().split()[0]))
    except Exception:
        return None


def _paths() -> dict:
    from app.core.config import settings
    out = {"Backups": Path(settings.backup_root)}
    url = settings.database_url or ""
    if url.startswith("sqlite:///"):
        out["Database"] = Path(url.replace("sqlite:///", "", 1)).parent
    return out


def _db_bytes() -> int | None:
    from app.core.config import settings
    url = settings.database_url or ""
    if url.startswith("sqlite:///"):
        p = Path(url.replace("sqlite:///", "", 1))
        try:
            return sum(f.stat().st_size for f in p.parent.glob(p.name + "*") if f.is_file())
        except Exception:
            return None
    return None


def _walk_sizes():
    """Size of the backup folder; walked in the background at most every 30 minutes."""
    from app.core.config import settings
    total = files = 0
    for root, _dirs, names in os.walk(settings.backup_root):
        for n in names:
            try:
                total += os.path.getsize(os.path.join(root, n))
                files += 1
            except OSError:
                pass
    _sizes.update(at=time.time(), backups_bytes=total, backup_files=files)


def disks() -> list[dict]:
    seen, out = {}, []
    for label, p in _paths().items():
        try:
            p.mkdir(parents=True, exist_ok=True)
            u = shutil.disk_usage(p)
            dev = os.stat(p).st_dev
        except Exception:
            continue
        if dev in seen:
            seen[dev]["holds"].append(label)
            continue
        used = u.total - u.free                     # includes space reserved for root, as it is not free for NCM
        d = {"path": str(p), "holds": [label], "total": u.total, "used": used, "free": u.free,
             "percent": round(100 * used / u.total, 1) if u.total else None}
        seen[dev] = d
        out.append(d)
    return out


def _level(kind, v):
    if v is None:
        return "unknown"
    return "critical" if v >= CRIT[kind] else "warning" if v >= WARN[kind] else "ok"


def sample() -> dict:
    cpu = cpu_percent()
    mem = memory()
    ds = disks()
    try:
        load = os.getloadavg()
    except (OSError, AttributeError):
        load = None
    return {"at": utcnow().isoformat(), "cpu": cpu, "memory": mem.get("percent"),
            "disk": max((d["percent"] or 0) for d in ds) if ds else None, "_mem": mem, "_disks": ds, "_load": load}


def _loop():
    while True:
        try:
            s = sample()
            HISTORY.append({k: s[k] for k in ("at", "cpu", "memory", "disk")})
            if time.time() - _sizes["at"] > 1800:
                _walk_sizes()
        except Exception:
            pass
        time.sleep(INTERVAL)


def start():
    global _started
    with _lock:
        if _started:
            return
        _started = True
    threading.Thread(target=_loop, name="ncm-serverhealth", daemon=True).start()


def view(show_paths: bool) -> dict:
    start()
    s = sample()
    mem, ds = s["_mem"], s["_disks"]
    if _sizes["backups_bytes"] is None:
        threading.Thread(target=_walk_sizes, daemon=True).start()
    cpus = os.cpu_count()
    # CPU: the average of the last five minutes, so a short burst is not a warning
    recent = [x["cpu"] for x in list(HISTORY)[-5:] if x.get("cpu") is not None]
    cpu_avg = round(sum(recent) / len(recent), 1) if len(recent) >= 3 else None
    st = {"cpu": _level("cpu", cpu_avg), "memory": _level("memory", s["memory"]),
          "disk": _level("disk", s["disk"])}
    rank = ["unknown", "ok", "warning", "critical"]
    overall = max(st.values(), key=rank.index)
    issues = []
    for d in ds:
        lv = _level("disk", d["percent"])
        if lv != "ok":
            issues.append({"level": lv, "msg": f"Disk {d['percent']}% full ({', '.join(d['holds'])}). "
                           "Lower the backup retention or add disk space before backups start failing."})
    if st["memory"] != "ok" and s["memory"] is not None:
        issues.append({"level": st["memory"], "msg": f"Memory {s['memory']}% used."})
    if st["cpu"] not in ("ok", "unknown"):
        issues.append({"level": st["cpu"], "msg": f"CPU {cpu_avg}% busy on average over the last five minutes."})
    hist = list(HISTORY)
    return {
        "status": overall if overall != "unknown" else "ok", "levels": st, "issues": issues,
        "cpu": {"percent": s["cpu"], "avg5": cpu_avg, "cores": cpus, "load": [round(x, 2) for x in s["_load"]] if s["_load"] else None},
        "memory": mem,
        "disks": [{**d, "path": d["path"] if show_paths else None} for d in ds],
        "ncm": {"process_rss": _proc_rss(), "db_bytes": _db_bytes(), "backups_bytes": _sizes["backups_bytes"],
                "backup_files": _sizes["backup_files"], "python": sys.version.split()[0],
                "running_for": int(time.time() - _BOOT), "psutil": psutil is not None},
        "uptime": _uptime(), "thresholds": {"warn": WARN, "crit": CRIT},
        "history": hist[-24 * 60:], "interval": INTERVAL, "at": s["at"],
    }
