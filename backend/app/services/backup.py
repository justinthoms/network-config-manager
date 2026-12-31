# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

import json
from pathlib import Path
from datetime import datetime
from app.services.diff import config_fingerprint, quick_stats

from app.core.config import settings
from app.models.backup import Backup
from app.services.network import SUPPORTED, connect, prepare_session, _UNSUPPORTED_RE, _paging_off
from app.services import alerts, configstate
from app.services import vendors as _vendors
from app.services.hostkeys import HostKeyChanged


def _arista_config(conn):
    """
    Arista EOS configuration backup.

    Uses Netmiko timing-based commands instead of prompt-pattern matching.
    This avoids failures when EOS changes the prompt during enable/config
    transitions or when the running-config output is large.
    """

    try:
        # Make sure we are in privileged EXEC mode.
        try:
            if not conn.check_enable_mode():
                conn.enable()
        except Exception:
            # Some Arista users are already privileged and do not require
            # an enable password.
            pass

        # Disable terminal paging.
        _paging_off(conn)

        # Get the complete running configuration. Wait for the prompt to come back
        # (fast); fall back to a timing read if the prompt cannot be matched.
        try:
            output = conn.send_command("show running-config | no-more", read_timeout=90,
                                       expect_string=r"[>#]\s*$")
        except Exception:
            output = conn.send_command_timing("show running-config | no-more", read_timeout=90, last_read=2.0)

        if not output:
            raise RuntimeError("Arista returned empty configuration output")

        # Remove obvious CLI echo/prompt noise only.
        lines = output.splitlines()

        cleaned = []
        for line in lines:
            stripped = line.strip()

            if stripped in (
                "show running-config | no-more",
                "terminal length 0",
            ):
                continue

            cleaned.append(line)

        output = "\n".join(cleaned).strip()

        if len(output) < 50:
            raise RuntimeError(
                f"Arista configuration output unexpectedly short: "
                f"{len(output)} bytes"
            )

        return output

    except Exception as exc:
        raise RuntimeError(f"Arista configuration collection failed: {exc}")


def _cisco_config(conn):
    """Cisco IOS / IOS-XE running configuration."""
    try:
        if not conn.check_enable_mode():
            conn.enable()
    except Exception:
        pass
    _paging_off(conn)
    output = conn.send_command("show running-config", read_timeout=90,
                               strip_prompt=False, strip_command=False)
    if not output or len(output.strip()) < 50:
        raise RuntimeError(f"Cisco configuration output unexpectedly short: {len(output or '')} bytes")
    return output


def _huawei_config(conn):
    conn.send_command("screen-length 0 temporary", read_timeout=10)
    return conn.send_command(
        "display current-configuration",
        read_timeout=60,
        strip_prompt=False,
        strip_command=False,
    )


def _juniper_config(conn):
    return conn.send_command(
        "show configuration | no-more | display set",
        read_timeout=60,
        strip_prompt=False,
        strip_command=False,
    )


def _clean(output: str, command: str) -> str:
    """Drop the echoed command and paging leftovers, keep everything else."""
    lines = (output or "").splitlines()
    while lines and (not lines[0].strip() or lines[0].strip() == command):
        lines.pop(0)
    return "\n".join(lines).strip()


def _generic_config(conn, vendor: str):
    """Configuration for vendors described in app/services/vendors.py.

    Tries each backup command of the vendor in order and keeps the first that
    returns a configuration (e.g. Nokia classic CLI, then MD-CLI)."""
    spec = _vendors.get(vendor)
    if spec is None:
        raise RuntimeError(f"Unsupported vendor: {vendor}")
    prepare_session(conn, vendor)
    errors = []
    for cmd in spec.backup:
        try:
            out = conn.send_command(cmd, read_timeout=180)
        except Exception as exc:
            errors.append(f"{cmd}: {type(exc).__name__}: {exc}")
            continue
        out = _clean(out, cmd)
        if len(out) < 40:
            errors.append(f"{cmd}: output too short ({len(out)} bytes)")
            continue
        if _UNSUPPORTED_RE.search(out[:400]):
            errors.append(f"{cmd}: the device did not accept the command")
            continue
        return out
    raise RuntimeError(f"{spec.label} configuration could not be read. " + "; ".join(errors))


def _get_config(device, conn):
    vendor = device.vendor.lower()
    if vendor == "arista":
        return _arista_config(conn)
    if vendor == "huawei":
        return _huawei_config(conn)
    if vendor == "juniper":
        return _juniper_config(conn)
    if vendor == "cisco":
        return _cisco_config(conn)
    return _generic_config(conn, vendor)


def _folder_name(device) -> str:
    """Hostname as a single safe folder name, so a hostname like '../x' cannot leave BACKUP_ROOT."""
    name = (device.hostname or "").replace("/", "_").replace("\\", "_").strip()
    return name if name not in ("", ".", "..") else f"device-{device.id}"


def run_backup(device, db):
    record = Backup(device_id=device.id, status="RUNNING")
    db.add(record)
    db.commit()
    conn = None
    try:
        vendor = device.vendor.lower()
        if vendor not in SUPPORTED:
            raise RuntimeError(f"Unsupported vendor: {vendor}")

        try:
            conn = connect(device, fast=True)
            output = _get_config(device, conn)
        except HostKeyChanged:
            raise
        except Exception as fast_exc:
            # Some older or slow devices need Netmiko's careful (slow) mode: retry once that way.
            if "Authentication" in type(fast_exc).__name__ or "uthentication failed" in str(fast_exc):
                raise
            try:
                if conn is not None:
                    conn.disconnect()
            except Exception:
                pass
            conn = connect(device, fast=False)
            output = _get_config(device, conn)
        if not output or len(output.strip()) < 20:
            raise RuntimeError("Configuration output is empty or unexpectedly short")
        output = output.strip()
        state = configstate.read(conn, vendor, output) if configstate.enabled(db) else {}

        now = datetime.now()
        directory = Path(settings.backup_root) / f"{now:%Y}" / f"{now:%m}" / f"{now:%d}" / _folder_name(device)
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / f"{now:%Y%m%d_%H%M%S}.conf"
        n = 2
        while path.exists():                  # two backups in the same second: never overwrite the first
            path = directory / f"{now:%Y%m%d_%H%M%S}_{n}.conf"
            n += 1
        path.write_text(output + "\n", encoding="utf-8")

        data = (output + "\n").encode("utf-8")
        record.status = "SUCCESS"
        record.file_path = str(path)
        record.size_bytes = len(data)
        record.sha256 = config_fingerprint(output)
        record.state = json.dumps(state) if state else None
        db.commit()

        # Was anything different from the previous successful backup?
        previous = (
            db.query(Backup)
            .filter(Backup.device_id == device.id, Backup.status == "SUCCESS", Backup.id != record.id)
            .order_by(Backup.id.desc())
            .first()
        )
        changed = previous is None or previous.sha256 != record.sha256

        # Telegram alerts (queued, never blocks)
        try:
            stats = None
            if changed and previous is not None and alerts.active(db):
                stats = quick_stats(Path(previous.file_path).read_text(encoding="utf-8", errors="replace"), output)
        except (OSError, TypeError):
            pass
        alerts.after_success(db, device, changed=changed, first=previous is None, stats=stats, state=state)

        # Optional AI security review of the change (background thread).
        if previous is not None and changed:
            try:
                from app.services.ai_review import auto_review_async
                auto_review_async(previous.id, record.id)
            except Exception:
                pass

        # Optional Google Drive copy (background thread, never blocks).
        try:
            from app.services.gdrive import auto_upload_async
            auto_upload_async(record.id)
        except Exception:
            pass

        # Optional OneDrive copy (background thread, never blocks).
        try:
            from app.services.onedrive import auto_upload_async as onedrive_auto_upload
            onedrive_auto_upload(record.id)
        except Exception:
            pass

        return {"success": True, "backup_id": record.id, "file_path": str(path),
                "bytes": len(data), "changed": changed}
    except Exception as exc:
        record.status = "FAILED"
        record.error = str(exc)
        db.commit()
        return {"success": False, "backup_id": record.id, "error": str(exc)}
    finally:
        if conn is not None:
            try:
                conn.disconnect()
            except Exception:
                pass
