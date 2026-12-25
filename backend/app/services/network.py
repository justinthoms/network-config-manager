# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

from netmiko import ConnectHandler

from app.core.crypto import decrypt_secret
from app.services import hostkeys
from app.services import vendors as _vendors

# vendor key -> Netmiko device type (SSH). See app/services/vendors.py.
SUPPORTED = {k: v.netmiko for k, v in _vendors.VENDORS.items()}

# Original vendors that use an enable step and "terminal length 0" paging.
_ENABLE_VENDORS = ("arista", "cisco")

PROTOCOLS = ("ssh", "telnet")


def _protocol(device) -> str:
    p = (getattr(device, "protocol", "ssh") or "ssh").lower()
    return p if p in PROTOCOLS else "ssh"


def netmiko_params(device, fast: bool = True) -> dict:
    """Connection kwargs for Netmiko, for SSH or Telnet. One place, so every
    code path (test, backup, live commands) connects the same way."""
    vendor = (device.vendor or "").lower()
    proto = _protocol(device)
    spec = _vendors.get(vendor)
    if proto == "telnet" and spec is not None and not spec.telnet:
        raise ValueError(f"{spec.label} does not support Telnet in NCM. Use SSH.")
    device_type = SUPPORTED[vendor] + ("_telnet" if proto == "telnet" else "")
    port = device.ssh_port or (23 if proto == "telnet" else 22)
    pw = decrypt_secret(device.password_encrypted)
    return dict(device_type=device_type, host=device.management_ip, username=device.username,
                password=pw, secret=pw, port=port,
                timeout=30, conn_timeout=15, auth_timeout=20, banner_timeout=20, fast_cli=fast,
                global_delay_factor=1 if fast else 2)


def connect(device, fast: bool = True):
    """Open a session to a device. Every connection goes through here, so the host key is always checked."""
    return hostkeys.connect(ConnectHandler, device, netmiko_params(device, fast=fast))


def _paging_off(conn):
    """'terminal length 0' waiting for the prompt (fast), with the old timing read as fallback."""
    try:
        conn.send_command("terminal length 0", expect_string=r"[>#]\s*$", read_timeout=10)
    except Exception:
        conn.send_command_timing("terminal length 0", read_timeout=10)


def prepare_session(conn, vendor: str):
    """After login: privileged mode and paging off, so long outputs come back whole.

    Netmiko already turns paging off for most drivers; the vendor entry adds
    what Netmiko does not do."""
    vendor = (vendor or "").lower()
    spec = _vendors.get(vendor)
    if vendor == "huawei":
        conn.send_command("screen-length 0 temporary", read_timeout=10)
        return
    if vendor in _ENABLE_VENDORS or (spec is not None and spec.enable):
        try:
            if not conn.check_enable_mode():
                conn.enable()
        except Exception:
            pass
    if vendor in _ENABLE_VENDORS:
        _paging_off(conn)
    for cmd in (spec.paging if spec else ()):
        try:
            conn.send_command_timing(cmd, read_timeout=10)
        except Exception:
            pass


def test_connection(device):
    vendor = (device.vendor or "").lower()

    if vendor not in SUPPORTED:
        return {
            "success": False,
            "message": f"Unsupported vendor: {vendor}",
        }

    conn = None
    try:
        conn = connect(device)

        prompt = conn.find_prompt()

        # Vendors whose backups need privileged EXEC mode: test that privilege
        # here as well. Huawei and Juniper do not use enable.
        spec = _vendors.get(vendor)
        if vendor in _ENABLE_VENDORS or (spec is not None and spec.enable):
            try:
                conn.enable()
            except Exception:
                pass
            prompt = conn.find_prompt()

        return {
            "success": True,
            "message": "SSH connection successful",
            "prompt": prompt,
            "vendor": vendor,
            "host": device.management_ip,
            "port": device.ssh_port,
        }

    except hostkeys.HostKeyChanged as exc:
        return {"success": False, "message": str(exc), "host_key_changed": True, "vendor": vendor,
                "host": device.management_ip, "port": device.ssh_port}

    except Exception as exc:
        return {
            "success": False,
            "message": f"{type(exc).__name__}: {str(exc) or repr(exc)}",
            "vendor": vendor,
            "host": device.management_ip,
            "port": device.ssh_port,
        }

    finally:
        if conn is not None:
            try:
                conn.disconnect()
            except Exception:
                pass


# ───────────────────────── read-only live commands ─────────────────────────
import re as _re

_READ_VERB = {k: v.verbs for k, v in _vendors.VENDORS.items() if v.verb_rule == "verb"}
_PIPE_OK = {"match", "except", "count", "last", "no-more", "display", "find", "include", "exclude",
            "begin", "section", "i", "e", "b", "s", "inc", "exc", "grep", "json", "nz", "trim"}
_BLOCKED = _re.compile(r"\b(reload|reboot|reset|delete|erase|format|write|save|copy|request|configure|"
                       r"system-view|commit|clear|debug|undo|shutdown|restart|start|rollback|load|"
                       r"terminal\s+monitor|monitor|ping|traceroute|telnet|ssh|scp|ftp|tftp|bash|"
                       r"file|set|edit|enable)\b", _re.IGNORECASE)


class LiveCommandError(ValueError):
    pass


def validate_show_command(vendor: str, command: str) -> str:
    cmd = " ".join((command or "").split())
    vendor = (vendor or "").lower()
    if not cmd or len(cmd) > 200:
        raise LiveCommandError("Command is empty or too long")
    if any(ch in cmd for ch in (";", ">", "`", "$(", "\n", "&&")):
        raise LiveCommandError("Command contains characters that are not allowed")
    spec = _vendors.get(vendor)
    if spec is not None and spec.verb_rule == "routeros":
        return _validate_routeros(cmd)
    verbs = _READ_VERB.get(vendor)
    if not verbs:
        raise LiveCommandError(f"Unsupported vendor: {vendor}")
    parts = [p.strip() for p in cmd.split("|")]
    if parts[0].split()[0].lower() not in verbs:
        raise LiveCommandError(f"Only read-only '{verbs[0]}' commands are allowed on {vendor}")
    # 'display'/'show' themselves are fine; check the rest of the main command
    if _BLOCKED.search(" ".join(parts[0].split()[1:])):
        raise LiveCommandError("This command is not allowed")
    for p in parts[1:]:
        if not p or p.split()[0].lower() not in _PIPE_OK:
            raise LiveCommandError(f"Output filter '| {p}' is not allowed")
    return cmd


_ROS_WORD = _re.compile(r"^[a-z0-9][a-z0-9\-]*$")


def _validate_routeros(cmd: str) -> str:
    """MikroTik RouterOS: '/menu sub-menu print [args]' only."""
    if "|" in cmd:
        raise LiveCommandError("RouterOS commands do not use '|' filters here")
    if not cmd.startswith("/"):
        raise LiveCommandError("RouterOS commands start with '/', for example '/interface print'")
    words = cmd.split()
    path = [w for w in words[0].strip("/").split("/") if w]
    menu = path + []
    i = 1
    while i < len(words) and words[i] != "print":
        menu.append(words[i]); i += 1
    if i >= len(words) or words[i] != "print":
        raise LiveCommandError("Only read-only RouterOS 'print' commands are allowed, for example '/ip route print'")
    if not menu or not all(_ROS_WORD.match(w) for w in menu):
        raise LiveCommandError("This command is not allowed")
    if _BLOCKED.search(" ".join(menu)) or any(w in ("export", "user", "file") for w in menu):
        raise LiveCommandError("This command is not allowed")
    args = " ".join(words[i + 1:])
    if _re.search(r"\b(file|to|interval|follow|follow-only)\s*=", args) or _re.search(r"\b(follow|follow-only)\b", args):
        raise LiveCommandError("These print options are not allowed")
    return cmd


def _live(vendor: str, cmd: str) -> str:
    spec = _vendors.get(vendor)
    suffix = spec.live_suffix if spec else ""
    if suffix and suffix.strip() not in cmd:
        return cmd + suffix
    return cmd


def run_show_command(device, command: str, max_chars: int = 20000) -> str:
    vendor = (device.vendor or "").lower()
    cmd = _live(vendor, validate_show_command(vendor, command))
    conn = None
    try:
        conn = connect(device)
        prepare_session(conn, vendor)
        out = conn.send_command(cmd, read_timeout=60)
        return out if len(out) <= max_chars else out[:max_chars] + "\n<OUTPUT TRUNCATED>"
    finally:
        if conn is not None:
            try:
                conn.disconnect()
            except Exception:
                pass


_UNSUPPORTED_RE = _re.compile(
    r"(Error:\s*(Unrecognized|Wrong parameter|Incomplete|Too many)|syntax error|unknown command|"
    r"% ?Invalid input|% ?Incomplete command|% ?Ambiguous command|error: command is not valid|"
    r"bad command name|expected end of command|no such item|Unknown action|command parse error|"
    r"Invalid syntax|Unknown command|Invalid command|MINOR: CLI|Error: Unrecognized command|% ?Unknown command|"
    r"%\s*Invalid parameter)",
    _re.IGNORECASE)


def run_show_commands(device, commands: list[str], max_chars: int = 60000, max_chars_for: dict | None = None) -> dict:
    """Run several read-only commands in ONE SSH session.

    Returns {"prompt": str, "results": [{"command", "output", "ok", "error"}]}.
    A command the device does not know is reported as ok=False instead of
    failing the whole run. Connection errors raise.
    """
    vendor = (device.vendor or "").lower()
    checked = []
    for c in commands:
        try:
            checked.append((c, validate_show_command(vendor, c), None))
        except LiveCommandError as exc:
            checked.append((c, None, str(exc)))
    conn = None
    try:
        conn = connect(device)
        prepare_session(conn, vendor)
        prompt = conn.find_prompt()
        results = []
        for original, cmd, err in checked:
            if err:
                results.append({"command": original, "output": "", "ok": False, "error": err})
                continue
            run = _live(vendor, cmd)
            try:
                out = conn.send_command(run, read_timeout=90)
            except Exception as exc:
                results.append({"command": cmd, "output": "", "ok": False,
                                "error": f"{type(exc).__name__}: {exc}"})
                continue
            limit = (max_chars_for or {}).get(original, max_chars)
            if len(out) > limit:
                out = out[:limit] + "\n<OUTPUT TRUNCATED>"
            bad = _UNSUPPORTED_RE.search(out[:400])
            results.append({"command": cmd, "output": out, "ok": not bad,
                            "error": "Command not supported on this device" if bad else None})
        return {"prompt": prompt, "results": results}
    finally:
        if conn is not None:
            try:
                conn.disconnect()
            except Exception:
                pass
