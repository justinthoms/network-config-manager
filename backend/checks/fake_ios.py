# Copyright (c) 2026 Justin Thomas. Licensed under the MIT License (see LICENSE).
# Network Config Manager™ and NCM™ are trademarks of Justin Thomas.

"""A small Cisco-IOS-like switch on a real SSH port, for end-to-end tests of pushes."""
import re
import socket
import threading

import paramiko


class _Server(paramiko.ServerInterface):
    def __init__(self, sw):
        self.sw = sw

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED

    def check_auth_password(self, u, p):
        self.sw.logins.append((u, p))
        return paramiko.AUTH_SUCCESSFUL if (u, p) == self.sw.login else paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        return "password"

    def check_channel_pty_request(self, *a):
        return True

    def check_channel_shell_request(self, channel):
        return True


class FakeIOS:
    def __init__(self, ports: dict, login=("u", "device-pass"), reject=None):
        self.ports = {k: list(v) for k, v in ports.items()}
        self.login, self.reject, self.logins, self.commands, self.saves = login, reject, [], [], 0
        self.editor, self.startup = "justin", None
        self.startup = self.config()
        self.key = paramiko.RSAKey.generate(2048)
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(20)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def close(self):
        self.sock.close()

    def config(self):
        out = "Building configuration...\n\nCurrent configuration : 999 bytes\n!\n! Last configuration change at 19:31:02 IST Fri Dec 25 2026 by " + self.editor + "\n!\nversion 17.9\nhostname SW1\n!\n"
        for n, body in self.ports.items():
            out += f"interface {n}\n" + "".join(f" {x}\n" for x in body) + "!\n"
        return out + "end\n"

    def _accept(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._session, args=(c,), daemon=True).start()

    def _session(self, client):
        try:
            t = paramiko.Transport(client)
            t.add_server_key(self.key)
            t.start_server(server=_Server(self))
            ch = t.accept(20)
            if ch is None:
                return
            mode, iface, buf = "", None, ""
            prompt = lambda: "SW1" + mode + "#"  # noqa: E731
            ch.sendall("\r\n" + prompt())
            while True:
                data = ch.recv(4096).decode(errors="replace")
                if not data:
                    return
                buf += data.replace("\r", "\n")
                while "\n" in buf:
                    line, buf = buf.split("\n", 1)
                    cmd = line.strip()
                    out = ""
                    if cmd:
                        self.commands.append(cmd)
                        if self.reject and cmd == self.reject:
                            out = "% Invalid input detected at '^' marker.\n"
                        elif cmd.startswith("conf"):
                            mode, out = "(config)", "Enter configuration commands, one per line.  End with CNTL/Z.\n"
                        elif cmd == "end":
                            mode, iface = "", None
                        elif cmd == "exit" and not mode:
                            ch.close()
                            return
                        elif cmd == "exit":
                            mode, iface = ("(config)" if mode == "(config-if)" else ""), None
                        elif cmd.startswith("show start"):
                            out = self.startup.replace("Building configuration...\n\nCurrent configuration : 999 bytes", "Using 999 out of 33554432 bytes")
                        elif cmd.startswith("show run"):
                            out = self.config()
                        elif cmd.startswith("write"):
                            self.saves += 1
                            self.startup = self.config()
                            out = "Building configuration...\n[OK]\n"
                        elif mode and (m := re.match(r"default interface (\S+)", cmd)):
                            self.ports[m.group(1)] = []
                            out = f"Interface {m.group(1)} set to default configuration\n"
                        elif mode and (m := re.match(r"interface (\S+)", cmd)):
                            iface, mode = m.group(1), "(config-if)"
                            self.ports.setdefault(iface, [])
                        elif iface:
                            body = self.ports[iface]
                            if cmd == "no shutdown":
                                self.ports[iface] = [x for x in body if x != "shutdown"]
                            elif cmd not in body:
                                body.append(cmd)
                    ch.sendall((line + "\r\n" if cmd else "\r\n") + out.replace("\n", "\r\n") + prompt())
        except Exception:
            pass
        finally:
            client.close()
