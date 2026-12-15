"""Tiny fake Cisco CUBE SSH server for tests (paramiko). Login: admin / secret."""
import socket
import threading

import paramiko

SHOW_VERSION = (
    "Cisco IOS XE Software, Version 17.09.04a\r\n"
    "Cisco IOS Software [Cupertino], C8000V Software (X86_64_LINUX_IOSD-UNIVERSALK9-M), Version 17.9.4a\r\n"
    "cisco C8000V (VXE) processor (revision VXE) with 2 CPUs\r\n"
    "CUBE1 uptime is 3 weeks, 2 days, 4 hours, 11 minutes"
)
PROMPT = "CUBE1#"


def _answer(cmd):
    if cmd == "show version":
        return SHOW_VERSION
    if cmd.startswith("show voip trace cover-buffers | sec "):
        return "filtered:" + cmd[len("show voip trace cover-buffers | sec "):]
    if cmd == "show voip trace cover-buffers":
        return "call 1: +41791234567:+41445556677\r\ncall 2: 100:200"
    if cmd.startswith("show voip trace correlator "):
        return "SIP trace for " + cmd[len("show voip trace correlator "):]
    if cmd.startswith("terminal "):
        return ""
    return "% Invalid input detected"


class _Iface(paramiko.ServerInterface):
    def get_allowed_auths(self, username):
        return "password"

    def check_auth_password(self, username, password):
        ok = username == "admin" and password == "secret"
        return paramiko.AUTH_SUCCESSFUL if ok else paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED if kind == "session" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_pty_request(self, *a):
        return True

    def check_channel_shell_request(self, channel):
        return True


def _serve_client(sock, host_key):
    t = paramiko.Transport(sock)
    t.add_server_key(host_key)
    try:
        t.start_server(server=_Iface())
        ch = t.accept(20)
        if ch is None:
            return
        ch.send("\r\n*** authorized users only ***\r\n\r\n" + PROMPT)
        line = ""
        while True:
            data = ch.recv(1024)
            if not data:
                break
            for c in data.decode(errors="ignore"):
                if c in "\r\n":
                    if not line:
                        ch.send("\r\n" + PROMPT)
                        continue
                    cmd, line = line, ""
                    out = _answer(cmd)
                    ch.send(cmd + "\r\n" + (out + "\r\n" if out else "") + PROMPT)
                else:
                    line += c
    except Exception:
        pass
    finally:
        t.close()


def start_mock():
    """Start the server in background threads. Returns (port, stop_function)."""
    host_key = paramiko.RSAKey.generate(2048)
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    stop = threading.Event()

    def loop():
        srv.settimeout(0.3)
        while not stop.is_set():
            try:
                c, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=_serve_client, args=(c, host_key), daemon=True).start()
        srv.close()

    threading.Thread(target=loop, daemon=True).start()
    return srv.getsockname()[1], stop.set
