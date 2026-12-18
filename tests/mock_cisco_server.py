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

IP_BRIEF = (
    "Interface              IP-Address      OK? Method Status                Protocol\r\n"
    "GigabitEthernet0/0/0   10.192.251.33   YES NVRAM  up                    up\r\n"
    "GigabitEthernet0/0/1   10.192.250.33   YES NVRAM  up                    up\r\n"
    "GigabitEthernet0/0/2   unassigned      YES NVRAM  administratively down down\r\n"
    "Service-Engine0/4/0    unassigned      YES unset  up                    up\r\n"
    "GigabitEthernet0       10.192.33.33    YES NVRAM  up                    up"
)
INTERFACE_DESC = {"GigabitEthernet0/0/0": "*** INTERNAL  ***", "GigabitEthernet0/0/1": None,
                  "GigabitEthernet0": "Management"}

# Mutable state of the fake router (the mock runs in the test's process, so tests can read/modify it)
STATE = {}


def reset_state(**flags):
    """Fresh router state. flags: fail_start / fail_export / fail_copy / fail_delete (bool)."""
    STATE.clear()
    STATE.update(captures={}, flash=set(), copies=[], log=[], fail_start=False, fail_export=False,
                 fail_copy=False, fail_delete=False, fail_ping=False, fail_tcp=False)   # fail_tcp: False|"timeout"|"refused"
    STATE.update(flags)


reset_state()


def _capture_answer(cmd):
    import re
    caps, flash = STATE["captures"], STATE["flash"]
    m = re.match(r"monitor capture (\S+) (.+)$", cmd)
    if m:
        name, rest = m.groups()
        if rest.startswith("buffer size"):
            caps[name] = {"cfg": rest, "active": False}
        elif rest.startswith("limit pps"):
            if name not in caps:
                return "% Capture point does not exist"
        elif rest == "start":
            if STATE["fail_start"]:
                return "Unable to activate Capture."
            caps[name]["active"] = True
            return f"Started capture point : {name}"
        elif rest == "stop":
            if name in caps:
                caps[name]["active"] = False
        elif rest.startswith("export flash:/"):
            if STATE["fail_export"]:
                flash.add(rest[len("export flash:/"):])          # half written file
                return "% Failed to export capture buffer"
            flash.add(rest[len("export flash:/"):])
            return "Exported Successfully"
        return ""
    m = re.match(r"no monitor capture (\S+)", cmd)
    if m:
        if cmd == f"no monitor capture {m.group(1)}":
            caps.pop(m.group(1), None)
        return ""
    m = re.match(r"show monitor capture (\S+)$", cmd)
    if m:
        c = caps.get(m.group(1))
        if not c:
            return "% Capture point does not exist"
        return (f"Status Information for Capture {m.group(1)}\r\n  Target Type:\r\n"
                f" Interface: GigabitEthernet0/0/0, Direction: BOTH\r\n"
                f"   Status : {'Active' if c['active'] else 'Inactive'}\r\n  Filter Details:\r\n    Capture all packets")
    m = re.match(r"copy flash:/(\S+) (sftp://\S+)$", cmd)
    if m:
        if STATE["fail_copy"]:
            return f"%Error opening {m.group(2)} (Connection timed out)"
        if m.group(1) not in flash:
            return "%Error opening flash:/" + m.group(1) + " (No such file or directory)"
        STATE["copies"].append((m.group(1), m.group(2)))
        return "Writing " + m.group(1) + " !!\r\n[OK - 100 bytes]\r\n\r\n100 bytes copied in 0.5 secs (200 bytes/sec)"
    m = re.match(r"delete /force flash:/(\S+)$", cmd)
    if m:
        if STATE["fail_delete"]:
            return "%Error deleting flash:/" + m.group(1)
        flash.discard(m.group(1))
        return ""
    if re.match(r"ping (\S+) repeat 3 timeout 2$", cmd):
        if STATE["fail_ping"]:
            return "Type escape sequence to abort.\r\n.....\r\nSuccess rate is 0 percent (0/3)"
        return "Type escape sequence to abort.\r\n!!!\r\nSuccess rate is 100 percent (3/3), round-trip min/avg/max = 1/1/2 ms"
    return None


def _extra_answer(cmd):
    STATE["log"].append(cmd)
    if cmd == "show ip interface brief":
        return IP_BRIEF
    if cmd.startswith("show interface "):
        name = cmd[len("show interface "):]
        desc = INTERFACE_DESC.get(name)
        return (f"{name} is up, line protocol is up\r\n  Hardware is ISR4331-3x1GE\r\n"
                + (f"  Description: {desc}\r\n" if desc else "") + "  Internet address is 10.0.0.1/24")
    return _capture_answer(cmd)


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
    out = _extra_answer(cmd)
    if out is not None:
        return out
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
        in_session, esc = False, False            # inside a 'telnet <ip> 22' session until Ctrl+Shift+6 x
        while True:
            data = ch.recv(1024)
            if not data:
                break
            for c in data.decode(errors="ignore"):
                if c == "\x00":                   # NUL padding is ignored by a real CLI as well
                    continue
                if in_session:
                    if c == "\x1e":
                        esc = True
                    elif esc and c == "x":
                        in_session = esc = False
                        ch.send("\r\n" + PROMPT)
                    else:
                        esc = False
                    continue
                if c in "\r\n":
                    if not line:
                        ch.send("\r\n" + PROMPT)
                        continue
                    cmd, line = line, ""
                    if cmd.startswith("telnet "):
                        STATE["log"].append(cmd)
                        ip = cmd.split()[1]
                        if STATE["fail_tcp"] == "refused":
                            ch.send(f"{cmd}\r\nTrying {ip}, 22 ... \r\n% Connection refused by remote host\r\n\r\n" + PROMPT)
                        elif STATE["fail_tcp"]:
                            ch.send(f"{cmd}\r\nTrying {ip}, 22 ... \r\n% Connection timed out; remote host not responding\r\n\r\n" + PROMPT)
                        else:
                            ch.send(f"{cmd}\r\nTrying {ip}, 22 ... Open\r\nSSH-2.0-MockSSH\r\n")
                            in_session = True
                        continue
                    if cmd == "disconnect":
                        STATE["log"].append(cmd)
                        ch.send("disconnect\r\nClosing connection to 1.2.3.4 [confirm]")
                        continue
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
