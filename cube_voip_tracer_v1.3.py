"""CUBE VoIP Tracer v1.3

Changes vs v1.2
  FUNCTION  "Available Inf for PCAP": after connecting, 'show ip interface brief' is read and the
            up/up GigabitEthernet interfaces that have an IP are listed with a checkbox each,
            plus a "Capture now!" button that runs 'monitor capture' on the router for every ticked
            interface (status refreshed every 5 s), "Stop capture!" exports the pcap to flash:,
            "Copy to SFTP!" copies it to an SFTP server and then deletes it from flash:

Changes vs v1.1
  UI        footer (name / contact), Copy / Save / Clear buttons, optional SSH port
  FUNCTION  filter with calling OR called number (or both)
  SECURITY  SSH host-key verification (trust on first use + change warning),
            input validation before anything reaches the device CLI,
            password cleared from the window after Connect and never kept,
            idle auto-disconnect, no widget access from worker threads
"""
import base64
import hashlib
import os
import queue
import re
import socket
import sys
import threading
import time
import tkinter as tk
import webbrowser
from datetime import datetime
from tkinter import ttk, scrolledtext, filedialog, messagebox
from urllib.parse import quote

import paramiko
from netmiko import ConnectHandler, NetmikoAuthenticationException, NetmikoTimeoutException

APP_VERSION = "1.3"
FOOTER_TEXT = "Stefanos Stavropoulos|mailto:stefanos@stavropoulos.me  ·  https://github.com/st3fanoss  ·  https://stavropoulos.me"   # <-- edit name / contact here; 'text|url' makes a link, http(s):// and mailto: are clickable
IDLE_TIMEOUT_MS = 15 * 60 * 1000                                       # auto-disconnect when unused
DATA_DIR = os.path.join(os.path.expanduser("~"), ".cube_voip_tracer")
KNOWN_HOSTS = os.path.join(DATA_DIR, "known_hosts")

# Whitelists: nothing outside these can ever be sent to the device CLI
RE_HOST = re.compile(r"^[A-Za-z0-9.:_-]{1,253}$")
RE_NUMBER = re.compile(r"^[0-9A-Za-z+*.#_-]{1,40}$")      # phone number / simple wildcard
RE_CORRELATOR = re.compile(r"^[0-9A-Za-z._-]{1,64}$")


def resource_path(relative_path):
    """ Get absolute path to resource, works for dev and for PyInstaller """
    try:
        base_path = sys._MEIPASS
    except Exception:
        base_path = os.path.abspath(".")
    return os.path.join(base_path, relative_path)


# ----------------------------------------------------------------------------------------------
# Core (no GUI) - easy to test
# ----------------------------------------------------------------------------------------------
class HostKeyRejected(Exception):
    pass


def hk_name(host, port):
    """Name under which paramiko stores a host in known_hosts."""
    return host if port == 22 else f"[{host}]:{port}"


def fingerprint(key):
    return "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")


def validate_connect(host, port_text, user, password):
    host = (host or "").strip()
    if not host or not user or not password:
        raise ValueError("Please fill in all fields.")
    if not RE_HOST.match(host) or host.startswith("-"):
        raise ValueError("Invalid IP/FQDN.")
    port_text = (port_text or "").strip() or "22"
    if not port_text.isdigit() or not (1 <= int(port_text) <= 65535):
        raise ValueError("Invalid port.")
    if len(user) > 64 or re.search(r"[\x00-\x1f\x7f]", user):
        raise ValueError("Invalid username.")
    if len(password) > 256 or "\0" in password:
        raise ValueError("Invalid password.")
    return host, int(port_text)


def _escape_plus(number):
    return number.replace("+", r"\+")


def build_filtered_cmd(calling, called):
    calling, called = (calling or "").strip(), (called or "").strip()
    if not calling and not called:
        raise ValueError("Enter a Calling and/or Called number to filter the trace.")
    for v in (calling, called):
        if v and not RE_NUMBER.match(v):
            raise ValueError("Invalid characters in number filter (allowed: 0-9 a-z + * . # _ -).")
    return f"show voip trace cover-buffers | sec {_escape_plus(calling)}:{_escape_plus(called)}"


def build_sip_cmd(correlator):
    correlator = (correlator or "").strip()
    if not correlator:
        raise ValueError("Please enter a Correlator value.")
    if not RE_CORRELATOR.match(correlator):
        raise ValueError("Invalid Correlator value.")
    return f"show voip trace correlator {correlator}"


RAW_CMD = "show voip trace cover-buffers"

# 'show ip interface brief' line: {inf} {inf_ip_address} OK? Method {inf_status} {inf_protocol}
RE_IP_BRIEF = re.compile(
    r"^(?P<inf>\S+)\s+(?P<ip>\S+)\s+\S+\s+\S+\s+"
    r"(?P<status>administratively down|up|down|deleted)\s+(?P<protocol>up|down)\s*$", re.IGNORECASE)


def parse_ip_interface_brief(output):
    """-> list of dicts {inf, inf_ip_address, inf_status, inf_protocol} for every interface line."""
    result = []
    for line in output.splitlines():
        m = RE_IP_BRIEF.match(line.strip())
        if m:
            result.append({"inf": m["inf"], "inf_ip_address": m["ip"],
                           "inf_status": m["status"].lower(), "inf_protocol": m["protocol"].lower()})
    return result


def pcap_candidates(interfaces):
    """Only GigabitEthernet interfaces that are up/up and have an IP address configured."""
    return [i for i in interfaces
            if i["inf"].lower().startswith("gigabitethernet")
            and i["inf_status"] == "up" and i["inf_protocol"] == "up"
            and re.match(r"^\d{1,3}(\.\d{1,3}){3}$", i["inf_ip_address"])]


RE_DESCRIPTION = re.compile(r"^\s*Description:\s*(.*?)\s*$", re.MULTILINE)
RE_INF_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9./:_-]{0,63}$")


def parse_description(show_interface_output):
    """Text after 'Description: ' in 'show interface' output ('' if none configured)."""
    m = RE_DESCRIPTION.search(show_interface_output)
    return m.group(1) if m else ""


def format_inf_option(i):
    text = f"{i['inf']}, {i['inf_ip_address']}, {i['inf_status']}/{i['inf_protocol']}"
    if i.get("inf_description"):
        text += f"\n{i['inf_description']}"
    return text


RE_CLI_ERROR = re.compile(r"^\s*%(?!\s*warning)|invalid input|incomplete command|ambiguous command"
                          r"|unable to|cannot |can't |failed|\berror\b|not enough",
                          re.IGNORECASE | re.MULTILINE)
RE_CAP_STATUS = re.compile(r"^\s*Status\s*:\s*(.+?)\s*$", re.MULTILINE)
RE_SFTP_USER = re.compile(r"^[A-Za-z0-9._@-]{1,64}$")
POLL_MS = 5000


def make_cap_name(inf, now=None):
    """GigabitEthernet0/0/0 @ 10.12.2026 14:35 -> gi000_10122026_1435 (no '/', '.', ':' or AM/PM)."""
    now = now or datetime.now()
    letters = re.sub(r"[^A-Za-z]", "", inf)[:2].lower()
    digits = re.sub(r"\D", "", inf)
    return f"{letters}{digits}_{now:%d%m%Y}_{now:%H%M}"


def parse_cap_progress(show_monitor_capture_output):
    """{pcap_prog}: text after 'Status : ' ('' if not found)."""
    m = RE_CAP_STATUS.search(show_monitor_capture_output)
    return m.group(1) if m else ""


def cli_error(output):
    return bool(RE_CLI_ERROR.search(output))


def validate_sftp(ip, user, password):
    ip, user = (ip or "").strip(), (user or "").strip()
    if not ip or not user or not password:
        raise ValueError("Please fill in SFTP IP, user and password.")
    if not RE_HOST.match(ip) or ip.startswith("-"):
        raise ValueError("Invalid SFTP IP/FQDN.")
    if not RE_SFTP_USER.match(user):
        raise ValueError("Invalid SFTP user (allowed: letters, digits . _ @ -).")
    if len(password) > 256 or re.search(r"[\x00-\x1f\x7f]", password):
        raise ValueError("Invalid SFTP password.")
    return ip, user


def reachability_verdict(ping_ok, tcp_state, tcp_out=""):
    """Decide whether the SFTP copy is worth trying.
    ping_ok: router got ICMP replies. tcp_state: True (TCP 22 open) / False (not reachable) / None (could not test).
    -> (proceed, plain-language message)"""
    if tcp_state is True:
        if ping_ok:
            return True, "SFTP server reachable (ping OK, TCP port 22 open)."
        return True, "No ping reply (ICMP probably blocked), but TCP port 22 is open - continuing."
    if tcp_state is None:
        return True, "TCP port 22 test not possible on this router - trying the copy anyway."
    if re.search(r"refused", tcp_out, re.IGNORECASE):
        return False, ("The server is reachable but REFUSED the connection on TCP port 22: the SFTP/SSH service "
                       "is not running there, or it listens on another port.")
    if ping_ok:
        return False, ("The server answers ping, but TCP port 22 is not reachable from the router: the SFTP/SSH "
                       "service is not running, or a firewall blocks TCP 22 (router -> server).")
    return False, ("The router cannot reach the SFTP server (no ping reply and TCP port 22 does not answer): "
                   "check the IP address, the route / VRF / source interface on the router, and any firewall.")


def sftp_error_hint(out):
    """Plain-language explanation for a failed 'copy ... sftp://' output ('' if unknown)."""
    rules = (
        (r"timed out|not responding|no response",
         "The router could not reach the SFTP server (timeout). Check the IP address, the route / VRF / source "
         "interface on the router, that the SFTP server is running, and that no firewall blocks TCP 22."),
        (r"refused",
         "The SFTP server refused the connection: the SFTP/SSH service is not running or uses another port."),
        (r"unreachable|no route",
         "No route from the router to the SFTP server. Check routing / VRF / default gateway."),
        (r"authenticat|permission denied|login|access denied|password",
         "The server rejected the login or the write: check the SFTP user / password and that the user may "
         "write to the target directory."),
        (r"no such file|not found|does not exist",
         "File or directory not found - on the router (flash:) or on the server (target directory)."),
        (r"no space|disk full|insufficient",
         "Not enough free space on the SFTP server."),
    )
    for pat, hint in rules:
        if re.search(pat, out, re.IGNORECASE):
            return hint
    return ""


class CubeClient:
    """SSH side: host-key trust handling + netmiko session. No tkinter in here."""

    def __init__(self, known_hosts_path=KNOWN_HOSTS):
        self.known_hosts_path = known_hosts_path
        self.device = None
        self._lock = threading.Lock()   # netmiko sessions are not thread safe

    # --- host keys (trust on first use)
    def probe_host_key(self, host, port, timeout=10):
        sock = socket.create_connection((host, port), timeout=timeout)
        t = paramiko.Transport(sock)
        try:
            t.start_client(timeout=timeout)
            return t.get_remote_server_key()
        finally:
            t.close()

    def _load_known(self):
        hk = paramiko.HostKeys()
        if os.path.isfile(self.known_hosts_path):
            hk.load(self.known_hosts_path)
        return hk

    def host_key_state(self, host, port, key):
        """-> ('known'|'new'|'changed', old_fingerprint_or_None)"""
        entries = self._load_known().lookup(hk_name(host, port))
        if not entries:
            return "new", None
        same = entries.get(key.get_name())
        if same is not None and same.asbytes() == key.asbytes():
            return "known", None
        old = same if same is not None else next(iter(entries.values()))
        return "changed", fingerprint(old)

    def trust_host_key(self, host, port, key):
        hk = self._load_known()
        name = hk_name(host, port)
        if name in hk:
            del hk[name]
        hk.add(name, key.get_name(), key)
        os.makedirs(os.path.dirname(self.known_hosts_path), exist_ok=True)
        hk.save(self.known_hosts_path)

    # --- session
    def connect(self, host, port, user, password):
        self.device = ConnectHandler(
            device_type="cisco_ios", host=host, port=port, username=user, password=password,
            ssh_strict=True, alt_host_keys=True, alt_key_file=self.known_hosts_path,  # enforce trusted key
            conn_timeout=20, auth_timeout=20, banner_timeout=20,
        )
        return self.device.is_alive()

    def get_info(self):
        with self._lock:
            raw = self.device.send_command("show version")
            prompt = self.device.find_prompt()
        m = re.search(r"cisco (\S+) \(", raw, re.IGNORECASE)
        device_type = m.group(1) if m else "N/A"
        m = re.search(r"Cisco IOS XE Software, Version ([\d\.]+)", raw)
        version = m.group(1) if m else "N/A"
        hostname = prompt.rstrip("#>")
        m = re.search(r"(\S+) uptime is (.*)", raw)
        uptime = m.group(2) if m else "N/A"
        return device_type, version, hostname, uptime

    def get_pcap_interfaces(self):
        with self._lock:
            out = self.device.send_command("show ip interface brief")
            interfaces = pcap_candidates(parse_ip_interface_brief(out))
            for i in interfaces:
                i["inf_description"] = ""
                if RE_INF_NAME.match(i["inf"]):          # only whitelisted names reach the CLI
                    i["inf_description"] = parse_description(self.device.send_command(f"show interface {i['inf']}"))
        return interfaces

    # --- packet capture (monitor capture is a privileged EXEC command: no 'conf t' needed)
    def _cmd(self, cmd, **kw):
        with self._lock:
            return self.device.send_command(cmd, **kw)

    def cleanup_capture(self, name, delete_file=True):
        """Undo everything for one capture: stop it, remove the capture point and (optionally) any
        pcap left in flash:. Never raises."""
        cmds = [f"monitor capture {name} stop", f"no monitor capture {name}"]
        if delete_file:
            cmds.append(f"delete /force flash:/{name}.pcap")
        for cmd in cmds:
            try:
                self._cmd(cmd)
            except Exception:
                pass

    def start_capture(self, inf, name):
        """-> output of 'monitor capture <name> start'. Raises RuntimeError (after cleanup) on failure."""
        if not RE_INF_NAME.match(inf):
            raise RuntimeError(f"invalid interface name {inf!r}")
        for cmd in (f"monitor capture {name} buffer size 100 interface {inf} both match any",
                    f"monitor capture {name} limit pps 1000000",
                    f"monitor capture {name} start"):
            out = self._cmd(cmd).strip()
            if cli_error(out) or (cmd.endswith(" start") and not re.search(r"started capture point", out, re.I)):
                self.cleanup_capture(name, delete_file=False)
                raise RuntimeError(out or "no confirmation from the router")
        return out

    def capture_progress(self, name):
        return parse_cap_progress(self._cmd(f"show monitor capture {name}"))

    def stop_and_export(self, inf, name):
        """Stop + export to flash: + remove capture config. On any failure everything is removed again
        (capture point and partial file) and RuntimeError is raised."""
        self._cmd(f"monitor capture {name} stop")
        out = self._cmd(f"monitor capture {name} export flash:/{name}.pcap", read_timeout=120).strip()
        if cli_error(out):
            self.cleanup_capture(name, delete_file=True)
            raise RuntimeError(out)
        self._cmd(f"no monitor capture {name} buffer size 100 interface {inf} both match any")
        self._cmd(f"no monitor capture {name} limit pps 1000000")
        self._cmd(f"no monitor capture {name}")          # remove the capture point itself

    def copy_to_sftp(self, name, ip, user, password):
        """-> (ok, output with the password masked)"""
        url = f"sftp://{quote(user, safe='')}:{quote(password, safe='')}@{ip}/{name}.pcap"
        pat = r"(?:\[confirm\]|\?|#)\s*$"
        with self._lock:
            out = self.device.send_command(f"copy flash:/{name}.pcap {url}", expect_string=pat,
                                           read_timeout=900, cmd_verify=False)
            for _ in range(4):                      # accept default answers of follow-up prompts
                if not re.search(r"(\[confirm\]|\?)\s*$", out):
                    break
                out += self.device.send_command("", expect_string=pat, read_timeout=900, cmd_verify=False)
        out = out.replace(f":{quote(password, safe='')}@", ":***@")          # mask the password in URLs only,
        out = re.sub(r"(sftp://[^:/@\s]*:)[^@\s]*@", r"\1***@", out)        # so a user name equal to it stays readable
        ok = bool(re.search(r"bytes copied|\[OK", out)) and not cli_error(out)   # delete only on positive proof
        return ok, out.strip()

    def ping_check(self, ip):
        """Ping from the router. -> (ok, console output)"""
        if not RE_HOST.match(ip) or ip.startswith("-"):
            raise ValueError("invalid address")
        out = self._cmd(f"ping {ip} repeat 3 timeout 2", read_timeout=40).strip()
        m = re.search(r"Success rate is (\d+) percent", out)
        return bool(m and int(m.group(1)) > 0), out

    def tcp_check(self, ip, port=22, timeout=45):
        """'telnet <ip> 22' from the router (works when ICMP is blocked).
        -> (True open | False not reachable | None could not test, console output)"""
        if not RE_HOST.match(ip) or ip.startswith("-"):
            raise ValueError("invalid address")
        dev = self.device
        with self._lock:
            dev.clear_buffer()
            dev.write_channel(f"telnet {ip} {port}\n")
            buf, state, end = "", None, time.time() + timeout
            while time.time() < end:
                time.sleep(0.4)
                buf += dev.read_channel()
                if re.search(r"\bOpen\b", buf):
                    state = True
                    break
                if re.search(r"timed out|refused|unreachable|not responding|no route|connection closed|reset by",
                             buf, re.IGNORECASE):
                    state = False
                    break
                if re.search(r"invalid input|unknown command|unrecognized|ambiguous", buf, re.IGNORECASE):
                    break                                     # command not available -> state None
            else:
                state = False
                buf += "\n(no answer within the test time)"
            if state is True or (state is False and "no answer" in buf):
                time.sleep(0.3)
                dev.write_channel("\x1e")                     # escape sequence Ctrl+Shift+6, x
                time.sleep(0.2)
                dev.write_channel("x")
                time.sleep(0.6)
                buf += dev.read_channel()
                dev.write_channel("disconnect\n")
                time.sleep(0.6)
                dev.write_channel("\n")                       # confirm
            time.sleep(0.8)
            buf += dev.read_channel()
            dev.clear_buffer()
            dev.find_prompt()                                  # resync netmiko with the prompt
        buf = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", "", buf)
        return state, buf.strip()

    def delete_flash_file(self, name):
        return self._cmd(f"delete /force flash:/{name}.pcap")

    def run(self, cmd):
        with self._lock:
            self.device.send_command("terminal length 0")   # no paging
            return self.device.send_command(cmd, read_timeout=120)

    def disconnect(self):
        dev, self.device = self.device, None
        if dev:
            try:
                dev.disconnect()
            except Exception:
                pass

    @property
    def alive(self):
        try:
            return self.device is not None and self.device.is_alive()
        except Exception:
            return False


# ----------------------------------------------------------------------------------------------
# GUI
# ----------------------------------------------------------------------------------------------
class CUBEVoIPTracer(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(f"CUBE VoIP Tracer, v{APP_VERSION}")
        self.geometry("860x840")
        try:
            self.iconbitmap(resource_path("app_icon.ico"))
        except tk.TclError:
            pass

        self.client = CubeClient()
        self.cap_state = "idle"      # idle | capturing | stopping | stopped (wait SFTP data) | ready | copying
        self.captures = []           # dicts: inf, name, label, exported, copied
        self._sftp = None            # (ip, user, password) - kept in memory only
        self._polling = False
        self.connected = False
        self.busy = False
        self._idle_job = None
        self._last_host = "device"
        self._q = queue.Queue()
        self.create_widgets()
        self.update_status("Status: Disconnected", "red")
        self._refresh()
        self.protocol("WM_DELETE_WINDOW", self.on_close)
        self.after(40, self._pump)

    # ---- thread-safe UI plumbing: workers never touch widgets, they post to this queue
    def ui(self, fn, *args):
        self._q.put((fn, args))

    def _pump(self):
        try:
            while True:
                fn, args = self._q.get_nowait()
                try:
                    fn(*args)
                except tk.TclError:
                    pass
        except queue.Empty:
            pass
        self.after(40, self._pump)

    # ---- widgets
    def create_widgets(self):
        input_frame = ttk.Frame(self, padding="10")
        input_frame.pack(fill="x")

        left_frame = ttk.Frame(input_frame)
        left_frame.grid(row=0, column=0, sticky="nw")

        ttk.Label(left_frame, text="IP/FQDN:").grid(row=0, column=0, padx=5, pady=5, sticky="w")
        host_row = ttk.Frame(left_frame)
        host_row.grid(row=0, column=1, padx=5, pady=5, sticky="w")
        self.host_entry = ttk.Entry(host_row, width=24)
        self.host_entry.pack(side="left")
        ttk.Label(host_row, text=":").pack(side="left")
        self.port_entry = ttk.Entry(host_row, width=5)
        self.port_entry.insert(0, "22")
        self.port_entry.pack(side="left")

        ttk.Label(left_frame, text="Username:").grid(row=1, column=0, padx=5, pady=5, sticky="w")
        self.user_entry = ttk.Entry(left_frame, width=30)
        self.user_entry.grid(row=1, column=1, padx=5, pady=5)
        ttk.Label(left_frame, text="Password:").grid(row=2, column=0, padx=5, pady=5, sticky="w")
        self.pass_entry = ttk.Entry(left_frame, width=30, show="*")
        self.pass_entry.grid(row=2, column=1, padx=5, pady=5)
        self.pass_entry.bind("<Return>", lambda e: self.start_connect())

        self.connect_button = ttk.Button(left_frame, text="Connect", command=self.start_connect)
        self.connect_button.grid(row=3, column=0, padx=10, pady=5, sticky="ew")
        self.disconnect_button = ttk.Button(left_frame, text="Disconnect", command=self.disconnect_from_router)
        self.disconnect_button.grid(row=4, column=0, padx=10, pady=5, sticky="ew")

        right_frame = ttk.Frame(input_frame)
        right_frame.grid(row=0, column=1, rowspan=5, padx=20, pady=5, sticky="ne")
        info_frame = ttk.LabelFrame(right_frame, text="Device Information", padding="10")
        info_frame.pack(side="left", anchor="n")
        self.info_labels = {}
        for i, (label, key) in enumerate([("Device Type:", "type"), ("IOS Version:", "version"),
                                          ("Hostname", "hostname"), ("Uptime:", "uptime")]):
            ttk.Label(info_frame, text=label).grid(row=i, column=0, padx=5, pady=5, sticky="w")
            lbl = ttk.Label(info_frame, text="N/A")
            lbl.grid(row=i, column=1, padx=5, pady=5, sticky="w")
            self.info_labels[key] = lbl

        self.status_label = ttk.Label(input_frame, text="Status: Disconnected", foreground="red",
                                      font=("Segoe UI", 12, "bold"))
        self.status_label.grid(row=5, column=0, columnspan=2, padx=5, pady=10, sticky="w")

        # footer first so it always stays visible at the bottom
        self._build_footer()

        self.tabs = ttk.Notebook(self)
        self.tabs.pack(fill="both", expand=True, padx=5)
        calls_frame = ttk.Frame(self.tabs, padding="10")
        self.tabs.add(calls_frame, text="VoIP Call Tracing")      # first tab = selected by default

        self.pcap_frame = ttk.Frame(self.tabs, padding="10")
        self.tabs.add(self.pcap_frame, text="Available Inf for PCAP")
        self.pcap_list = ttk.Frame(self.pcap_frame)
        self.pcap_list.pack(fill="x")
        self.pcap_vars = {}                    # interface name -> BooleanVar
        self.pcap_checks = []
        btn_row = ttk.Frame(self.pcap_frame)
        btn_row.pack(fill="x", pady=(8, 0))
        self.pcap_button = ttk.Button(btn_row, text="Capture now!", command=self.start_capture)
        self.pcap_button.pack(side="left", padx=(0, 8))
        self.stop_button = ttk.Button(btn_row, text="Stop capture!", command=self.stop_capture)
        self.copy_sftp_button = ttk.Button(btn_row, text="Copy to SFTP!", command=self.copy_to_sftp)
        self.reset_button = ttk.Button(btn_row, text="Reset", command=self.reset_capture)
        # stop / copy buttons are packed in by _refresh_pcap() depending on the capture state

        self.cap_status_frame = ttk.Frame(self.pcap_frame)
        self.cap_status_frame.pack(fill="x", pady=(8, 0))
        self.pcap_progress = ttk.Progressbar(self.pcap_frame, mode="indeterminate", length=300)
        self.pcap_log = scrolledtext.ScrolledText(self.pcap_frame, wrap=tk.WORD, height=10, state="disabled")
        self.pcap_log.pack(fill="both", expand=True, pady=(8, 0))

        # SFTP data "pop-up" (shown above the interface list after the capture was stopped)
        self.sftp_frame = ttk.LabelFrame(self.pcap_frame, text="Enable your SFTP server, where the pcap should be transferred",
                                         padding="10")
        self.sftp_ip = ttk.Entry(self.sftp_frame, width=28)
        self.sftp_user = ttk.Entry(self.sftp_frame, width=28)
        self.sftp_pass = ttk.Entry(self.sftp_frame, width=28, show="*")
        for r, (txt, w) in enumerate((("SFTP IP:", self.sftp_ip), ("SFTP user:", self.sftp_user),
                                      ("SFTP password:", self.sftp_pass))):
            ttk.Label(self.sftp_frame, text=txt).grid(row=r, column=0, padx=5, pady=3, sticky="w")
            w.grid(row=r, column=1, padx=5, pady=3, sticky="w")
        self.sftp_ok_button = ttk.Button(self.sftp_frame, text="I have enabled my SFTP server!",
                                         command=self.sftp_confirmed)
        self.sftp_ok_button.grid(row=3, column=0, columnspan=2, pady=(8, 0))
        self.sftp_msg = ttk.Label(self.sftp_frame, text="", foreground="red")
        self.sftp_msg.grid(row=4, column=0, columnspan=2, sticky="w")
        self._set_pcap_interfaces([])

        button_frame = ttk.Frame(calls_frame)
        button_frame.pack(fill="x", pady=5)
        self.show_raw_trace_button = ttk.Button(button_frame, text="show voip trace cover-buffers",
                                                command=self.start_show_raw_trace)
        self.show_raw_trace_button.pack(side="left", padx=5)

        filter_frame = ttk.Frame(calls_frame)
        filter_frame.pack(fill="x", pady=5)
        ttk.Label(filter_frame, text="Calling number:").grid(row=0, column=0, padx=5, pady=5, sticky="w")
        self.calling_entry = ttk.Entry(filter_frame, width=20)
        self.calling_entry.grid(row=0, column=1, padx=5, pady=5)
        ttk.Label(filter_frame, text="Called number:").grid(row=0, column=2, padx=5, pady=5, sticky="w")
        self.called_entry = ttk.Entry(filter_frame, width=20)
        self.called_entry.grid(row=0, column=3, padx=5, pady=5)
        self.list_calls_button = ttk.Button(filter_frame, text="List Filtered Trace", command=self.start_list_calls)
        self.list_calls_button.grid(row=0, column=4, padx=10, pady=5)

        ttk.Label(filter_frame, text="Correlator:").grid(row=1, column=0, padx=5, pady=5, sticky="w")
        self.correlator_entry = ttk.Entry(filter_frame, width=20)
        self.correlator_entry.grid(row=1, column=1, padx=5, pady=5)
        self.sip_trace_button = ttk.Button(filter_frame, text="SIP Trace", command=self.start_sip_trace)
        self.sip_trace_button.grid(row=1, column=2, padx=10, pady=5)
        for entry, btn in ((self.calling_entry, self.list_calls_button), (self.called_entry, self.list_calls_button),
                           (self.correlator_entry, self.sip_trace_button)):
            entry.bind("<Return>", lambda e, b=btn: b.invoke() if str(b["state"]) == "normal" else None)

        tools = ttk.Frame(calls_frame)
        tools.pack(fill="x", pady=(0, 5))
        self.copy_button = ttk.Button(tools, text="Copy", command=self.copy_output)
        self.copy_button.pack(side="left", padx=5)
        self.save_button = ttk.Button(tools, text="Save .txt", command=self.save_output)
        self.save_button.pack(side="left", padx=5)
        self.clear_button = ttk.Button(tools, text="Clear", command=lambda: self._set_output(""))
        self.clear_button.pack(side="left", padx=5)

        self.calls_text = scrolledtext.ScrolledText(calls_frame, wrap=tk.WORD, width=80, height=25)
        self.calls_text.pack(fill="both", expand=True)

    def _build_footer(self):
        """Footer line; every http(s):// part of FOOTER_TEXT becomes a clickable link."""
        outer = ttk.Frame(self)
        outer.pack(side="bottom", fill="x", pady=4)
        row = ttk.Frame(outer)
        row.pack()                                    # centered
        for i, part in enumerate(p.strip() for p in FOOTER_TEXT.split("·")):
            if not part:
                continue
            if i:
                ttk.Label(row, text="·", foreground="#666666").pack(side="left", padx=6)
            label, _, url = part.rpartition("|")          # "text|url"  or just "url"  or just "text"
            if not _:
                label, url = part, part
            if re.match(r"^(https?://|mailto:)\S+$", url):
                lbl = tk.Label(row, text=label, fg="#0b5cad", cursor="hand2", font=("Segoe UI", 9, "underline"),
                               bg=self.cget("bg"))
                lbl.bind("<Button-1>", lambda e, u=url: webbrowser.open(u))
                lbl.pack(side="left")
            else:
                ttk.Label(row, text=part, foreground="#666666").pack(side="left")

    # ---- state / status helpers (main thread only)
    def update_status(self, message, color):
        self.status_label.config(text=message, foreground=color)

    def status(self, message, color):          # callable from any thread
        self.ui(self.update_status, message, color)

    def _state(self, widget, enabled):
        widget.config(state="normal" if enabled else "disabled")

    def _refresh(self):
        c, b = self.connected, self.busy
        idle = c and not b
        self._state(self.connect_button, not c and not b)
        self._state(self.disconnect_button, c)
        for w in (self.show_raw_trace_button, self.list_calls_button, self.sip_trace_button,
                  self.calling_entry, self.called_entry, self.correlator_entry):
            self._state(w, idle)
        for w in (self.host_entry, self.port_entry, self.user_entry, self.pass_entry):
            self._state(w, not c and not b)
        free = idle and self.cap_state == "idle"
        for w in self.pcap_checks:
            self._state(w, free)
        self._state(self.pcap_button, free and bool(self.pcap_vars))
        self._refresh_pcap()
        has_text = bool(self.calls_text.get("1.0", "end-1c"))
        for w in (self.copy_button, self.save_button, self.clear_button):
            self._state(w, has_text)

    def _set_output(self, text):
        self.calls_text.delete("1.0", tk.END)
        if text:
            self.calls_text.insert(tk.END, text)
        self._refresh()

    def _set_info(self, type_="N/A", version="N/A", hostname="N/A", uptime="N/A"):
        for key, val in (("type", type_), ("version", version), ("hostname", hostname), ("uptime", uptime)):
            self.info_labels[key].config(text=val)

    def _set_pcap_interfaces(self, interfaces):
        for w in self.pcap_list.winfo_children():
            w.destroy()
        self.pcap_vars, self.pcap_checks = {}, []
        if not interfaces:
            ttk.Label(self.pcap_list, text="N/A").pack(anchor="w")
        for i in interfaces:
            var = tk.BooleanVar(value=False)
            cb = ttk.Checkbutton(self.pcap_list, text=format_inf_option(i), variable=var)
            cb.pack(anchor="w", pady=1)
            self.pcap_vars[i["inf"]] = var
            self.pcap_checks.append(cb)
        if hasattr(self, "calls_text"):          # not yet during widget creation
            self._refresh()

    # ---- packet capture (GUI side; all router work runs in worker threads)
    def _refresh_pcap(self):
        st, idle = self.cap_state, self.connected and not self.busy
        show_stop = st in ("capturing", "stopping", "stopped", "ready", "copying")
        show_copy = st in ("ready", "copying")
        for btn, show in ((self.stop_button, show_stop), (self.copy_sftp_button, show_copy),
                          (self.reset_button, st != "idle")):
            if show and not btn.winfo_ismapped():
                btn.pack(side="left", padx=(0, 8))
            elif not show and btn.winfo_ismapped():
                btn.pack_forget()
        self._state(self.stop_button, idle and st == "capturing")
        self._state(self.copy_sftp_button, idle and st == "ready")
        self._state(self.reset_button, idle and st != "idle")
        if st == "stopped":
            if not self.sftp_frame.winfo_ismapped():
                self.sftp_frame.pack(fill="x", before=self.pcap_list, pady=(0, 8))
        elif self.sftp_frame.winfo_ismapped():
            self.sftp_frame.pack_forget()

    def _log(self, msg, color=None):
        self.pcap_log.config(state="normal")
        self.pcap_log.insert(tk.END, f"[{datetime.now():%H:%M:%S}] {msg}\n")
        self.pcap_log.see(tk.END)
        self.pcap_log.config(state="disabled")

    def _set_cap_state(self, state):
        self.cap_state = state
        self._refresh()
        self._reset_idle()          # idle timer only runs while no capture is in progress

    def _show_progress(self, on, text=None):
        if on:
            self.pcap_progress.pack(anchor="w", pady=(8, 0), before=self.pcap_log)
            self.pcap_progress.start(12)
        else:
            self.pcap_progress.stop()
            self.pcap_progress.pack_forget()

    def _cap_label(self, c, text, color):
        c["label"].config(text=f"Capturing Status: {text}", foreground=color)

    def _clear_cap_labels(self):
        for w in self.cap_status_frame.winfo_children():
            w.destroy()

    def _reset_capture_ui(self):
        self.cap_state, self.captures, self._sftp = "idle", [], None
        self._clear_cap_labels()
        self._show_progress(False)
        for e in (self.sftp_ip, self.sftp_user, self.sftp_pass):
            e.delete(0, tk.END)
        self.sftp_msg.config(text="")

    def start_capture(self):
        if not self.connected or self.busy or self.cap_state != "idle":
            return
        selected = [inf for inf, var in self.pcap_vars.items() if var.get()]
        if not selected:
            self.update_status("Please tick at least one interface to capture.", "red")
            return
        now = datetime.now()
        self.captures = [{"inf": inf, "name": make_cap_name(inf, now), "label": None, "exported": False,
                          "copied": False} for inf in selected]
        self._clear_cap_labels()
        self.update_status("Status: Starting packet capture...", "blue")
        self._log("Starting capture on: " + ", ".join(f"{c['inf']} ({c['name']})" for c in self.captures))
        self._set_busy(True)
        threading.Thread(target=self._start_capture_worker, args=(list(self.captures),), daemon=True).start()

    def _start_capture_worker(self, caps):
        started = []
        for c in caps:
            try:
                out = self.client.start_capture(c["inf"], c["name"])
            except Exception as e:
                for done in started:                       # all or nothing: undo the others as well
                    self.client.cleanup_capture(done["name"])
                self.ui(self._capture_start_failed, c, str(e))
                return
            started.append(c)
            self.ui(self._capture_started, c, out)
        self.ui(self._capture_start_done, started)

    def _capture_start_failed(self, c, err):
        msg = f"Capture on {c['inf']} could NOT be started: {err}"
        self._reset_capture_ui()
        self.busy = False
        lbl = ttk.Label(self.cap_status_frame, text=f"Capturing Status: NOT capturing - {err}",
                        foreground="red", wraplength=520, justify="left")
        lbl.pack(anchor="w")
        self._log(msg + "\nAll capture settings were removed from the router; nothing was written to flash:.")
        self.update_status("Status: Capture NOT started - see Capturing Status / log.", "red")
        self._set_cap_state("idle")

    def _capture_started(self, c, out):
        c["label"] = ttk.Label(self.cap_status_frame, text="")
        c["label"].pack(anchor="w")
        self._cap_label(c, out or f"{c['name']} started", "green")      # {pcap_status}
        self._log(out)

    def _capture_start_done(self, started):
        self.captures = started
        self.busy = False
        self.update_status("Status: Capturing...", "green")
        self._set_cap_state("capturing")
        self.after(POLL_MS, self._poll)

    # --- status polling every 5 s
    def _poll(self):
        if self.cap_state != "capturing" or not self.connected:
            return
        if not self._polling and not self.busy:
            self._polling = True
            threading.Thread(target=self._poll_worker, args=(list(self.captures),), daemon=True).start()
        self.after(POLL_MS, self._poll)

    def _poll_worker(self, caps):
        try:
            for c in caps:
                try:
                    prog = self.client.capture_progress(c["name"])              # {pcap_prog}
                    if prog == "Active":
                        self.ui(self._cap_label, c, f"{c['name']} is capturing", "green")
                    else:
                        self.ui(self._cap_label, c, f"{c['name']} is not capturing", "red")
                except Exception as e:
                    if self.client.device is not None:
                        self.ui(self._cap_label, c, f"{c['name']} status check failed: {e}", "orange")
        finally:
            self.ui(setattr, self, "_polling", False)

    # --- stop + export
    def stop_capture(self):
        if self.cap_state != "capturing" or self.busy:
            return
        self.update_status("Status: Stopping capture and exporting to flash:...", "blue")
        self._set_cap_state("stopping")
        self._set_busy(True)
        self._show_progress(True)
        threading.Thread(target=self._stop_worker, args=(list(self.captures),), daemon=True).start()

    def _stop_worker(self, caps):
        for c in caps:
            try:
                self.client.stop_and_export(c["inf"], c["name"])
                c["exported"] = True
                self.ui(self._log, f"{c['name']}: stopped, exported to flash:/{c['name']}.pcap")
                self.ui(self._cap_label, c, f"{c['name']} stopped - pcap saved on flash", "#b36b00")
            except Exception as e:
                self.ui(self._log, f"ERROR {c['name']}: {e}")
        self.ui(self._stop_done)

    def _stop_done(self):
        self._show_progress(False)
        self.busy = False
        self.captures = [c for c in self.captures if c["exported"]]
        if self.captures:
            self.update_status("Status: Capture stopped - enter the SFTP server details.", "orange")
            self._set_cap_state("stopped")
        else:
            self.update_status("Status: Export failed - capture removed from the router, nothing left in flash:.", "red")
            self._reset_capture_ui()
            self._set_cap_state("idle")

    def sftp_confirmed(self):
        try:
            ip, user = validate_sftp(self.sftp_ip.get(), self.sftp_user.get(), self.sftp_pass.get())
        except ValueError as e:
            self.sftp_msg.config(text=str(e))
            return
        self._sftp = (ip, user, self.sftp_pass.get())
        self.sftp_pass.delete(0, tk.END)
        self.sftp_msg.config(text="")
        self.update_status("Status: Ready to copy - press 'Copy to SFTP!'.", "orange")
        self._set_cap_state("ready")

    # --- copy to SFTP, then delete from flash:
    def copy_to_sftp(self):
        if self.cap_state != "ready" or self.busy or not self._sftp:
            return
        self.update_status("Status: Copying pcap to SFTP...", "blue")
        self._set_cap_state("copying")
        self._set_busy(True)
        self._show_progress(True)
        threading.Thread(target=self._copy_worker, args=(list(self.captures), self._sftp), daemon=True).start()

    def _preflight_sftp(self, ip):
        """Ping + TCP 22 test from the router before copying. -> True if the copy should be tried."""
        self.ui(self._log, f"Checking from the router that the SFTP server {ip} is reachable ...")
        ping_ok, ping_out = False, ""
        tcp_state, tcp_out = None, ""
        try:
            ping_ok, ping_out = self.client.ping_check(ip)
        except Exception as e:
            ping_out = f"{type(e).__name__}: {e}"
        self.ui(self._log, f"ping {ip}: {'OK' if ping_ok else 'no reply'}\nRouter console:\n{ping_out}")
        try:
            tcp_state, tcp_out = self.client.tcp_check(ip, 22)
        except Exception as e:
            tcp_out = f"{type(e).__name__}: {e}"
        label = {True: "port open", False: "NOT reachable", None: "not tested"}[tcp_state]
        self.ui(self._log, f"telnet {ip} 22: {label}\nRouter console:\n{tcp_out}")
        proceed, msg = reachability_verdict(ping_ok, tcp_state, tcp_out)
        self.ui(self._log, ("OK: " if proceed else "STOP: ") + msg)
        if not proceed:
            self.status("Status: SFTP server not reachable from the router - copy not attempted.", "red")
        return proceed

    def _copy_worker(self, caps, sftp):
        ip, user, password = sftp
        if not self._preflight_sftp(ip):
            self.ui(self._log, "The pcap file(s) are still on the router's flash. Fix the connection and press "
                               "'Copy to SFTP!' again (do not press Reset).")
            self.ui(self._copy_done)
            return
        for c in caps:
            if c["copied"]:
                continue
            self.ui(self._log, f"Copying flash:/{c['name']}.pcap to sftp://{user}@{ip}/ ...")
            try:
                ok, out = self.client.copy_to_sftp(c["name"], ip, user, password)
            except Exception as e:
                ok, out = False, f"{type(e).__name__}: {e}"
            if not ok:
                hint = sftp_error_hint(out)
                self.ui(self._log, f"SFTP copy FAILED for {c['name']}.\nRouter console:\n{out}"
                                   + (f"\nHint: {hint}" if hint else ""))
                continue
            c["copied"] = True
            self.ui(self._log, f"SFTP copy OK for {c['name']}:\n{out}")
            try:
                self.client.delete_flash_file(c["name"])
                self.ui(self._log, f"Deleted flash:/{c['name']}.pcap from the router.")
            except Exception as e:
                self.ui(self._log, f"WARNING: could not delete flash:/{c['name']}.pcap: {e}")
        self.ui(self._copy_done)

    def _copy_done(self):
        self._show_progress(False)
        self.busy = False
        left = [c for c in self.captures if not c["copied"]]
        if not left:
            names = ", ".join(c["name"] + ".pcap" for c in self.captures)
            self.update_status("Status: PCAP complete and copied to SFTP.", "green")
            self._log(f"PCAP capture complete and copied to SFTP: {names}")
            self._reset_capture_ui()
            self._set_cap_state("idle")
        else:
            self.update_status("Status: SFTP copy failed - check the details and try again.", "red")
            self._sftp = None
            self.sftp_msg.config(text="Copy failed (see log). Re-enter the details to retry.")
            self._set_cap_state("stopped")

    def _confirm_leave(self):
        """Ask before disconnecting/closing with unfinished captures. -> None (cancel) | 'stop' | 'leave'"""
        if self.cap_state == "idle" or not self.captures:
            return "leave"
        names = ", ".join(c["name"] for c in self.captures)
        if self.cap_state in ("capturing", "stopping"):
            a = messagebox.askyesnocancel(
                "Capture running", f"Capture(s) {names} still running on the router.\n\n"
                "Yes = stop and discard them, No = disconnect and leave them running, Cancel = stay connected.")
            return None if a is None else ("stop" if a else "leave")
        return "leave" if messagebox.askokcancel(
            "PCAP not copied", f"The pcap file(s) are still on the router's flash: ({names}).\n"
            "They have not been copied to SFTP. Disconnect anyway?") else None

    def _discard_all(self):
        for c in self.captures:
            self.client.cleanup_capture(c["name"])

    def reset_capture(self):
        """Throw everything away: stop captures, remove capture points, delete pcaps from flash:."""
        if self.cap_state == "idle" or self.busy:
            return
        if not messagebox.askokcancel("Reset", "Stop and remove all captures and delete any pcap from the "
                                      "router's flash:?\nUncopied capture data will be lost."):
            return
        self.update_status("Status: Resetting capture...", "blue")
        self._set_busy(True)
        threading.Thread(target=self._reset_worker, args=(list(self.captures),), daemon=True).start()

    def _reset_worker(self, caps):
        for c in caps:
            self.client.cleanup_capture(c["name"])
        self.ui(self._reset_done)

    def _reset_done(self):
        self._reset_capture_ui()
        self.busy = False
        self.pcap_log.config(state="normal")
        self.pcap_log.delete("1.0", tk.END)          # start the log from scratch
        self.pcap_log.config(state="disabled")
        self._log("Reset: captures removed from the router, flash: cleaned.")
        self.update_status("Status: Capture reset. You can start a new capture.", "green")
        self._set_cap_state("idle")

    def _set_busy(self, busy):
        self.busy = busy
        self._refresh()

    # ---- idle timeout
    def _reset_idle(self):
        if self._idle_job:
            self.after_cancel(self._idle_job)
            self._idle_job = None
        if self.connected and self.cap_state == "idle":
            self._idle_job = self.after(IDLE_TIMEOUT_MS, self._idle_expired)

    def _idle_expired(self):
        self._idle_job = None
        if self.connected and not self.busy:
            self.disconnect_from_router(message="Status: Disconnected (idle timeout)")
        elif self.connected:
            self._reset_idle()

    # ---- connect / disconnect
    def start_connect(self):
        if self.connected or self.busy:
            return
        try:
            host, port = validate_connect(self.host_entry.get(), self.port_entry.get(),
                                          self.user_entry.get(), self.pass_entry.get())
        except ValueError as e:
            self.update_status(str(e), "red")
            return
        user = self.user_entry.get()
        password = self.pass_entry.get()
        self.pass_entry.delete(0, tk.END)          # do not keep the password in the window
        self._last_host = host
        self.update_status("Status: Connecting...", "orange")
        self._set_busy(True)
        threading.Thread(target=self.connect_to_router, args=(host, port, user, password), daemon=True).start()

    def connect_to_router(self, host, port, user, password):
        ok = False
        try:
            key = self.client.probe_host_key(host, port)
            state, old_fp = self.client.host_key_state(host, port, key)
            if state != "known":
                if not self._confirm_host_key(host, port, key, state, old_fp):
                    raise HostKeyRejected()
                self.client.trust_host_key(host, port, key)
            self.status("Status: Connecting...", "orange")
            if self.client.connect(host, port, user, password):
                ok = True
            else:
                self.status("Status: Connection failed. Device not alive.", "red")
        except HostKeyRejected:
            self.status("Status: Connection cancelled - host key not trusted.", "red")
        except NetmikoAuthenticationException:
            self.status("Status: Connection failed - NetmikoAuthenticationException", "red")
        except (NetmikoTimeoutException, socket.timeout):
            self.status("Status: Connection failed - NetmikoTimeoutException", "red")
        except paramiko.BadHostKeyException:
            self.status("Status: Connection refused - host key mismatch.", "red")
        except Exception as e:
            self.status(f"Status: Unexpected error: {e}", "red")
        finally:
            password = None
        if ok:
            self.ui(self._on_connected)
            self._load_device_info()
        else:
            self.ui(self._set_busy, False)

    def _on_connected(self):
        self.connected = True
        self.busy = False
        self.update_status("Status: Connected!", "green")
        self._refresh()
        self._reset_idle()

    def _load_device_info(self):
        try:
            t, v, h, u = self.client.get_info()
            self.ui(self._set_info, t, v, h, u)
        except Exception as e:
            self.status(f"Error getting info: {e}", "red")
        try:
            self.ui(self._set_pcap_interfaces, self.client.get_pcap_interfaces())
        except Exception as e:
            self.status(f"Error getting interfaces: {e}", "red")

    def disconnect_from_router(self, message="Status: Disconnected"):
        choice = self._confirm_leave()
        if choice is None:
            return
        if self._idle_job:
            self.after_cancel(self._idle_job)
            self._idle_job = None

        def bye(stop):
            if stop:
                self._discard_all()
            self.client.disconnect()
        threading.Thread(target=bye, args=(choice == "stop",), daemon=True).start()
        self._reset_capture_ui()
        self.connected = False
        self.busy = False
        self.update_status(message, "red")
        self._set_info()
        self._set_pcap_interfaces([])
        self._set_output("")

    # ---- host key dialog (worker thread blocks until the user answers)
    def _confirm_host_key(self, host, port, key, state, old_fp):
        done = threading.Event()
        result = {"ok": False}
        self.ui(self._show_host_key_dialog, host, port, fingerprint(key), state, old_fp, result, done)
        done.wait()
        return result["ok"]

    def _show_host_key_dialog(self, host, port, fp, state, old_fp, result, done):
        changed = state == "changed"
        dlg = tk.Toplevel(self)
        dlg.title("WARNING: SSH host key CHANGED" if changed else "Unknown SSH host key")
        dlg.transient(self)
        dlg.resizable(False, False)
        frm = ttk.Frame(dlg, padding=15)
        frm.pack(fill="both", expand=True)
        if changed:
            msg = (f"The host key of {host}:{port} differs from the one you trusted earlier.\n"
                   "The device may have been re-keyed or replaced, or someone may be intercepting the connection.")
        else:
            msg = f"First connection to {host}:{port}.\nDo you trust this device's SSH host key?"
        ttk.Label(frm, text=msg, wraplength=460, foreground="#b00000" if changed else None).pack(anchor="w")
        ttk.Label(frm, text="Fingerprint:", font=("Segoe UI", 9, "bold")).pack(anchor="w", pady=(10, 0))
        e = ttk.Entry(frm, width=60); e.insert(0, fp); e.config(state="readonly"); e.pack(anchor="w")
        if changed and old_fp:
            ttk.Label(frm, text="Previously trusted:", font=("Segoe UI", 9, "bold")).pack(anchor="w", pady=(8, 0))
            e2 = ttk.Entry(frm, width=60); e2.insert(0, old_fp); e2.config(state="readonly"); e2.pack(anchor="w")
        ttk.Label(frm, text="Verify it against the device ('show ip ssh') or your inventory first.",
                  foreground="#555555").pack(anchor="w", pady=(8, 0))
        btns = ttk.Frame(frm)
        btns.pack(anchor="e", pady=(12, 0))

        def finish(ok):
            result["ok"] = ok
            if dlg.winfo_exists():
                dlg.destroy()

        ttk.Button(btns, text="Replace key & continue" if changed else "Trust & continue",
                   command=lambda: finish(True)).pack(side="left", padx=5)
        cancel = ttk.Button(btns, text="Cancel", command=lambda: finish(False))
        cancel.pack(side="left")
        cancel.focus_set()
        dlg.protocol("WM_DELETE_WINDOW", lambda: finish(False))
        dlg.bind("<Destroy>", lambda ev: done.set() if ev.widget is dlg else None)
        dlg.grab_set()

    # ---- traces
    def _start_trace(self, cmd, header_wrap, ok_msg, err_prefix, busy_msg):
        if not self.connected or self.busy:
            return
        self._reset_idle()
        self._set_output("")
        self.update_status(busy_msg, "blue")
        self._set_busy(True)
        threading.Thread(target=self._trace_worker, args=(cmd, header_wrap, ok_msg, err_prefix), daemon=True).start()

    def _trace_worker(self, cmd, wrap, ok_msg, err_prefix):
        try:
            out = self.client.run(cmd)
            text = (f"--- Raw Output from 'show voip trace cover-buffers' ---\n\n{out}\n\n--- End of Output ---"
                    if wrap else out)
            self.ui(self._set_output, text)
            self.status(ok_msg if out.strip() else "Status: Command finished - no matching output.", "green")
        except Exception as e:
            if self.client.device is not None:          # ignore errors caused by a disconnect in between
                self.ui(self._set_output, f"Error: {e}")
                self.status(f"{err_prefix}{e}", "red")
        finally:
            self.ui(self._set_busy, False)
            self.ui(self._reset_idle)

    def start_show_raw_trace(self):
        self._start_trace(RAW_CMD, True, "Status: Raw output displayed.", "Error getting raw trace: ",
                          "Status: Fetching raw trace output...")

    def start_list_calls(self):
        try:
            cmd = build_filtered_cmd(self.calling_entry.get(), self.called_entry.get())
        except ValueError as e:
            self.update_status(str(e), "red")
            return
        self._start_trace(cmd, False, "Status: Raw output displayed.", "Error: ", "Status: Fetching active calls...")

    def start_sip_trace(self):
        try:
            cmd = build_sip_cmd(self.correlator_entry.get())
        except ValueError as e:
            self.update_status(str(e), "red")
            return
        self._start_trace(cmd, False, "Status: SIP trace output displayed.", "Error: ",
                          f"Fetching SIP trace for correlator {self.correlator_entry.get().strip()}...")

    # ---- output tools
    def copy_output(self):
        self.clipboard_clear()
        self.clipboard_append(self.calls_text.get("1.0", "end-1c"))
        self.update_status("Status: Output copied to clipboard.", "green")

    def save_output(self):
        from datetime import datetime
        safe = re.sub(r"[^A-Za-z0-9._-]", "_", self._last_host)
        path = filedialog.asksaveasfilename(
            defaultextension=".txt", filetypes=[("Text file", "*.txt")],
            initialfile=f"cube-trace-{safe}-{datetime.now():%Y%m%d-%H%M%S}.txt")
        if path:
            with open(path, "w", encoding="utf-8") as f:
                f.write(self.calls_text.get("1.0", "end-1c"))
            self.update_status(f"Status: Saved to {path}", "green")

    def on_close(self):
        if self.connected:
            choice = self._confirm_leave()
            if choice is None:
                return
            if choice == "stop":
                self._discard_all()
        self.client.disconnect()
        self.destroy()


if __name__ == "__main__":
    app = CUBEVoIPTracer()
    app.mainloop()
