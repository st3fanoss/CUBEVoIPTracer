"""CUBE VoIP Tracer v1.2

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
import tkinter as tk
from tkinter import ttk, scrolledtext, filedialog

import paramiko
from netmiko import ConnectHandler, NetmikoAuthenticationException, NetmikoTimeoutException

APP_VERSION = "1.2"
FOOTER_TEXT = "Stefanos Stavropoulos  ·  stefanos@stavropoulos.me"   # <-- edit name / contact here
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
        self.geometry("800x840")
        try:
            self.iconbitmap(resource_path("app_icon.ico"))
        except tk.TclError:
            pass

        self.client = CubeClient()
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

        info_frame = ttk.LabelFrame(input_frame, text="Device Information", padding="10")
        info_frame.grid(row=0, column=1, rowspan=5, padx=20, pady=5, sticky="ne")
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
        ttk.Label(self, text=FOOTER_TEXT, foreground="#666666", anchor="center").pack(side="bottom", fill="x", pady=4)

        calls_frame = ttk.LabelFrame(self, text="VoIP Call Tracing", padding="10")
        calls_frame.pack(fill="both", expand=True)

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

    def _set_busy(self, busy):
        self.busy = busy
        self._refresh()

    # ---- idle timeout
    def _reset_idle(self):
        if self._idle_job:
            self.after_cancel(self._idle_job)
            self._idle_job = None
        if self.connected:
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

    def disconnect_from_router(self, message="Status: Disconnected"):
        if self._idle_job:
            self.after_cancel(self._idle_job)
            self._idle_job = None
        threading.Thread(target=self.client.disconnect, daemon=True).start()
        self.connected = False
        self.busy = False
        self.update_status(message, "red")
        self._set_info()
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
        self.client.disconnect()
        self.destroy()


if __name__ == "__main__":
    app = CUBEVoIPTracer()
    app.mainloop()
