"""Drives the real v1.3 Tk window (PCAP tab) against the mock server (needs a display).
Run:  venv\\Scripts\\python.exe tests\\gui_smoke_v13.py
"""
import importlib.util, os, sys, tempfile, time
import tkinter as tk
from tkinter import messagebox
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import mock_cisco_server as mock
ROOT = os.path.dirname(HERE)
spec = importlib.util.spec_from_file_location("tracer13", os.path.join(ROOT, "cube_voip_tracer_v1.3.py"))
t = importlib.util.module_from_spec(spec); spec.loader.exec_module(t)
t.POLL_MS = 300                                           # fast status polling for the test
messagebox.askokcancel = lambda *a, **k: True             # auto-confirm dialogs
port, stop_mock = mock.start_mock()
t.CubeClient.__init__.__defaults__ = (os.path.join(tempfile.mkdtemp(), "kh"),)
app = t.CUBEVoIPTracer()
res = []
def check(name, cond): res.append((name, bool(cond))); print(("ok   " if cond else "FAIL ") + name)
def wait(cond, ms=15000):
    end = time.time() + ms / 1000
    while time.time() < end:
        app.update()
        if cond(): return True
        time.sleep(0.03)
    return False
def toplevel():
    return next((w for w in app.winfo_children() if isinstance(w, tk.Toplevel)), None)
def buttons(w):
    out = []
    for c in w.winfo_children():
        if c.winfo_class() == "TButton": out.append(c)
        out += buttons(c)
    return out
def log_text(): return app.pcap_log.get("1.0", "end")
def tick(inf, on=True): app.pcap_vars[inf].set(on)
def state(w): return str(w["state"])
GI0 = "GigabitEthernet0/0/0"
try:
    check("tabs: VoIP Call Tracing selected by default",
          app.tabs.tab(app.tabs.select(), "text") == "VoIP Call Tracing"
          and [app.tabs.tab(x, "text") for x in app.tabs.tabs()] == ["VoIP Call Tracing", "Available Inf for PCAP"])
    app.host_entry.insert(0, "127.0.0.1"); app.port_entry.delete(0, "end"); app.port_entry.insert(0, str(port))
    app.user_entry.insert(0, "admin"); app.pass_entry.insert(0, "secret")
    app.start_connect()
    wait(lambda: toplevel() is not None)
    next(b for b in buttons(toplevel()) if "Trust" in b["text"]).invoke()
    check("connected", wait(lambda: app.connected))
    check("PCAP interfaces listed (up/up, gigabit, with IP)",
          wait(lambda: list(app.pcap_vars) == [GI0, "GigabitEthernet0/0/1", "GigabitEthernet0"]))
    texts = [cb["text"] for cb in app.pcap_checks]
    check("option text has inf, ip, status + description line",
          texts[0] == "GigabitEthernet0/0/0, 10.192.251.33, up/up\n*** INTERNAL  ***" and texts[1].count("\n") == 0)
    app.tabs.select(app.pcap_frame); app.update()
    check("Capture now! enabled, Stop/Copy/Reset hidden", state(app.pcap_button) == "normal"
          and not app.stop_button.winfo_ismapped() and not app.reset_button.winfo_ismapped())

    # ---- failure on start: all or nothing, UI back to idle
    mock.reset_state(fail_start=True)
    tick(GI0); tick("GigabitEthernet0/0/1")
    app.start_capture()
    check("failed start -> idle again", wait(lambda: not app.busy and app.cap_state == "idle"))
    lbls = [w["text"] for w in app.cap_status_frame.winfo_children()]
    check("error shown to the user", lbls and "NOT capturing" in lbls[0] and "Unable to activate" in lbls[0])
    check("no Stop / SFTP shown, checkboxes + Capture usable again",
          not app.stop_button.winfo_ismapped() and not app.sftp_frame.winfo_ismapped()
          and state(app.pcap_button) == "normal" and all(state(c) == "normal" for c in app.pcap_checks))
    check("router left clean after failure", mock.STATE["captures"] == {} and mock.STATE["flash"] == set())

    # ---- no interface ticked
    tick(GI0, False); tick("GigabitEthernet0/0/1", False)
    app.start_capture()
    check("nothing ticked -> message, no capture", "tick at least one" in app.status_label["text"] and app.cap_state == "idle")

    # ---- happy path
    mock.reset_state()
    tick(GI0)
    app.start_capture()
    check("capturing state", wait(lambda: app.cap_state == "capturing"))
    name = app.captures[0]["name"]
    check("cap name format", len(name.split("_")) == 3 and name.startswith("gi000_"))
    check("Capture now! greyed out, Stop shown+enabled, checkboxes disabled",
          state(app.pcap_button) == "disabled" and app.stop_button.winfo_ismapped() and state(app.stop_button) == "normal"
          and all(state(c) == "disabled" for c in app.pcap_checks))
    check("pcap_status from start output", f"Started capture point : {name}" in app.captures[0]["label"]["text"])
    check("5s poll updates status to 'is capturing' (green)",
          wait(lambda: app.captures[0]["label"]["text"] == f"Capturing Status: {name} is capturing"))
    check("status label green", str(app.captures[0]["label"]["foreground"]) == "green")
    mock.STATE["captures"][name]["active"] = False
    check("not Active -> 'is not capturing' (red)",
          wait(lambda: app.captures[0]["label"]["text"] == f"Capturing Status: {name} is not capturing")
          and str(app.captures[0]["label"]["foreground"]) == "red")
    mock.STATE["captures"][name]["active"] = True

    app.stop_capture()
    check("SFTP box appears after stop", wait(lambda: app.cap_state == "stopped" and app.sftp_frame.winfo_ismapped()))
    check("status line no longer says 'is capturing' after stop",
          "stopped" in app.captures[0]["label"]["text"] and "is capturing" not in app.captures[0]["label"]["text"])
    check("pcap exported to flash, capture point removed", mock.STATE["flash"] == {f"{name}.pcap"} and mock.STATE["captures"] == {})
    app.sftp_confirmed()
    check("empty SFTP fields rejected", app.cap_state == "stopped" and "fill in" in app.sftp_msg["text"])
    app.sftp_ip.insert(0, "10.0.0.5"); app.sftp_user.insert(0, "bob"); app.sftp_pass.insert(0, "s3cret")
    app.sftp_confirmed(); app.update()
    check("Copy to SFTP! shown, Stop greyed out, popup gone, password cleared",
          app.copy_sftp_button.winfo_ismapped() and state(app.copy_sftp_button) == "normal"
          and state(app.stop_button) == "disabled" and not app.sftp_frame.winfo_ismapped() and app.sftp_pass.get() == "")
    app.copy_to_sftp()
    check("copy finishes, back to idle", wait(lambda: app.cap_state == "idle" and not app.busy))
    check("file copied via sftp and deleted from flash", len(mock.STATE["copies"]) == 1 and mock.STATE["flash"] == set())
    check("completion message shown, password not logged",
          "complete and copied to SFTP" in log_text() and "s3cret" not in log_text()
          and "complete and copied" in app.status_label["text"])
    check("buttons reset after completion", not app.stop_button.winfo_ismapped() and state(app.pcap_button) == "normal")

    # ---- SFTP server not reachable: pre-check stops the copy, console output + hint are logged
    mock.reset_state(fail_ping=True, fail_tcp="timeout")
    tick(GI0); app.start_capture(); wait(lambda: app.cap_state == "capturing")
    app.stop_capture(); wait(lambda: app.cap_state == "stopped")
    app.sftp_ip.insert(0, "10.0.0.5"); app.sftp_user.insert(0, "bob"); app.sftp_pass.insert(0, "x"); app.sftp_confirmed()
    app.copy_to_sftp()
    check("unreachable server -> back to SFTP box, copy not attempted",
          wait(lambda: app.cap_state == "stopped" and app.sftp_frame.winfo_ismapped()) and mock.STATE["copies"] == []
          and not any(c.startswith("copy ") for c in mock.STATE["log"]))
    check("log has ping + telnet console output and plain-language verdict",
          "Success rate is 0 percent" in log_text() and "Connection timed out" in log_text() and "STOP:" in log_text())
    check("pcap still on flash", len(mock.STATE["flash"]) == 1)
    # ICMP blocked but TCP 22 open -> continues and succeeds
    mock.STATE["fail_tcp"] = False
    app.sftp_ip.delete(0, "end"); app.sftp_user.delete(0, "end")
    app.sftp_ip.insert(0, "10.0.0.5"); app.sftp_user.insert(0, "bob"); app.sftp_pass.insert(0, "x"); app.sftp_confirmed()
    app.copy_to_sftp()
    check("ping blocked but port 22 open -> copy done", wait(lambda: app.cap_state == "idle" and not app.busy)
          and len(mock.STATE["copies"]) == 1 and mock.STATE["flash"] == set())

    # ---- copy failure -> retry possible, then Reset clears everything incl. log
    mock.reset_state(fail_copy=True)
    tick(GI0); app.start_capture(); wait(lambda: app.cap_state == "capturing")
    app.stop_capture(); wait(lambda: app.cap_state == "stopped")
    app.sftp_ip.insert(0, "10.0.0.5"); app.sftp_user.insert(0, "bob"); app.sftp_pass.insert(0, "x"); app.sftp_confirmed()
    app.copy_to_sftp()
    check("failed copy -> SFTP box again, error in log",
          wait(lambda: app.cap_state == "stopped" and app.sftp_frame.winfo_ismapped()) and "Connection timed out" in log_text()
          and "Hint:" in log_text() and "Router console:" in log_text())
    check("pcap kept in flash after failed copy", len(mock.STATE["flash"]) == 1)
    app.reset_capture()
    check("Reset -> idle, flash + capture cleaned", wait(lambda: app.cap_state == "idle" and not app.busy)
          and mock.STATE["flash"] == set() and mock.STATE["captures"] == {})
    check("Reset clears the log (only the reset line is left)",
          log_text().strip().count("\n") == 0 and "Reset" in log_text())
    check("Reset: checkboxes + Capture usable, Reset hidden", state(app.pcap_button) == "normal"
          and not app.reset_button.winfo_ismapped() and all(state(c) == "normal" for c in app.pcap_checks))

    # ---- disconnect mid-capture (user answers 'stop and discard')
    tick(GI0); app.start_capture(); wait(lambda: app.cap_state == "capturing")
    messagebox.askyesnocancel = lambda *a, **k: True
    app.disconnect_from_router()
    check("disconnect mid-capture discards capture on router",
          wait(lambda: mock.STATE["captures"] == {}) and not app.connected and app.cap_state == "idle")
    check("PCAP list emptied on disconnect", app.pcap_vars == {})
finally:
    stop_mock(); app.destroy()
sys.exit(0 if all(ok for _, ok in res) else 1)
