"""Drives the real Tk window against the mock server (needs a display)."""
import importlib.util, os, sys, tempfile
import tkinter as tk
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
from mock_cisco_server import start_mock
ROOT = os.path.dirname(HERE)
spec = importlib.util.spec_from_file_location("tracer", os.path.join(ROOT, "cube_voip_tracer_v1.2.py"))
t = importlib.util.module_from_spec(spec); spec.loader.exec_module(t)
port, stop_mock = start_mock()
t.CubeClient.__init__.__defaults__ = (os.path.join(tempfile.mkdtemp(), "kh"),)
app = t.CUBEVoIPTracer()
res = []
def check(name, cond): res.append((name, bool(cond))); print(("ok   " if cond else "FAIL ") + name)
def wait(cond, ms=15000):
    app.update()
    import time; end = time.time() + ms/1000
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
try:
    check("starts disconnected, trace buttons disabled", str(app.show_raw_trace_button["state"]) == "disabled" and str(app.connect_button["state"]) == "normal")
    app.host_entry.insert(0, "127.0.0.1"); app.port_entry.delete(0, "end"); app.port_entry.insert(0, str(port))
    app.user_entry.insert(0, "admin"); app.pass_entry.insert(0, "secret")
    app.start_connect()
    check("password cleared after Connect", app.pass_entry.get() == "")
    check("host key dialog appears", wait(lambda: toplevel() is not None))
    trust = next(b for b in buttons(toplevel()) if "Trust" in b["text"]); trust.invoke()
    check("connected", wait(lambda: app.connected))
    check("status connected", "Connected" in app.status_label["text"])
    check("device info shown", wait(lambda: app.info_labels["hostname"]["text"] == "CUBE1"))
    check("version/type shown", app.info_labels["version"]["text"] == "17.09.04" and app.info_labels["type"]["text"] == "C8000V")
    check("trace buttons enabled", wait(lambda: str(app.show_raw_trace_button["state"]) == "normal"))
    app.start_show_raw_trace()
    check("raw trace output", wait(lambda: "call 2: 100:200" in app.calls_text.get("1.0", "end")))
    check("raw header present", "--- End of Output ---" in app.calls_text.get("1.0", "end"))
    wait(lambda: not app.busy)
    app.calling_entry.insert(0, "+4179"); app.start_list_calls()
    check("filtered (calling only)", wait(lambda: "filtered:\\+4179:" in app.calls_text.get("1.0", "end")))
    wait(lambda: not app.busy)
    app.correlator_entry.insert(0, "42"); app.start_sip_trace()
    check("sip trace", wait(lambda: "SIP trace for 42" in app.calls_text.get("1.0", "end")))
    wait(lambda: not app.busy)
    app.correlator_entry.delete(0, "end"); app.correlator_entry.insert(0, "1;reload"); app.start_sip_trace()
    check("injection rejected in GUI", "Invalid" in app.status_label["text"])
    app.copy_output(); check("copy to clipboard", "SIP trace for 42" in app.clipboard_get())
    app.disconnect_from_router()
    check("disconnect resets UI", not app.connected and app.info_labels["hostname"]["text"] == "N/A" and app.calls_text.get("1.0", "end-1c") == "")
    app.host_entry.config(state="normal")
    check("connect re-enabled", str(app.connect_button["state"]) == "normal")
finally:
    stop_mock(); app.destroy()
sys.exit(0 if all(ok for _, ok in res) else 1)
