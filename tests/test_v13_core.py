"""Tests for the non-GUI core of cube_voip_tracer_v1.3.py (PCAP feature) against the mock Cisco SSH server.
Run:  venv\\Scripts\\python.exe tests\\test_v13_core.py
"""
import importlib.util
import os
import shutil
import sys
import tempfile
import unittest
from datetime import datetime

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import mock_cisco_server as mock
ROOT = os.path.dirname(HERE)
spec = importlib.util.spec_from_file_location("tracer13", os.path.join(ROOT, "cube_voip_tracer_v1.3.py"))
t = importlib.util.module_from_spec(spec)
spec.loader.exec_module(t)

BRIEF = mock.IP_BRIEF


class Helpers(unittest.TestCase):
    def test_parse_ip_interface_brief(self):
        rows = t.parse_ip_interface_brief("lab-cube-1#show ip interface brief\n" + BRIEF)
        self.assertEqual(len(rows), 5)
        self.assertEqual(rows[0], {"inf": "GigabitEthernet0/0/0", "inf_ip_address": "10.192.251.33",
                                   "inf_status": "up", "inf_protocol": "up"})
        self.assertEqual(rows[2]["inf_status"], "administratively down")
        self.assertEqual(rows[2]["inf_protocol"], "down")

    def test_pcap_candidates_only_gig_upup_with_ip(self):
        c = t.pcap_candidates(t.parse_ip_interface_brief(BRIEF))
        self.assertEqual([i["inf"] for i in c], ["GigabitEthernet0/0/0", "GigabitEthernet0/0/1", "GigabitEthernet0"])

    def test_description_and_option_text(self):
        self.assertEqual(t.parse_description("x\n  Description: *** INTERNAL  ***\n  Internet"), "*** INTERNAL  ***")
        self.assertEqual(t.parse_description("no description here"), "")
        i = {"inf": "Gi0", "inf_ip_address": "1.1.1.1", "inf_status": "up", "inf_protocol": "up"}
        self.assertEqual(t.format_inf_option(i), "Gi0, 1.1.1.1, up/up")
        i["inf_description"] = "LAN"
        self.assertEqual(t.format_inf_option(i), "Gi0, 1.1.1.1, up/up\nLAN")

    def test_cap_name(self):
        self.assertEqual(t.make_cap_name("GigabitEthernet0/0/0", datetime(2026, 12, 10, 14, 35)), "gi000_10122026_1435")
        self.assertEqual(t.make_cap_name("GigabitEthernet0", datetime(2026, 12, 16, 9, 5)), "gi0_16122026_0905")
        self.assertEqual(t.make_cap_name("GigabitEthernet0/0/0.100", datetime(2026, 1, 2, 0, 0)), "gi000100_02012026_0000")

    def test_cap_progress(self):
        self.assertEqual(t.parse_cap_progress("  Target Type:\n   Status : Active\n  Filter"), "Active")
        self.assertEqual(t.parse_cap_progress("   Status : Inactive"), "Inactive")
        self.assertEqual(t.parse_cap_progress("nothing"), "")

    def test_cli_error(self):
        for bad in ["% Invalid input detected", "Unable to activate Capture.", "%Error opening sftp://x (timed out)",
                    "Export failed"]:
            self.assertTrue(t.cli_error(bad), bad)
        for good in ["", "Started capture point : gi000_1_2", "Exported Successfully", "%Warning: something"]:
            self.assertFalse(t.cli_error(good), good)

    def test_validate_sftp(self):
        self.assertEqual(t.validate_sftp(" 10.0.0.5 ", "bob", "p@ss:/word"), ("10.0.0.5", "bob"))
        for bad in [("", "u", "p"), ("1.2.3.4", "", "p"), ("1.2.3.4", "u", ""), ("-x", "u", "p"), ("a b", "u", "p"),
                    ("1.2.3.4", "u;reload", "p"), ("1.2.3.4", "u", "p\nreload"), ("1.2.3.4", "u", "x" * 300)]:
            with self.assertRaises(ValueError):
                t.validate_sftp(*bad)


class Reachability(unittest.TestCase):
    def test_verdict(self):
        v = t.reachability_verdict
        self.assertTrue(v(True, True)[0])
        ok, msg = v(False, True)
        self.assertTrue(ok); self.assertIn("ICMP", msg)                  # ping blocked but port open -> go on
        ok, msg = v(True, False, "% Connection timed out")
        self.assertFalse(ok); self.assertIn("TCP port 22", msg)
        ok, msg = v(False, False, "% Connection timed out")
        self.assertFalse(ok); self.assertIn("route", msg)
        ok, msg = v(True, False, "% Connection refused by remote host")
        self.assertFalse(ok); self.assertIn("REFUSED", msg)
        self.assertTrue(v(True, None)[0])                                # could not test -> try the copy

    def test_error_hint(self):
        h = t.sftp_error_hint
        self.assertIn("timeout", h("% Connection timed out; remote host not responding"))
        self.assertIn("refused", h("%Error: Connection refused"))
        self.assertIn("login", h("%Error writing: Permission denied"))
        self.assertIn("route", h("% No route to host").lower())
        self.assertEqual(h("something unknown"), "")


class Router(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.port, cls._stop = mock.start_mock()
        cls.tmp = tempfile.mkdtemp()

    @classmethod
    def tearDownClass(cls):
        cls._stop()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def setUp(self):
        mock.reset_state()
        self.c = t.CubeClient(os.path.join(self.tmp, "kh"))
        key = self.c.probe_host_key("127.0.0.1", self.port)
        self.c.trust_host_key("127.0.0.1", self.port, key)
        self.assertTrue(self.c.connect("127.0.0.1", self.port, "admin", "secret"))

    def tearDown(self):
        self.c.disconnect()

    def test_get_pcap_interfaces(self):
        r = self.c.get_pcap_interfaces()
        self.assertEqual([i["inf"] for i in r], ["GigabitEthernet0/0/0", "GigabitEthernet0/0/1", "GigabitEthernet0"])
        self.assertEqual([i["inf_description"] for i in r], ["*** INTERNAL  ***", "", "Management"])
        self.assertNotIn("show interface GigabitEthernet0/0/2", mock.STATE["log"])   # down interface not queried

    def test_full_capture_flow(self):
        name = "gi000_16122026_1344"
        out = self.c.start_capture("GigabitEthernet0/0/0", name)
        self.assertEqual(out, f"Started capture point : {name}")
        self.assertIn(f"monitor capture {name} buffer size 100 interface GigabitEthernet0/0/0 both match any",
                      mock.STATE["log"])
        self.assertIn(f"monitor capture {name} limit pps 1000000", mock.STATE["log"])
        self.assertNotIn("conf t", mock.STATE["log"])
        self.assertEqual(self.c.capture_progress(name), "Active")

        self.c.stop_and_export("GigabitEthernet0/0/0", name)
        self.assertEqual(mock.STATE["flash"], {f"{name}.pcap"})
        self.assertEqual(mock.STATE["captures"], {})          # capture point removed again
        log = mock.STATE["log"]
        self.assertLess(log.index(f"monitor capture {name} stop"), log.index(f"monitor capture {name} export flash:/{name}.pcap"))
        self.assertIn(f"no monitor capture {name} limit pps 1000000", log)

        ok, out = self.c.copy_to_sftp(name, "10.0.0.5", "bob", "p@ss:/w?rd#")
        self.assertTrue(ok, out)
        self.assertNotIn("p@ss", out)
        copied = mock.STATE["copies"][0][1]
        self.assertEqual(copied, f"sftp://bob:p%40ss%3A%2Fw%3Frd%23@10.0.0.5/{name}.pcap")   # password URL-encoded
        self.c.delete_flash_file(name)
        self.assertEqual(mock.STATE["flash"], set())

    def test_start_failure_rolls_back(self):
        mock.reset_state(fail_start=True)
        with self.assertRaises(RuntimeError) as cm:
            self.c.start_capture("GigabitEthernet0/0/0", "gi000_x")
        self.assertIn("Unable to activate Capture", str(cm.exception))
        self.assertEqual(mock.STATE["captures"], {})
        self.assertEqual(mock.STATE["flash"], set())

    def test_bad_interface_name_never_sent(self):
        with self.assertRaises(RuntimeError):
            self.c.start_capture("Gi0; reload", "x")
        self.assertFalse(any("reload" in c for c in mock.STATE["log"]))

    def test_export_failure_cleans_everything(self):
        self.c.start_capture("GigabitEthernet0/0/0", "gi000_y")
        mock.STATE["fail_export"] = True
        with self.assertRaises(RuntimeError):
            self.c.stop_and_export("GigabitEthernet0/0/0", "gi000_y")
        self.assertEqual(mock.STATE["captures"], {})
        self.assertEqual(mock.STATE["flash"], set())          # half-written file removed

    def test_copy_failure_keeps_file(self):
        self.c.start_capture("GigabitEthernet0/0/0", "gi000_z")
        self.c.stop_and_export("GigabitEthernet0/0/0", "gi000_z")
        mock.STATE["fail_copy"] = True
        ok, out = self.c.copy_to_sftp("gi000_z", "10.0.0.5", "bob", "secret")
        self.assertFalse(ok)
        self.assertIn("Connection timed out", out)
        self.assertNotIn("secret", out)
        self.assertEqual(mock.STATE["flash"], {"gi000_z.pcap"})   # kept so the user can retry

    def test_ping_check(self):
        ok, out = self.c.ping_check("10.0.0.5")
        self.assertTrue(ok); self.assertIn("100 percent", out)
        mock.STATE["fail_ping"] = True
        ok, out = self.c.ping_check("10.0.0.5")
        self.assertFalse(ok); self.assertIn("0 percent", out)
        with self.assertRaises(ValueError):
            self.c.ping_check("1.2.3.4; reload")

    def test_tcp_check_open_and_session_cleaned_up(self):
        state, out = self.c.tcp_check("10.0.0.5", 22)
        self.assertIs(state, True); self.assertIn("Open", out)
        self.assertIn("disconnect", mock.STATE["log"])            # telnet session closed again
        self.assertEqual(self.c.get_info()[2], "CUBE1")             # SSH session still usable afterwards

    def test_tcp_check_failures(self):
        mock.STATE["fail_tcp"] = "timeout"
        state, out = self.c.tcp_check("10.0.0.5", 22)
        self.assertIs(state, False); self.assertIn("timed out", out)
        mock.STATE["fail_tcp"] = "refused"
        state, out = self.c.tcp_check("10.0.0.5", 22)
        self.assertIs(state, False); self.assertIn("refused", out)
        self.assertEqual(self.c.get_info()[2], "CUBE1")

    def test_password_equal_to_user_masked_only_in_url(self):
        self.c.start_capture("GigabitEthernet0/0/0", "gi000_m")
        self.c.stop_and_export("GigabitEthernet0/0/0", "gi000_m")
        mock.STATE["fail_copy"] = True
        ok, out = self.c.copy_to_sftp("gi000_m", "10.0.0.5", "cisco", "cisco")
        self.assertFalse(ok)
        self.assertNotIn("cisco:cisco@", out)

    def test_cleanup_capture(self):
        self.c.start_capture("GigabitEthernet0/0/0", "gi000_c")
        self.c.stop_and_export("GigabitEthernet0/0/0", "gi000_c")
        self.c.start_capture("GigabitEthernet0/0/1", "gi001_c")
        self.c.cleanup_capture("gi000_c")
        self.c.cleanup_capture("gi001_c")
        self.assertEqual((mock.STATE["captures"], mock.STATE["flash"]), ({}, set()))


if __name__ == "__main__":
    unittest.main(verbosity=2)
