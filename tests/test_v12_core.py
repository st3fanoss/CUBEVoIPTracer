"""Tests for the non-GUI core of cube_voip_tracer_v1.2.py against a mock Cisco SSH server.
Run:  venv\\Scripts\\python.exe tests\\test_v12_core.py      (self-contained: uses a paramiko mock server)
"""
import importlib.util
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from mock_cisco_server import start_mock
ROOT = os.path.dirname(HERE)
spec = importlib.util.spec_from_file_location("tracer", os.path.join(ROOT, "cube_voip_tracer_v1.2.py"))
tracer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tracer)


class Core(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.port, cls._stop = start_mock()
        cls.tmp = tempfile.mkdtemp()
        cls.kh = os.path.join(cls.tmp, "known_hosts")

    @classmethod
    def tearDownClass(cls):
        cls._stop()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    # ---- validation
    def test_validate_connect(self):
        self.assertEqual(tracer.validate_connect("10.0.0.1", "", "u", "p"), ("10.0.0.1", 22))
        self.assertEqual(tracer.validate_connect("cube.example.com", "2222", "u", "p"), ("cube.example.com", 2222))
        for bad in [("", "22", "u", "p"), ("-oProxy", "22", "u", "p"), ("a b", "22", "u", "p"),
                    ("h", "99999", "u", "p"), ("h", "22", "u\nx", "p"), ("h", "22", "u", "")]:
            with self.assertRaises(ValueError):
                tracer.validate_connect(*bad)

    def test_filter_cmd(self):
        f = tracer.build_filtered_cmd
        self.assertEqual(f("+4179", "+4144"), r"show voip trace cover-buffers | sec \+4179:\+4144")
        self.assertEqual(f("100", ""), "show voip trace cover-buffers | sec 100:")
        self.assertEqual(f("", "200"), "show voip trace cover-buffers | sec :200")
        for bad in [("", ""), ("1\nreload", ""), ("1 | inc x", ""), ("12?", ""), ("", "a;b"), ("x" * 41, "")]:
            with self.assertRaises(ValueError):
                f(*bad)

    def test_sip_cmd(self):
        self.assertEqual(tracer.build_sip_cmd(" 12345 "), "show voip trace correlator 12345")
        for bad in ["", "1; reload", "1 2", "a|b"]:
            with self.assertRaises(ValueError):
                tracer.build_sip_cmd(bad)

    # ---- full flow
    def test_flow(self):
        c = tracer.CubeClient(self.kh)
        key = c.probe_host_key("127.0.0.1", self.port)
        state, old = c.host_key_state("127.0.0.1", self.port, key)
        self.assertEqual((state, old), ("new", None))

        # unknown key is refused by netmiko itself (strict) until trusted
        with self.assertRaises(Exception):
            c.connect("127.0.0.1", self.port, "admin", "secret")

        c.trust_host_key("127.0.0.1", self.port, key)
        self.assertEqual(c.host_key_state("127.0.0.1", self.port, key)[0], "known")

        with self.assertRaises(tracer.NetmikoAuthenticationException):
            c.connect("127.0.0.1", self.port, "admin", "wrong")

        self.assertTrue(c.connect("127.0.0.1", self.port, "admin", "secret"))
        self.assertEqual(c.get_info(), ("C8000V", "17.09.04", "CUBE1", "3 weeks, 2 days, 4 hours, 11 minutes"))
        self.assertEqual(c.run(tracer.RAW_CMD), "call 1: +41791234567:+41445556677\ncall 2: 100:200")
        self.assertEqual(c.run(tracer.build_filtered_cmd("+4179", "+4144")), r"filtered:\+4179:\+4144")
        self.assertEqual(c.run(tracer.build_sip_cmd("777")), "SIP trace for 777")
        c.disconnect()
        self.assertFalse(c.alive)

    def test_changed_key_detected(self):
        c = tracer.CubeClient(os.path.join(self.tmp, "kh2"))
        key = c.probe_host_key("127.0.0.1", self.port)
        # store a different key for the same host
        import paramiko
        fake = paramiko.RSAKey.generate(2048)
        c.trust_host_key("127.0.0.1", self.port, fake)
        state, old = c.host_key_state("127.0.0.1", self.port, key)
        self.assertEqual(state, "changed")
        self.assertTrue(old.startswith("SHA256:"))
        # strict connect must refuse the mismatching key
        with self.assertRaises(Exception):
            c.connect("127.0.0.1", self.port, "admin", "secret")


if __name__ == "__main__":
    unittest.main(verbosity=2)
