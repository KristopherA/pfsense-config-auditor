"""Fixture tests for pfsense_config_auditor.py (synthetic configs only)."""
import os
import re
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SCRIPT = os.path.join(ROOT, "pfsense_config_auditor.py")
RISKY = os.path.join(ROOT, "fixtures", "risky-config.xml")
CLEAN = os.path.join(ROOT, "fixtures", "clean-config.xml")
SECRETS = ("FAKE-PASSWORD-HASH-PLACEHOLDER", "FAKE-PRIVATE-KEY-PLACEHOLDER", "FAKE-PSK-PLACEHOLDER")


def run(*args):
    p = subprocess.run([sys.executable, SCRIPT, *args], capture_output=True, text=True)
    return p.returncode, p.stdout, p.stderr


def blocks(report):
    """Return list of (severity, check, text) for each finding block."""
    out = []
    for m in re.finditer(r"^\[(HIGH|MEDIUM|LOW)\] (F\d+) .*?\n(.*?)(?=\n\[|\n\nSKIPPED)", report, re.S | re.M):
        out.append((m.group(1), m.group(2), m.group(0)))
    return out


def found(report, check):
    return [b for b in blocks(report) if b[1] == check]


class AuditorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rc, cls.rep, cls.err = run(RISKY)
        cls.crc, cls.crep, _ = run(CLEAN)

    def test_f1_broad_allow(self):
        hits = found(self.rep, "F1")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0][0], "HIGH")
        self.assertIn("Allow all on LAN", hits[0][2])

    def test_f2_broad_allow_wan(self):
        hits = found(self.rep, "F2")
        self.assertEqual(len(hits), 1)
        self.assertIn("WAN open tcp", hits[0][2])

    def test_f3_broad_network(self):
        hits = found(self.rep, "F3")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0][0], "MEDIUM")
        self.assertIn("198.51.100.0/8", hits[0][2])

    def test_f4_wan_admin_port(self):
        hits = found(self.rep, "F4")
        self.assertEqual(len(hits), 2)
        text = " ".join(h[2] for h in hits)
        self.assertIn("SSH from internet", text)
        self.assertIn("Forward HTTPS", text)
        self.assertTrue(all(h[0] == "HIGH" for h in hits))

    def test_f5_wan_web_admin(self):
        hits = found(self.rep, "F5")
        self.assertTrue(hits)
        self.assertTrue(all(h[0] == "MEDIUM" for h in hits))
        self.assertIn("SSH from internet", " ".join(h[2] for h in hits))

    def test_f6_unused_alias(self):
        hits = found(self.rep, "F6")
        self.assertEqual(len(hits), 0)  # OLD_NETS is used by NESTED, NESTED by a rule

    def test_f6_unused_alias_detected(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "c.xml")
            with open(CLEAN) as fh:
                xml = fh.read().replace("</aliases>", "<alias><name>LONELY</name><type>host</type>"
                                        "<address>192.0.2.99</address></alias></aliases>")
            with open(p, "w") as fh:
                fh.write(xml)
            rc, rep, _ = run(p)
            hits = found(rep, "F6")
            self.assertEqual(len(hits), 1)
            self.assertIn("LONELY", hits[0][2])

    def test_f7_disabled_rule(self):
        hits = found(self.rep, "F7")
        self.assertEqual(len(hits), 1)
        self.assertIn("old dns test rule", hits[0][2])

    def test_f8_stale_rule(self):
        hits = found(self.rep, "F8")
        self.assertEqual(len(hits), 1)
        self.assertIn("old dns test rule", hits[0][2])

    def test_f9_shadowed_opposite_action(self):
        hits = found(self.rep, "F9")
        high = [h for h in hits if h[0] == "HIGH"]
        self.assertEqual(len(high), 2)  # block #6 after allow-all, pass #7 after block #6
        hits = [h for h in high if "Allow one host 8080" in h[2]]
        self.assertEqual(len(hits), 1)
        self.assertIn("Allow one host 8080", hits[0][2])
        self.assertIn("Block web hosts 8080", hits[0][2])

    def test_f10_duplicate(self):
        hits = found(self.rep, "F10")
        self.assertEqual(len(hits), 1)
        self.assertIn("App copy B", hits[0][2])

    def test_clean_fixture_has_no_findings(self):
        self.assertEqual(self.crc, 0)
        self.assertEqual(blocks(self.crep), [])
        self.assertIn("No findings.", self.crep)

    def test_exit_code_high(self):
        self.assertEqual(self.rc, 1)

    def test_secrets_not_in_report(self):
        for s in SECRETS:
            self.assertNotIn(s, self.rep)
            self.assertNotIn(s, self.crep)
            self.assertNotIn(s, self.err)

    def test_report_header_and_ascii(self):
        for key in ("Input file:", "Input SHA-256:", "Config version: 23.9", "Run time:",
                    "Script version:", "SUMMARY", "FINDINGS", "SKIPPED", "CAVEATS"):
            self.assertIn(key, self.rep)
        self.rep.encode("ascii")
        self.assertIn("tracker 1000000001", self.rep)

    def test_output_file_and_settings(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "r.txt")
            cfg = os.path.join(d, "a.conf")
            with open(cfg, "w") as fh:
                fh.write("# settings\nADMIN_PORTS=8443\nBROAD_PREFIX_MAX=4\n")
            rc, rep, _ = run(RISKY, "--config", cfg, "--output", out)
            self.assertEqual(rep, "")
            with open(out) as fh:
                rep = fh.read()
            self.assertEqual(found(rep, "F4"), [])
            self.assertEqual(found(rep, "F3"), [])

    def test_input_errors(self):
        rc, _, err = run(os.path.join(ROOT, "fixtures", "does-not-exist.xml"))
        self.assertEqual(rc, 2)
        self.assertIn("error:", err)
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "bad.xml")
            with open(p, "w") as fh:
                fh.write("<pfsense><filter>")
            self.assertEqual(run(p)[0], 2)
            with open(p, "w") as fh:
                fh.write('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><pfsense/>')
            self.assertEqual(run(p)[0], 2)
        self.assertEqual(run()[0], 2)

    def test_no_network_imports(self):
        with open(SCRIPT) as fh:
            src = fh.read()
        mods = set(re.findall(r"^\s*(?:import|from)\s+([\w.]+)", src, re.M))
        banned = {"socket", "http", "urllib", "ftplib", "smtplib", "ssl", "requests",
                  "subprocess", "telnetlib", "asyncio", "xmlrpc"}
        self.assertEqual({m.split(".")[0] for m in mods} & banned, set())


if __name__ == "__main__":
    unittest.main()
