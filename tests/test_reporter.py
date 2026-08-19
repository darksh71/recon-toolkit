import json
import os
import tempfile
import unittest

from recon.reporter import Reporter


SAMPLE_HOSTS = [
    {
        "ip": "192.168.1.1",
        "status": "up",
        "hostname": "router.local",
        "ttl": 64,
        "os_guess": "Linux (TTL≤64)",
        "ports": [
            {"port": 80,  "protocol": "tcp", "state": "open",   "service": "HTTP",  "banner": "Apache/2.4"},
            {"port": 443, "protocol": "tcp", "state": "open",   "service": "HTTPS", "banner": ""},
            {"port": 22,  "protocol": "tcp", "state": "closed", "service": "SSH",   "banner": ""},
        ],
    },
    {
        "ip": "192.168.1.2",
        "status": "down",
        "ports": [],
    },
]


class TestReporterBuild(unittest.TestCase):
    def setUp(self):
        self.reporter = Reporter()
        self.results = self.reporter.build(
            target="192.168.1.0/24",
            mode="full",
            hosts=SAMPLE_HOSTS,
            ports_scanned=[22, 80, 443],
            duration_sec=5.42,
        )

    def test_meta_fields(self):
        for field in ("tool", "version", "target", "mode", "scan_start", "duration_sec", "ports_scanned"):
            self.assertIn(field, self.results["meta"])

    def test_meta_values(self):
        meta = self.results["meta"]
        self.assertEqual(meta["target"], "192.168.1.0/24")
        self.assertEqual(meta["mode"], "full")
        self.assertEqual(meta["duration_sec"], 5.42)

    def test_summary_counts(self):
        s = self.results["summary"]
        self.assertEqual(s["hosts_scanned"], 2)
        self.assertEqual(s["hosts_alive"], 1)
        self.assertEqual(s["total_open_ports"], 2)

    def test_hosts_normalised(self):
        host = self.results["hosts"][0]
        for field in ("ip", "status", "hostname", "ttl", "os_guess", "ports"):
            self.assertIn(field, host)

    def test_down_host_defaults(self):
        down = self.results["hosts"][1]
        self.assertEqual(down["hostname"], "")
        self.assertEqual(down["ports"], [])

    def test_port_fields(self):
        port = self.results["hosts"][0]["ports"][0]
        for field in ("port", "protocol", "state", "service", "banner", "version"):
            self.assertIn(field, port)

    def test_scan_start_format(self):
        from datetime import datetime
        datetime.strptime(self.results["meta"]["scan_start"], "%Y-%m-%dT%H:%M:%SZ")


class TestReporterIO(unittest.TestCase):
    def setUp(self):
        self.reporter = Reporter()
        self.results = self.reporter.build(
            target="10.0.0.1", mode="quick",
            hosts=SAMPLE_HOSTS, ports_scanned=[80], duration_sec=1.0,
        )

    def test_save_and_load(self):
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
            path = tmp.name
        try:
            self.reporter.save(self.results, path)
            loaded = Reporter.load(path)
            self.assertEqual(loaded["meta"]["target"], "10.0.0.1")
        finally:
            os.unlink(path)

    def test_saves_valid_json(self):
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
            path = tmp.name
        try:
            self.reporter.save(self.results, path)
            with open(path) as f:
                data = json.load(f)
            self.assertIsInstance(data, dict)
        finally:
            os.unlink(path)

    def test_pretty_print(self):
        self.assertIsInstance(json.loads(Reporter.pretty_print(self.results)), dict)


class TestAutoFilename(unittest.TestCase):
    def setUp(self):
        self.reporter = Reporter()

    def test_contains_target(self):
        self.assertIn("192.168.1.1", self.reporter.auto_filename("192.168.1.1"))

    def test_ends_with_json(self):
        self.assertTrue(self.reporter.auto_filename("10.0.0.1").endswith(".json"))

    def test_cidr_sanitised(self):
        name = os.path.basename(self.reporter.auto_filename("192.168.1.0/24"))
        self.assertNotIn("/", name)


if __name__ == "__main__":
    unittest.main()
