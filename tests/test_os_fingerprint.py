import unittest
from recon.os_fingerprint import OSFingerprinter


class TestOSFingerprint(unittest.TestCase):
    def setUp(self):
        self.fp = OSFingerprinter()

    def test_linux_ttl(self):
        self.assertIn("Linux", self.fp.fingerprint("1.1.1.1", 64, []))

    def test_linux_ttl_after_hops(self):
        self.assertIn("Linux", self.fp.fingerprint("1.1.1.1", 62, []))

    def test_windows_ttl(self):
        self.assertIn("Windows", self.fp.fingerprint("1.1.1.1", 128, []))

    def test_windows_ttl_after_hops(self):
        self.assertIn("Windows", self.fp.fingerprint("1.1.1.1", 120, []))

    def test_network_device_ttl(self):
        self.assertIn("Network device", self.fp.fingerprint("1.1.1.1", 255, []))

    def test_none_ttl_no_crash(self):
        self.assertIsInstance(self.fp.fingerprint("1.1.1.1", None, []), str)

    def test_windows_from_rdp_smb(self):
        ports = [
            {"port": 445,  "state": "open", "banner": ""},
            {"port": 3389, "state": "open", "banner": ""},
        ]
        self.assertIn("Windows", self.fp.fingerprint("1.1.1.1", None, ports))

    def test_windows_from_rpc(self):
        ports = [{"port": 135, "state": "open", "banner": ""}]
        self.assertIn("Windows", self.fp.fingerprint("1.1.1.1", None, ports))

    def test_linux_from_ssh(self):
        ports = [{"port": 22, "state": "open", "banner": ""}]
        self.assertIn("Linux", self.fp.fingerprint("1.1.1.1", None, ports))

    def test_closed_ports_ignored(self):
        ports = [
            {"port": 3389, "state": "closed", "banner": ""},
            {"port": 445,  "state": "filtered", "banner": ""},
        ]
        self.assertNotIn("Windows", self.fp.fingerprint("1.1.1.1", None, ports))

    def test_banner_ubuntu(self):
        ports = [{"port": 80, "state": "open", "banner": "Apache/2.4 (Ubuntu)"}]
        self.assertIn("Ubuntu", self.fp.fingerprint("1.1.1.1", None, ports))

    def test_banner_iis(self):
        ports = [{"port": 80, "state": "open", "banner": "Microsoft-IIS/10.0"}]
        self.assertIn("Windows", self.fp.fingerprint("1.1.1.1", None, ports))

    def test_banner_nginx(self):
        ports = [{"port": 80, "state": "open", "banner": "nginx/1.22.1"}]
        self.assertIn("nginx", self.fp.fingerprint("1.1.1.1", None, ports))

    def test_unknown_when_no_signals(self):
        self.assertEqual(self.fp.fingerprint("1.1.1.1", None, []), "Unknown")

    def test_combined_signals(self):
        ports = [{"port": 22, "state": "open", "banner": ""}]
        result = self.fp.fingerprint("1.1.1.1", 64, ports)
        self.assertIn("Linux", result)
        self.assertIn("|", result)

    def test_result_always_string(self):
        for ttl in [None, 0, 64, 128, 255]:
            self.assertIsInstance(self.fp.fingerprint("1.1.1.1", ttl, []), str)


if __name__ == "__main__":
    unittest.main()
