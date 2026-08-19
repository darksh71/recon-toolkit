import unittest
from unittest.mock import patch, MagicMock

from recon.discovery import (
    _ping_icmp, _tcp_probe, _resolve_hostname,
    _expand_target, HostDiscovery,
)


class TestExpandTarget(unittest.TestCase):
    def test_single_ip(self):
        self.assertEqual(_expand_target("192.168.1.1"), ["192.168.1.1"])

    def test_cidr_slash30(self):
        ips = _expand_target("192.168.1.0/30")
        self.assertEqual(len(ips), 2)
        self.assertIn("192.168.1.1", ips)

    def test_cidr_slash32(self):
        ips = _expand_target("10.0.0.5/32")
        self.assertIn("10.0.0.5", ips)

    @patch("recon.discovery.socket.gethostbyname", return_value="93.184.216.34")
    def test_hostname_resolves(self, _):
        self.assertEqual(_expand_target("example.com"), ["93.184.216.34"])

    @patch("recon.discovery.socket.gethostbyname", side_effect=Exception("DNS fail"))
    def test_hostname_fallback(self, _):
        self.assertEqual(_expand_target("notahost.invalid"), ["notahost.invalid"])


class TestPingIcmp(unittest.TestCase):
    @patch("recon.discovery.subprocess.run")
    def test_ping_success(self, mock_run):
        mock_run.return_value = MagicMock(
            returncode=0,
            stdout="Reply from 192.168.1.1: bytes=32 time=1ms TTL=128\n",
            stderr="",
        )
        alive, ttl = _ping_icmp("192.168.1.1")
        self.assertTrue(alive)
        self.assertEqual(ttl, 128)

    @patch("recon.discovery.subprocess.run")
    def test_ping_failure(self, mock_run):
        mock_run.return_value = MagicMock(returncode=1, stdout="", stderr="")
        alive, ttl = _ping_icmp("10.0.0.99")
        self.assertFalse(alive)

    @patch("recon.discovery.subprocess.run", side_effect=FileNotFoundError)
    def test_ping_command_missing(self, _):
        alive, ttl = _ping_icmp("192.168.1.1")
        self.assertFalse(alive)


class TestTcpProbe(unittest.TestCase):
    @patch("recon.discovery.socket.create_connection")
    def test_port_open(self, mock_conn):
        mock_conn.return_value.__enter__ = MagicMock(return_value=MagicMock())
        mock_conn.return_value.__exit__ = MagicMock(return_value=False)
        self.assertTrue(_tcp_probe("192.168.1.1", 80))

    @patch("recon.discovery.socket.create_connection", side_effect=ConnectionRefusedError)
    def test_refused_means_alive(self, _):
        self.assertTrue(_tcp_probe("192.168.1.1", 9999))

    @patch("recon.discovery.socket.create_connection", side_effect=OSError)
    def test_oserror_means_down(self, _):
        self.assertFalse(_tcp_probe("10.255.255.1", 80))


class TestResolveHostname(unittest.TestCase):
    @patch("recon.discovery.socket.gethostbyaddr",
           return_value=("router.local", [], ["192.168.1.1"]))
    def test_resolves(self, _):
        self.assertEqual(_resolve_hostname("192.168.1.1"), "router.local")

    @patch("recon.discovery.socket.gethostbyaddr", side_effect=Exception)
    def test_fails_gracefully(self, _):
        self.assertEqual(_resolve_hostname("10.0.0.1"), "")


class TestHostDiscovery(unittest.TestCase):
    @patch("recon.discovery._ping_icmp", return_value=(True, 64))
    @patch("recon.discovery._resolve_hostname", return_value="myhost.local")
    def test_host_alive(self, _, __):
        disc = HostDiscovery(timeout=1.0)
        results = disc.discover("192.168.1.1")
        self.assertEqual(results[0]["status"], "up")
        self.assertEqual(results[0]["ttl"], 64)

    @patch("recon.discovery._ping_icmp", return_value=(False, None))
    @patch("recon.discovery._tcp_probe", return_value=False)
    @patch("recon.discovery._resolve_hostname", return_value="")
    def test_host_down(self, _, __, ___):
        disc = HostDiscovery(timeout=1.0)
        results = disc.discover("10.0.0.1")
        self.assertEqual(results[0]["status"], "down")

    @patch("recon.discovery._ping_icmp", return_value=(False, None))
    @patch("recon.discovery._tcp_probe", return_value=True)
    @patch("recon.discovery._resolve_hostname", return_value="")
    def test_tcp_fallback(self, _, __, ___):
        disc = HostDiscovery(timeout=1.0)
        results = disc.discover("10.0.0.1")
        self.assertEqual(results[0]["status"], "up")


if __name__ == "__main__":
    unittest.main()
