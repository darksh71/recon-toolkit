import socket
import unittest
from unittest.mock import patch, MagicMock

from recon.banner import BannerGrabber, _safe_decode, SERVICE_MAP


class TestSafeDecode(unittest.TestCase):
    def test_plain_utf8(self):
        self.assertEqual(_safe_decode(b"SSH-2.0-OpenSSH_8.9"), "SSH-2.0-OpenSSH_8.9")

    def test_strips_crlf(self):
        self.assertEqual(_safe_decode(b"HTTP/1.1 200 OK\r\nServer: Apache\r\n"), "HTTP/1.1 200 OK")

    def test_bad_bytes(self):
        self.assertIsInstance(_safe_decode(b"Hello\xff\xfeWorld"), str)

    def test_empty(self):
        self.assertEqual(_safe_decode(b""), "")

    def test_multiline_first_line(self):
        self.assertEqual(_safe_decode(b"Line 1\nLine 2"), "Line 1")


class TestServiceMap(unittest.TestCase):
    def test_common_ports_present(self):
        for port in [22, 80, 443, 445, 3389]:
            self.assertIn(port, SERVICE_MAP)

    def test_https_probe_is_none(self):
        self.assertIsNone(SERVICE_MAP[443][1])
        self.assertIsNone(SERVICE_MAP[8443][1])

    def test_probe_types(self):
        for port, (name, probe) in SERVICE_MAP.items():
            self.assertTrue(probe is None or isinstance(probe, bytes))


class TestPortScanning(unittest.TestCase):
    def setUp(self):
        self.grabber = BannerGrabber(timeout=1.0)

    @patch("recon.banner.socket.create_connection")
    def test_open_port(self, mock_conn):
        mock_conn.return_value.__enter__ = MagicMock(return_value=MagicMock())
        mock_conn.return_value.__exit__ = MagicMock(return_value=False)
        results = self.grabber.scan_ports("192.168.1.1", [80])
        self.assertEqual(results[0]["state"], "open")
        self.assertEqual(results[0]["service"], "HTTP")

    @patch("recon.banner.socket.create_connection", side_effect=ConnectionRefusedError)
    def test_closed_port(self, _):
        results = self.grabber.scan_ports("192.168.1.1", [9999])
        self.assertEqual(results[0]["state"], "closed")

    @patch("recon.banner.socket.create_connection", side_effect=socket.timeout)
    def test_filtered_port(self, _):
        results = self.grabber.scan_ports("192.168.1.1", [8888])
        self.assertEqual(results[0]["state"], "filtered")

    @patch("recon.banner.socket.create_connection")
    def test_results_sorted(self, mock_conn):
        mock_conn.return_value.__enter__ = MagicMock(return_value=MagicMock())
        mock_conn.return_value.__exit__ = MagicMock(return_value=False)
        results = self.grabber.scan_ports("192.168.1.1", [443, 22, 80])
        ports = [r["port"] for r in results]
        self.assertEqual(ports, sorted(ports))

    @patch("recon.banner.socket.create_connection")
    def test_result_has_required_fields(self, mock_conn):
        mock_conn.return_value.__enter__ = MagicMock(return_value=MagicMock())
        mock_conn.return_value.__exit__ = MagicMock(return_value=False)
        r = self.grabber.scan_ports("192.168.1.1", [80])[0]
        for field in ("port", "protocol", "state", "service", "banner"):
            self.assertIn(field, r)


class TestBannerGrabbing(unittest.TestCase):
    def setUp(self):
        self.grabber = BannerGrabber(timeout=1.0)

    @patch("recon.banner.socket.create_connection")
    def test_grab_ssh(self, mock_conn):
        mock_sock = MagicMock()
        mock_sock.recv.return_value = b"SSH-2.0-OpenSSH_8.9p1 Ubuntu"
        mock_conn.return_value.__enter__ = MagicMock(return_value=mock_sock)
        mock_conn.return_value.__exit__ = MagicMock(return_value=False)
        self.assertIn("SSH", self.grabber.grab_banner("192.168.1.1", 22))

    @patch("recon.banner.socket.create_connection")
    def test_http_sends_probe(self, mock_conn):
        mock_sock = MagicMock()
        mock_sock.recv.return_value = b"HTTP/1.1 200 OK\r\nServer: nginx"
        mock_conn.return_value.__enter__ = MagicMock(return_value=mock_sock)
        mock_conn.return_value.__exit__ = MagicMock(return_value=False)
        self.grabber.grab_banner("192.168.1.1", 80)
        mock_sock.sendall.assert_called_once()

    @patch("recon.banner.socket.create_connection", side_effect=ConnectionRefusedError)
    def test_closed_returns_empty(self, _):
        self.assertEqual(self.grabber.grab_banner("192.168.1.1", 9999), "")

    def test_rdp_skipped(self):
        self.assertEqual(self.grabber.grab_banner("192.168.1.1", 3389), "")


if __name__ == "__main__":
    unittest.main()
