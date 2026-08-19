import socket
import concurrent.futures


SERVICE_MAP = {
    21:    ("FTP",        None),
    22:    ("SSH",        None),
    23:    ("Telnet",     None),
    25:    ("SMTP",       b"EHLO recon\r\n"),
    53:    ("DNS",        None),
    80:    ("HTTP",       b"HEAD / HTTP/1.0\r\nHost: target\r\n\r\n"),
    110:   ("POP3",       None),
    135:   ("RPC",        None),
    139:   ("NetBIOS",    None),
    143:   ("IMAP",       None),
    443:   ("HTTPS",      None),
    445:   ("SMB",        None),
    1433:  ("MSSQL",      None),
    3306:  ("MySQL",      None),
    3389:  ("RDP",        None),
    5432:  ("PostgreSQL", None),
    6379:  ("Redis",      b"PING\r\n"),
    8080:  ("HTTP-Alt",   b"HEAD / HTTP/1.0\r\nHost: target\r\n\r\n"),
    8443:  ("HTTPS-Alt",  None),
    27017: ("MongoDB",    None),
}

MAX_BANNER = 1024


def _safe_decode(raw):
    text = raw.decode("utf-8", errors="replace")
    for line in text.splitlines():
        line = line.strip()
        if line:
            return line
    return text.strip()


class BannerGrabber:
    def __init__(self, timeout=2.0, verbose=False, max_workers=100):
        self.timeout = timeout
        self.verbose = verbose
        self.max_workers = max_workers

    def _scan_port(self, ip, port):
        service = SERVICE_MAP.get(port, ("unknown", None))[0]
        result = {
            "port": port,
            "protocol": "tcp",
            "state": "closed",
            "service": service,
            "banner": "",
        }

        try:
            with socket.create_connection((ip, port), timeout=self.timeout):
                result["state"] = "open"
                if self.verbose:
                    print(f"      {ip}:{port} open ({service})")
        except ConnectionRefusedError:
            result["state"] = "closed"
        except socket.timeout:
            result["state"] = "filtered"
        except OSError:
            result["state"] = "closed"

        return result

    def scan_ports(self, ip, ports):
        results = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_workers) as pool:
            future_map = {pool.submit(self._scan_port, ip, p): p for p in ports}
            for future in concurrent.futures.as_completed(future_map):
                try:
                    results.append(future.result())
                except Exception as e:
                    p = future_map[future]
                    results.append({
                        "port": p, "protocol": "tcp", "state": "error",
                        "service": "unknown", "banner": "", "error": str(e),
                    })

        results.sort(key=lambda p: p["port"])
        return results

    def grab_banner(self, ip, port):
        _, probe = SERVICE_MAP.get(port, ("unknown", None))

        # skip ports where banners don't make sense
        if port in (3389, 139, 135, 445):
            return ""

        if probe and b"Host: target" in probe:
            probe = probe.replace(b"Host: target", f"Host: {ip}".encode())

        try:
            with socket.create_connection((ip, port), timeout=self.timeout) as sock:
                sock.settimeout(self.timeout)
                if probe:
                    sock.sendall(probe)
                try:
                    raw = sock.recv(MAX_BANNER)
                    if raw:
                        return _safe_decode(raw)
                except socket.timeout:
                    pass
        except (ConnectionRefusedError, OSError, socket.timeout):
            pass

        return ""

    def scan_and_grab(self, ip, ports):
        results = self.scan_ports(ip, ports)
        for p in results:
            if p["state"] == "open":
                p["banner"] = self.grab_banner(ip, p["port"])
        return results
