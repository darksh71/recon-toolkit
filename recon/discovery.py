import ipaddress
import os
import platform
import socket
import subprocess
import concurrent.futures
from typing import Optional


def _is_admin():
    try:
        if platform.system() == "Windows":
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        else:
            return os.getuid() == 0
    except Exception:
        return False


def _ping_icmp(ip, timeout=1.0):
    system = platform.system()
    if system == "Windows":
        cmd = ["ping", "-n", "1", "-w", str(int(timeout * 1000)), ip]
    else:
        cmd = ["ping", "-c", "1", "-W", str(int(timeout)), ip]

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 1)
        output = result.stdout + result.stderr
        alive = result.returncode == 0

        ttl = None
        for line in output.splitlines():
            if "ttl=" in line.lower():
                try:
                    ttl_part = [p for p in line.split() if "TTL=" in p.upper()][0]
                    ttl = int(ttl_part.split("=")[1])
                except (IndexError, ValueError):
                    pass
                break

        return alive, ttl
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return False, None


def _tcp_probe(ip, port, timeout=1.0):
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except ConnectionRefusedError:
        return True  # host is up, port just closed
    except OSError:
        return False


def _resolve_hostname(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""


def _expand_target(target):
    try:
        network = ipaddress.ip_network(target, strict=False)
        return [str(ip) for ip in network.hosts()]
    except ValueError:
        pass

    try:
        resolved = socket.gethostbyname(target)
        return [resolved]
    except Exception:
        pass

    return [target]


class HostDiscovery:
    FALLBACK_PORTS = [80, 443, 445, 22, 8080]

    def __init__(self, timeout=2.0, verbose=False, max_workers=50):
        self.timeout = timeout
        self.verbose = verbose
        self.max_workers = max_workers

    def _probe_host(self, ip):
        if self.verbose:
            print(f"    Probing {ip} …")

        alive, ttl = _ping_icmp(ip, self.timeout)

        if not alive:
            for port in self.FALLBACK_PORTS:
                if _tcp_probe(ip, port, self.timeout):
                    alive = True
                    break

        hostname = _resolve_hostname(ip) if alive else ""

        return {
            "ip": ip,
            "status": "up" if alive else "down",
            "hostname": hostname,
            "ttl": ttl,
            "ports": [],
        }

    def discover(self, target):
        ips = _expand_target(target)

        if len(ips) == 1:
            return [self._probe_host(ips[0])]

        results = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_workers) as pool:
            future_map = {pool.submit(self._probe_host, ip): ip for ip in ips}
            for future in concurrent.futures.as_completed(future_map):
                try:
                    results.append(future.result())
                except Exception as e:
                    ip = future_map[future]
                    results.append({
                        "ip": ip, "status": "error",
                        "hostname": "", "ttl": None,
                        "error": str(e), "ports": [],
                    })

        results.sort(key=lambda h: ipaddress.ip_address(h["ip"]))
        return results


def arp_discover(network_cidr, timeout=2.0, verbose=False):
    try:
        from scapy.all import ARP, Ether, srp
    except ImportError:
        raise RuntimeError("scapy not installed. Run: pip install scapy")

    if not _is_admin():
        raise RuntimeError("ARP scanning requires Administrator privileges.")

    if verbose:
        print(f"[*] ARP scanning {network_cidr} …")

    pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=network_cidr)
    answered, _ = srp(pkt, timeout=timeout, verbose=0)

    hosts = []
    for _, received in answered:
        hosts.append({
            "ip": received.psrc,
            "mac": received.hwsrc,
            "status": "up",
            "hostname": _resolve_hostname(received.psrc),
            "ttl": None,
            "ports": [],
        })

    return hosts
