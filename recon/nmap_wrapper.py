import platform
import shutil
import socket


def _find_nmap():
    found = shutil.which("nmap")
    if found:
        return found
    if platform.system() == "Windows":
        import os
        default = r"C:\Program Files (x86)\Nmap\nmap.exe"
        if os.path.exists(default):
            return default
    return None


class NmapWrapper:
    def __init__(self, verbose=False):
        self.verbose = verbose
        self.nmap_path = _find_nmap()
        self._nm = None
        self._load()

    def _load(self):
        try:
            import nmap as nmap_lib
            if self.nmap_path:
                self._nm = nmap_lib.PortScanner(nmap_search_path=(self.nmap_path,))
            else:
                self._nm = nmap_lib.PortScanner()
        except ImportError:
            print("[!] python-nmap not installed. Run: pip install python-nmap")
        except Exception as e:
            print(f"[!] nmap init failed: {e}")
            print("    Download nmap from https://nmap.org/download.html")

    @property
    def available(self):
        return self._nm is not None

    def scan(self, target, ports):
        if not self.available:
            print("[!] nmap not available — skipping")
            return []

        port_str = ",".join(str(p) for p in ports)
        args = "-sV -T4 --open"

        if self.verbose:
            print(f"    nmap {args} -p {port_str} {target}")

        try:
            self._nm.scan(hosts=target, ports=port_str, arguments=args)
        except Exception as e:
            print(f"[!] nmap scan failed: {e}")
            return []

        results = []
        for ip in self._nm.all_hosts():
            data = self._nm[ip]
            ports_list = []

            for proto in data.all_protocols():
                for port_num in data[proto]:
                    p = data[proto][port_num]
                    ports_list.append({
                        "port":     port_num,
                        "protocol": proto,
                        "state":    p.get("state", "unknown"),
                        "service":  p.get("name", "unknown"),
                        "version":  f"{p.get('product','')} {p.get('version','')}".strip(),
                        "banner":   p.get("extrainfo", ""),
                    })

            try:
                hostname = socket.gethostbyaddr(ip)[0]
            except Exception:
                hostname = data.hostname() or ""

            os_guess = ""
            try:
                osmatch = data.get("osmatch", [])
                if osmatch:
                    best = osmatch[0]
                    os_guess = f"{best.get('name','')} ({best.get('accuracy','?')}% confidence)"
            except Exception:
                pass

            results.append({
                "ip":       ip,
                "status":   "up" if data.state() == "up" else "down",
                "hostname": hostname,
                "ttl":      None,
                "os_guess": os_guess,
                "ports":    ports_list,
                "source":   "nmap",
            })

        return results
