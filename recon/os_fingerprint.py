from typing import Optional


TTL_MAP = [
    (range(0,   65),  "Linux / Android (TTL≤64)"),
    (range(65, 129),  "Windows (TTL≤128)"),
    (range(129, 256), "Network device (TTL≤255)"),
]

WINDOWS_PORTS = {135, 139, 445, 3389, 5985}
LINUX_PORTS   = {22}
NET_PORTS     = {23, 161, 162}

BANNER_HINTS = [
    ("Windows",   "Windows"),
    ("Ubuntu",    "Linux — Ubuntu"),
    ("Debian",    "Linux — Debian"),
    ("CentOS",    "Linux — CentOS"),
    ("Red Hat",   "Linux — Red Hat"),
    ("Fedora",    "Linux — Fedora"),
    ("OpenSSH",   "Linux / Unix (OpenSSH)"),
    ("Microsoft", "Windows (Microsoft service)"),
    ("IIS",       "Windows (IIS)"),
    ("Apache",    "Linux / Unix (Apache)"),
    ("nginx",     "Linux / Unix (nginx)"),
    ("OpenBSD",   "OpenBSD"),
    ("FreeBSD",   "FreeBSD"),
]


def _from_ttl(ttl):
    for ttl_range, name in TTL_MAP:
        if ttl in ttl_range:
            return name
    return None


def _from_ports(open_ports):
    win_hits = open_ports & WINDOWS_PORTS
    lin_hits = open_ports & LINUX_PORTS
    net_hits = open_ports & NET_PORTS

    if win_hits and not lin_hits:
        return f"Windows (open: {', '.join(str(p) for p in sorted(win_hits))})"
    if lin_hits and not win_hits:
        return "Linux / Unix (open: 22)"
    if win_hits and lin_hits:
        return "Possibly Windows with OpenSSH"
    if net_hits:
        return "Network device (router / switch)"
    return None


def _from_banners(port_results):
    for pinfo in port_results:
        banner = pinfo.get("banner", "")
        if not banner:
            continue
        for keyword, label in BANNER_HINTS:
            if keyword.lower() in banner.lower():
                return label
    return None


class OSFingerprinter:
    def __init__(self, verbose=False):
        self.verbose = verbose

    def fingerprint(self, ip, ttl, port_results):
        guesses = []
        open_ports = {p["port"] for p in port_results if p["state"] == "open"}

        if ttl is not None:
            g = _from_ttl(ttl)
            if g:
                guesses.append(("ttl", g))

        g = _from_ports(open_ports)
        if g:
            guesses.append(("ports", g))

        g = _from_banners(port_results)
        if g:
            guesses.append(("banner", g))

        if not guesses:
            return "Unknown"

        unique = []
        seen = set()
        for _, val in guesses:
            base = val.split(" (")[0].split(" — ")[0].lower()
            if base not in seen:
                seen.add(base)
                unique.append(val)

        return " | ".join(unique)
