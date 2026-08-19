import time
import platform


def _require_scapy():
    try:
        from scapy.all import IP, TCP, ICMP, sr1, send, conf
        conf.verb = 0
        return IP, TCP, ICMP, sr1, send
    except ImportError:
        raise RuntimeError(
            "scapy not installed. Run: pip install scapy\n"
            "Also install Npcap from https://npcap.com"
        )


def _check_admin():
    if platform.system() == "Windows":
        import ctypes
        if not ctypes.windll.shell32.IsUserAnAdmin():
            raise RuntimeError(
                "Packet crafting requires Administrator privileges.\n"
                "Right-click your terminal and choose Run as administrator."
            )


class PacketCrafter:
    def __init__(self, timeout=2.0, verbose=False):
        self.timeout = timeout
        self.verbose = verbose
        _check_admin()
        _require_scapy()

    def syn_scan(self, ip, ports):
        IP, TCP, ICMP, sr1, send = _require_scapy()
        results = []

        for port in ports:
            pkt = IP(dst=ip) / TCP(dport=port, flags="S")
            resp = sr1(pkt, timeout=self.timeout, verbose=0)

            if resp is None:
                state, reason = "filtered", "no response"
            elif resp.haslayer(TCP):
                flags = resp.getlayer(TCP).flags
                if flags == 0x12:
                    state, reason = "open", "SYN-ACK received"
                    rst = IP(dst=ip) / TCP(dport=port, flags="R", seq=resp.getlayer(TCP).ack)
                    send(rst, verbose=0)
                elif flags == 0x14:
                    state, reason = "closed", "RST received"
                else:
                    state, reason = "filtered", f"unexpected flags: {flags:#04x}"
            elif resp.haslayer(ICMP):
                icmp = resp.getlayer(ICMP)
                if icmp.type == 3 and icmp.code in (1, 2, 3, 9, 10, 13):
                    state, reason = "filtered", f"ICMP unreachable (code {icmp.code})"
                else:
                    state, reason = "unknown", f"ICMP type={icmp.type}"
            else:
                state, reason = "unknown", "unexpected response"

            results.append({"port": port, "state": state, "reason": reason, "method": "SYN"})

            if self.verbose:
                print(f"      {port}: {state} ({reason})")

        return results

    def fin_scan(self, ip, ports):
        IP, TCP, ICMP, sr1, send = _require_scapy()
        results = []

        for port in ports:
            pkt = IP(dst=ip) / TCP(dport=port, flags="F")
            resp = sr1(pkt, timeout=self.timeout, verbose=0)

            if resp is None:
                state, reason = "open|filtered", "no response"
            elif resp.haslayer(TCP) and resp.getlayer(TCP).flags & 0x04:
                state, reason = "closed", "RST received"
            else:
                state, reason = "filtered", "ICMP unreachable"

            results.append({"port": port, "state": state, "reason": reason, "method": "FIN"})

        return results

    def icmp_probe(self, ip, payload=b"darksh71-recon"):
        IP, TCP, ICMP, sr1, send = _require_scapy()

        pkt = IP(dst=ip) / ICMP() / payload
        t0 = time.perf_counter()
        resp = sr1(pkt, timeout=self.timeout, verbose=0)
        rtt = (time.perf_counter() - t0) * 1000

        if resp is None:
            return None

        return {
            "ip":     ip,
            "alive":  True,
            "rtt_ms": round(rtt, 2),
            "ttl":    getattr(resp, "ttl", None),
        }
