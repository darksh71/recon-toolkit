import json
import os
import re
from datetime import datetime, timezone
from typing import Optional


class Reporter:
    OUTPUT_DIR = "output"

    def build(self, target, mode, hosts, ports_scanned, duration_sec, scan_start=None):
        if scan_start is None:
            scan_start = datetime.now(timezone.utc)

        clean_hosts = [self._normalize_host(h) for h in hosts]
        alive = [h for h in clean_hosts if h["status"] == "up"]
        total_open = sum(
            len([p for p in h["ports"] if p["state"] == "open"])
            for h in alive
        )

        return {
            "meta": {
                "tool":          "ReconToolkit",
                "version":       "1.0.0",
                "author":        "@darksh71",
                "target":        target,
                "mode":          mode,
                "scan_start":    scan_start.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "duration_sec":  round(duration_sec, 2),
                "ports_scanned": ports_scanned,
            },
            "summary": {
                "hosts_scanned":    len(clean_hosts),
                "hosts_alive":      len(alive),
                "total_open_ports": total_open,
            },
            "hosts": clean_hosts,
        }

    def _normalize_host(self, host):
        return {
            "ip":       host.get("ip", ""),
            "status":   host.get("status", "unknown"),
            "hostname": host.get("hostname", ""),
            "ttl":      host.get("ttl"),
            "os_guess": host.get("os_guess", ""),
            "mac":      host.get("mac", ""),
            "source":   host.get("source", "recon"),
            "ports":    [self._normalize_port(p) for p in host.get("ports", [])],
            "syn_scan": host.get("syn_scan", []),
        }

    def _normalize_port(self, port):
        return {
            "port":     port.get("port", 0),
            "protocol": port.get("protocol", "tcp"),
            "state":    port.get("state", "unknown"),
            "service":  port.get("service", "unknown"),
            "banner":   port.get("banner", ""),
            "version":  port.get("version", ""),
        }

    def save(self, results, path):
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2, ensure_ascii=False)
        return os.path.abspath(path)

    def auto_filename(self, target):
        os.makedirs(self.OUTPUT_DIR, exist_ok=True)
        safe = re.sub(r"[^\w\-.]", "-", target)
        ts = datetime.now().strftime("%Y%m%d-%H%M%S")
        return os.path.join(self.OUTPUT_DIR, f"scan_{safe}_{ts}.json")

    @staticmethod
    def load(path):
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)

    @staticmethod
    def pretty_print(results):
        return json.dumps(results, indent=2, ensure_ascii=False)
