import argparse
import sys
import os
from datetime import datetime, timezone

from recon.discovery import HostDiscovery
from recon.banner import BannerGrabber
from recon.os_fingerprint import OSFingerprinter
from recon.nmap_wrapper import NmapWrapper
from recon.reporter import Reporter


BANNER = r"""
  ____                        _____           _ _    _ _
 |  _ \ ___  ___ ___  _ __  |_   _|__   ___ | | | _(_) |_
 | |_) / _ \/ __/ _ \| '_ \   | |/ _ \ / _ \| | |/ / | __|
 |  _ <  __/ (_| (_) | | | |  | | (_) | (_) | |   <| | |_
 |_| \_\___|\___\___/|_| |_|  |_|\___/ \___/|_|_|\_\_|\__|

 Network Reconnaissance Toolkit  |  @darksh71
"""


def parse_args():
    parser = argparse.ArgumentParser(description="ReconToolkit - network recon CLI")

    parser.add_argument("--target", "-t", required=True,
                        help="Target IP, CIDR range, or hostname")
    parser.add_argument("--ports", "-p",
                        default="21,22,23,25,53,80,110,135,139,143,443,445,3306,3389,8080,8443",
                        help="Comma-separated ports or range (e.g. 80,443 or 1-1024)")
    parser.add_argument("--mode", "-m",
                        choices=["quick", "full", "banner", "nmap"],
                        default="quick",
                        help="Scan mode: quick, full, banner, nmap")
    parser.add_argument("--timeout", type=float, default=2.0,
                        help="Socket timeout in seconds")
    parser.add_argument("--output", "-o", default=None,
                        help="Output JSON file path")
    parser.add_argument("--no-banner", action="store_true",
                        help="Skip banner grabbing in full mode")
    parser.add_argument("--verbose", "-v", action="store_true",
                        help="Verbose output")
    parser.add_argument("--craft", action="store_true",
                        help="Enable raw packet crafting (requires Npcap + admin)")

    return parser.parse_args()


def resolve_ports(port_str):
    ports = []
    for part in port_str.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-", 1)
            ports.extend(range(int(start), int(end) + 1))
        else:
            ports.append(int(part))
    return sorted(set(ports))


def print_summary(results):
    hosts = results.get("hosts", [])
    print(f"\n{'='*60}")
    print(f"  Scan complete — {len(hosts)} host(s) found")
    print(f"  Target : {results['meta']['target']}")
    print(f"  Mode   : {results['meta']['mode']}")
    print(f"  Time   : {results['meta']['duration_sec']:.1f}s")
    print(f"{'='*60}")

    for host in hosts:
        icon = "●" if host["status"] == "up" else "○"
        print(f"\n  {icon} {host['ip']}  {host.get('hostname', '')}")

        if host.get("os_guess"):
            print(f"     OS guess : {host['os_guess']}")

        open_ports = [p for p in host.get("ports", []) if p["state"] == "open"]
        if open_ports:
            print(f"     Open ports ({len(open_ports)}):")
            for p in open_ports:
                banner = p.get("banner", "")
                short = (banner[:50] + "…") if len(banner) > 50 else banner
                line = f"       {p['port']:<6} {p['protocol']:<5} {p.get('service','unknown'):<12}"
                if short:
                    line += f"  {short}"
                print(line)
        else:
            print("     No open ports found")


def main():
    print(BANNER)
    args = parse_args()

    try:
        ports = resolve_ports(args.ports)
    except ValueError as e:
        print(f"[!] Invalid port spec: {e}")
        sys.exit(1)

    if args.verbose:
        print(f"[*] Target  : {args.target}")
        print(f"[*] Ports   : {len(ports)} ports")
        print(f"[*] Mode    : {args.mode}")

    reporter = Reporter()
    start_time = datetime.now(timezone.utc)

    discovery = HostDiscovery(timeout=args.timeout, verbose=args.verbose)

    if args.mode == "banner":
        hosts = [{"ip": args.target, "status": "up", "hostname": "", "ttl": None}]
        print(f"[*] Banner-only mode — skipping discovery")
    else:
        print(f"\n[*] Discovering hosts on {args.target} …")
        hosts = discovery.discover(args.target)
        alive = [h for h in hosts if h["status"] == "up"]
        print(f"[+] {len(alive)} host(s) alive out of {len(hosts)} scanned")

    grabber = BannerGrabber(timeout=args.timeout, verbose=args.verbose)
    fingerprinter = OSFingerprinter(verbose=args.verbose)

    if args.mode == "nmap":
        print(f"\n[*] Running nmap scan …")
        nmap = NmapWrapper(verbose=args.verbose)
        hosts = nmap.scan(args.target, ports)
    else:
        for host in hosts:
            if host["status"] != "up":
                continue

            ip = host["ip"]
            print(f"\n[*] Scanning {ip} …")

            if args.mode in ("full", "banner") and not args.no_banner:
                print(f"    Scanning ports and grabbing banners …")
                port_results = grabber.scan_and_grab(ip, ports)
            else:
                port_results = grabber.scan_ports(ip, ports)

            host["ports"] = port_results
            open_ports = [p for p in port_results if p["state"] == "open"]
            print(f"    {len(open_ports)} open port(s) found")

            if args.mode == "full":
                os_guess = fingerprinter.fingerprint(ip, host.get("ttl"), port_results)
                host["os_guess"] = os_guess
                if args.verbose:
                    print(f"    OS guess: {os_guess}")

    if args.craft:
        try:
            from recon.packet_craft import PacketCrafter
            print(f"\n[*] Running packet crafting probes …")
            crafter = PacketCrafter(timeout=args.timeout, verbose=args.verbose)
            for host in [h for h in hosts if h["status"] == "up"]:
                host["syn_scan"] = crafter.syn_scan(host["ip"], ports[:20])
        except Exception as e:
            print(f"[!] Packet crafting failed: {e}")
            print("    Make sure Npcap is installed and you're running as Administrator.")

    duration = (datetime.now(timezone.utc) - start_time).total_seconds()
    results = reporter.build(
        target=args.target,
        mode=args.mode,
        hosts=hosts,
        ports_scanned=ports,
        duration_sec=duration,
        scan_start=start_time,
    )

    output_path = args.output or reporter.auto_filename(args.target)
    reporter.save(results, output_path)

    print_summary(results)
    print(f"\n[+] Results saved → {output_path}\n")


if __name__ == "__main__":
    main()
