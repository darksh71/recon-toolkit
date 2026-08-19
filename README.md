# ReconToolkit

A modular network reconnaissance CLI built in Python. Performs host discovery, port scanning, service banner grabbing, and OS fingerprinting.

Built as part of a 12-month cybersecurity engineering roadmap — [@darksh71](https://github.com/darksh71)

---

## Features

- Host discovery via ICMP ping with TCP fallback (no admin required)
- Threaded TCP connect port scanner
- Service banner grabbing with protocol-aware probes
- Passive OS fingerprinting (TTL + open ports + banner analysis)
- Optional nmap integration for deeper service detection
- Raw packet crafting — SYN/FIN scans via scapy (requires Npcap + admin)
- JSON output for every scan

---

## Setup

```bash
git clone https://github.com/darksh71/recon-toolkit.git
cd recon-toolkit

python -m venv venv
venv\Scripts\activate        # Windows
# source venv/bin/activate   # Linux/Mac

pip install -r requirements.txt
```

Core scanning works with no extra tools — just Python stdlib + the packages above.

**Optional — nmap mode:**
Download nmap from https://nmap.org/download.html and install to the default path.

**Optional — packet crafting (`--craft`):**
1. Install Npcap from https://npcap.com (tick "WinPcap API-compatible mode")
2. Run terminal as Administrator

---

## Usage

```bash
# Quick scan (default)
python main.py --target 192.168.1.1

# Full scan with banners and OS fingerprinting
python main.py --target 192.168.1.1 --mode full --verbose

# Scan a subnet
python main.py --target 192.168.1.0/24

# Specific ports
python main.py --target 192.168.1.1 --ports 22,80,443,3389

# Port range
python main.py --target 192.168.1.1 --ports 1-1024

# Banner grab only (skip discovery)
python main.py --target 192.168.1.1 --mode banner

# Delegate to nmap
python main.py --target 192.168.1.1 --mode nmap

# Raw packet crafting (requires admin + Npcap)
python main.py --target 192.168.1.1 --craft

# Save to specific file
python main.py --target 192.168.1.1 --output results/scan.json
```

---

## Output

Results are saved to `output/` as JSON:

```json
{
  "meta": {
    "tool": "ReconToolkit",
    "target": "192.168.1.1",
    "mode": "full",
    "scan_start": "2024-01-15T10:30:00Z",
    "duration_sec": 4.2,
    "ports_scanned": [22, 80, 443]
  },
  "summary": {
    "hosts_scanned": 1,
    "hosts_alive": 1,
    "total_open_ports": 3
  },
  "hosts": [
    {
      "ip": "192.168.1.1",
      "hostname": "router.local",
      "ttl": 64,
      "os_guess": "Linux / Android (TTL≤64)",
      "ports": [
        {
          "port": 22,
          "state": "open",
          "service": "SSH",
          "banner": "SSH-2.0-OpenSSH_8.9p1"
        }
      ]
    }
  ]
}
```

---

## Tests

```bash
python -m pytest tests/ -v
```

All tests run fully offline — network calls are mocked.

---

## Disclaimer

For authorised testing and educational use only. Only scan networks and hosts you own or have explicit permission to test.
