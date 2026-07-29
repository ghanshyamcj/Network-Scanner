# NetScan

A lightweight, multithreaded network scanner written in pure Python (no external dependencies). NetScan discovers live hosts on a subnet via an ICMP ping sweep, and can optionally probe common TCP ports on each host it finds.

## Features

- **Auto-detects your local subnet** — matches your actual active network interface rather than just grabbing the first one found, so it works correctly even with VPNs or multiple NICs
- **Cross-platform** — works on Windows, macOS, and Linux
- **Multithreaded host discovery** — scans a full /24 in seconds instead of minutes
- **Optional TCP port scanning** — probe common ports (or a custom list) on any hosts found online
- **Safe by default** — warns and asks for confirmation before scanning unusually large ranges
- **Flexible input** — accepts a full CIDR, a partial IP (`192.168.1`), or a single IP (assumed /24)

## Installation

No external dependencies are required to run NetScan itself — it's built entirely on the Python standard library.

```bash
git clone https://github.com/<your-username>/netscan.git
cd netscan
python3 netscan.py --help
```

Requires Python 3.7+.

## Usage

```bash
netscan                            # Scan your current local network
netscan 192.168.1.0                # Scan 192.168.1.0/24
netscan 192.168.1                  # Scan 192.168.1.0/24
netscan 192.168.1.0/24             # Scan 192.168.1.0/24
netscan 192.168.1.0/24 -p          # Also probe common ports on hosts found
netscan 10.0.0.0/24 -p 22,80,443   # Only probe these ports
```

### Options

| Flag | Description |
|---|---|
| `-p, --ports [PORTS]` | Probe common TCP ports on discovered hosts. Pass a comma-separated list to customize which ports. |
| `-y, --yes` | Skip the confirmation prompt for large scans |
| `-w, --workers` | Max concurrent threads for host discovery (default: 100) |
| `-t, --timeout` | Ping timeout in seconds (default: 1.0) |

## Example output

```
Scanning network: 192.168.1.0/24 (254 hosts)
Progress: 254/254

Online hosts:
192.168.1.1
192.168.1.14
192.168.1.22

Probing 15 port(s) on 3 host(s)...
192.168.1.1: open ports -> 80, 443
192.168.1.14: no open ports found (of those probed)
192.168.1.22: open ports -> 22
```

## Running tests

```bash
pip install -r requirements.txt
pytest tests/
```

## Ethical use

NetScan is intended for scanning networks you own or have explicit permission to test — for example, your own home or lab network, or systems you're authorized to assess. Scanning networks without authorization may violate local laws and network policies.

## License

MIT — see [LICENSE](LICENSE).
