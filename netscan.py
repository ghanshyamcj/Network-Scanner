#!/usr/bin/env python3
"""
NetScan - A lightweight multithreaded network scanner.

Discovers live hosts on a subnet via ICMP ping sweep, and can optionally
probe a set of common TCP ports on each host that responds.

Only scan networks you own or have explicit permission to test.
"""

# for command-line argument parsing
import argparse
# for networking interface and ip operations
import socket
# for ip network calculations
import ipaddress
# for parallel thread execution
import concurrent.futures
import threading
# for detecting operating system
import platform
# for running os commands
import subprocess
# for regular expressions
import re

# =================================================================================================================
DEFAULT_PORTS = [21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 3306, 3389, 5900, 8080]
# Above this many hosts, ask for confirmation before scanning - avoids
# accidentally ping-flooding a huge range (e.g. a mistyped /8) and getting
# flagged by firewalls/IDS on networks you don't control.
LARGE_SCAN_THRESHOLD = 4096


def print_app_name():
    print("""
  _   _      _    _____                 
 | \\ | |    | |  / ____|                
 |  \\| | ___| |_| (___   ___ __ _ _ __  
 | . ` |/ _ \\ __|\\___ \\ / __/ _` | '_ \\ 
 | |\\  |  __/ |_ ____) | (_| (_| | | | |
 |_| \\_|\\___|\\__|_____/ \\___\\__,_|_| |_|
                                        
Welcome to NetScan, A NETWORK SCANNER
                                        
          """)
# =================================================================================================================


# =================================================================================================================
def get_active_local_ip():
    """
    Returns the local IP address associated with the system's default route.
    Opens a UDP "connection" to a public address - no packets are actually
    sent (UDP connect just asks the OS to pick the outbound interface/IP),
    so this works offline too and doesn't depend on parsing any tool's output.
    """
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(('8.8.8.8', 80))
        return s.getsockname()[0]
    except OSError:
        return '127.0.0.1'
    finally:
        s.close()
# =================================================================================================================


# =================================================================================================================
def mask_to_cidr(mask):
    """
    Converts a dotted-decimal subnet mask (e.g., 255.255.255.0) to CIDR notation (e.g., 24).
    """
    return sum(bin(int(x)).count('1') for x in mask.split('.'))
# =================================================================================================================


# =================================================================================================================
def get_cidr_for_ip(ip):
    """
    Determines the subnet prefix length (CIDR) for the given local IP address
    by matching it against the specific interface it belongs to, rather than
    grabbing whichever adapter appears first in the system's output (which
    silently picks the wrong subnet on machines with multiple NICs/VPNs).
    Falls back to /24 if detection fails for any reason.
    """
    system = platform.system().lower()
    try:
        if system == 'windows':
            output = subprocess.check_output("ipconfig", universal_newlines=True)
            for block in re.split(r'\n(?=\S)', output):
                if ip in block:
                    mask_match = re.search(r'Subnet Mask[. ]*: ([\d.]+)', block)
                    if mask_match:
                        return mask_to_cidr(mask_match.group(1))
        elif system == 'darwin':
            # macOS has no `ip` command - fall back to ifconfig, but only
            # trust the block that actually contains our IP.
            output = subprocess.check_output("ifconfig", shell=True, universal_newlines=True)
            for block in re.split(r'\n(?=\S)', output):
                if f'inet {ip} ' in block:
                    mask_match = re.search(r'netmask (0x[\da-f]+|[\d.]+)', block)
                    if mask_match:
                        mask = mask_match.group(1)
                        if mask.startswith("0x"):
                            mask = socket.inet_ntoa(int(mask, 16).to_bytes(4, "big"))
                        return mask_to_cidr(mask)
        else:
            # Linux: `ip addr` reports the prefix length directly (e.g. "inet 192.168.1.5/24"),
            # and `ip` is the modern replacement for the now-often-absent `ifconfig`.
            output = subprocess.check_output(
                ["ip", "-o", "-f", "inet", "addr", "show"], universal_newlines=True
            )
            for line in output.splitlines():
                cidr_match = re.search(rf'inet {re.escape(ip)}/(\d+)', line)
                if cidr_match:
                    return int(cidr_match.group(1))
    except (subprocess.SubprocessError, FileNotFoundError, OSError):
        pass
    return 24  # Fallback assumption if detection fails
# =================================================================================================================


# =================================================================================================================
def validate_octet(value):
    """Raises ValueError if value isn't a valid IPv4 octet (0-255)."""
    n = int(value)
    if not 0 <= n <= 255:
        raise ValueError(f"'{value}' is not a valid IP octet (must be 0-255)")
    return n
# =================================================================================================================


# =================================================================================================================
def parse_network(arg=None):
    """
    Parses the network argument and returns an ipaddress.ip_network object.
    Handles no argument (auto-detect), /24, /16, etc.
    """
    if not arg:
        ip = get_active_local_ip()                                            # Get local IP (reliable, route-based)
        cidr = get_cidr_for_ip(ip)                                             # Match cidr to that specific interface
        return ipaddress.ip_network(f"{ip}/{cidr}", strict=False)

    if '/' in arg:
        return ipaddress.ip_network(arg, strict=False)                         # User provided CIDR

    parts = arg.split('.')
    if len(parts) not in (3, 4) or not all(p.isdigit() for p in parts):
        raise ValueError("Invalid network format")
    for p in parts:
        validate_octet(p)                                                      # Reject e.g. 999.999.999.999 early

    if len(parts) == 3:
        return ipaddress.ip_network(arg + '.0/24', strict=False)               # e.g., 192.168.1 -> 192.168.1.0/24
    return ipaddress.ip_network(arg + '/24', strict=False)                     # e.g., 192.168.1.5 -> 192.168.1.5/24
# =================================================================================================================


# =================================================================================================================
def ping(ip, timeout=1):
    """
    Pings a single IP address.
    Returns the IP if online (responds to ping), otherwise None.

    Checks the process return code rather than string-matching "ttl" in the
    output, since ping's output text is localized on many systems - a non-
    English Windows or Linux install won't necessarily print the literal
    word "ttl", which made the original check silently fail there.
    """
    ip = str(ip)
    system = platform.system().lower()
    if system == "windows":
        cmd = ["ping", "-n", "1", "-w", str(int(timeout * 1000)), ip]          # -w wants milliseconds
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, round(timeout))), ip]       # -W wants (whole) seconds on Linux
    try:
        result = subprocess.run(
            cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout + 1
        )
        return ip if result.returncode == 0 else None
    except (subprocess.TimeoutExpired, OSError):
        return None
# =================================================================================================================


# =================================================================================================================
def scan_network(network, max_workers=100, timeout=1, show_progress=True):
    """
    Scans all hosts in the given network in parallel.
    Returns a list of online hosts. Prints a live "scanned/total" counter
    so large ranges don't look like they've hung.
    """
    hosts = list(network.hosts())
    total = len(hosts)
    print(f"Scanning network: {network} ({total} hosts)")
    online = []
    scanned = 0
    lock = threading.Lock()

    def worker(ip):
        nonlocal scanned
        result = ping(ip, timeout=timeout)
        with lock:
            scanned += 1
            if show_progress:
                print(f"\rProgress: {scanned}/{total}", end="", flush=True)
        return result

    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = [executor.submit(worker, ip) for ip in hosts]
            for future in concurrent.futures.as_completed(futures):
                try:
                    result = future.result()
                    if result:
                        online.append(result)
                except Exception:
                    continue
    except KeyboardInterrupt:
        print("\nScan interrupted by user. Showing results so far...")
    if show_progress:
        print()
    return online
# =================================================================================================================


# =================================================================================================================
def scan_ports(ip, ports, timeout=0.5, max_workers=50):
    """
    Attempts a TCP connect to each port in `ports` on `ip`.
    Returns a sorted list of ports that accepted a connection.
    """
    open_ports = []

    def check(port):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            if s.connect_ex((ip, port)) == 0:
                return port
        return None

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        for result in executor.map(check, ports):
            if result:
                open_ports.append(result)
    return sorted(open_ports)
# =================================================================================================================


# =================================================================================================================
def confirm_large_scan(host_count):
    """Asks for confirmation before scanning unusually large ranges."""
    print(f"Warning: this will scan {host_count} addresses, which may take a while")
    print("and could trigger firewall/IDS alerts on networks you don't control.")
    reply = input("Continue? [y/N]: ").strip().lower()
    return reply == 'y'
# =================================================================================================================


# =================================================================================================================
def build_arg_parser():
    parser = argparse.ArgumentParser(
        prog="netscan",
        description="Scan a network for online devices, and optionally probe common TCP ports.",
        epilog=(
            "Examples:\n"
            "  netscan                            Scan current local network\n"
            "  netscan 192.168.1.0                Scan 192.168.1.0/24\n"
            "  netscan 192.168.1                  Scan 192.168.1.0/24\n"
            "  netscan 192.168.1.0/24             Scan 192.168.1.0/24\n"
            "  netscan 192.168.1.0/24 -p          Also probe common ports on hosts found\n"
            "  netscan 10.0.0.0/24 -p 22,80,443   Only probe these ports\n\n"
            "Only scan networks you own or have explicit permission to test."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("network", nargs="?", default=None,
                         help="Network to scan (CIDR, partial or full IP). Defaults to local subnet.")
    parser.add_argument("-p", "--ports", nargs="?", const="default", default=None,
                         metavar="PORTS",
                         help="Probe common TCP ports on discovered hosts. "
                              "Optionally pass a comma-separated list, e.g. -p 22,80,443")
    parser.add_argument("-y", "--yes", action="store_true",
                         help="Skip the confirmation prompt for large scans")
    parser.add_argument("-w", "--workers", type=int, default=100,
                         help="Max concurrent threads for host discovery (default: 100)")
    parser.add_argument("-t", "--timeout", type=float, default=1.0,
                         help="Ping timeout in seconds (default: 1.0)")
    return parser
# =================================================================================================================


# =================================================================================================================
# MAIN
# =================================================================================================================
def main():
    parser = build_arg_parser()
    args = parser.parse_args()

    try:
        network = parse_network(args.network)
    except Exception as e:
        print(f"Error: {e}")
        parser.print_help()
        return

    host_count = network.num_addresses - 2 if network.num_addresses > 2 else network.num_addresses
    if host_count > LARGE_SCAN_THRESHOLD and not args.yes:
        if not confirm_large_scan(host_count):
            print("Scan cancelled.")
            return

    try:
        online_hosts = scan_network(network, max_workers=args.workers, timeout=args.timeout)
    except KeyboardInterrupt:
        print("\nScan interrupted by user.")
        return

    online_hosts = sorted(online_hosts, key=lambda x: tuple(map(int, x.split('.'))))
    print("\nOnline hosts:")
    for host in online_hosts:
        print(host)

    if args.ports is not None:
        if args.ports == "default":
            ports = DEFAULT_PORTS
        else:
            try:
                ports = [int(p.strip()) for p in args.ports.split(",")]
            except ValueError:
                print(f"Invalid port list: {args.ports}")
                return
        print(f"\nProbing {len(ports)} port(s) on {len(online_hosts)} host(s)...")
        for host in online_hosts:
            open_ports = scan_ports(host, ports)
            if open_ports:
                print(f"{host}: open ports -> {', '.join(map(str, open_ports))}")
            else:
                print(f"{host}: no open ports found (of those probed)")


if __name__ == "__main__":
    print_app_name()
    main()