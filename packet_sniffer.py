#!/usr/bin/env python3
"""
Real-Time Network Packet Sniffer
=================================
A cybersecurity monitoring tool that captures and analyzes network packets
in real time using the Scapy library.

Domain  : Cybersecurity / Network Security
Author  : Student Project
"""

# -------------- Step 2: Import Required Libraries --------------
import argparse
import csv
import os
import sys
import time
from datetime import datetime

try:
    from scapy.all import sniff, conf
    from scapy.layers.inet import IP, TCP, UDP, ICMP
except ImportError:
    print("[ERROR] Scapy is not installed.")
    print("        Install it with:  pip install scapy")
    sys.exit(1)


# -------------- ANSI Color Helpers -----------------
class Colors:
    """ANSI escape codes for colored terminal output (Windows 10+ supported)."""
    HEADER  = "\033[95m"
    BLUE    = "\033[94m"
    CYAN    = "\033[96m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    RED     = "\033[91m"
    BOLD    = "\033[1m"
    RESET   = "\033[0m"

    @staticmethod
    def enable_windows_ansi():
        """Enable ANSI escape-code processing on Windows 10+."""
        if os.name == "nt":
            try:
                import ctypes
                kernel32 = ctypes.windll.kernel32
                kernel32.SetConsoleMode(kernel32.GetStdHandle(-11), 7)
            except Exception:
                pass


# -------------- Global State -----------------------
packet_count = 0
tcp_count    = 0
udp_count    = 0
icmp_count   = 0
other_count  = 0
start_time   = None
log_writer   = None
log_file     = None


# -------------- Step 4-9: Packet Processing Function ---
def process_packet(packet, verbose=False):
    """
    Callback invoked for every captured packet.

    Steps implemented
    -----------------
    Step 5 : Check whether the packet contains an IP layer.
    Step 6 : Extract source IP address.
    Step 7 : Extract destination IP address.
    Step 8 : Identify the protocol (TCP / UDP / ICMP / OTHER).
    Step 9 : Display packet information.
    """
    global packet_count, tcp_count, udp_count, icmp_count, other_count

    # Step 5 – Check for IP layer; ignore non-IP packets
    if not packet.haslayer(IP):
        return

    packet_count += 1

    # Step 6 – Extract source IP
    ip_layer = packet[IP]
    src_ip = ip_layer.src

    # Step 7 – Extract destination IP
    dst_ip = ip_layer.dst

    # Step 8 – Identify protocol
    src_port = ""
    dst_port = ""

    if packet.haslayer(TCP):
        protocol = "TCP"
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport
        tcp_count += 1
    elif packet.haslayer(UDP):
        protocol = "UDP"
        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport
        udp_count += 1
    elif packet.haslayer(ICMP):
        protocol = "ICMP"
        icmp_count += 1
    else:
        protocol = "OTHER"
        other_count += 1

    # Payload size
    payload_size = len(packet)

    # Assign color by protocol
    proto_colors = {
        "TCP":   Colors.GREEN,
        "UDP":   Colors.CYAN,
        "ICMP":  Colors.YELLOW,
        "OTHER": Colors.RED,
    }
    color = proto_colors.get(protocol, Colors.RESET)

    # Step 9 – Display packet information
    timestamp = datetime.now().strftime("%H:%M:%S.%f")[:-3]

    print(
        f"  {Colors.BOLD}#{packet_count:<6}{Colors.RESET}"
        f" [{timestamp}]"
        f"  {color}{protocol:<6}{Colors.RESET}"
        f"  {src_ip}"
        + (f":{src_port}" if src_port else "")
        + f"  ->  {dst_ip}"
        + (f":{dst_port}" if dst_port else "")
        + f"  ({payload_size} bytes)"
    )

    # Verbose mode: show extra details
    if verbose:
        print(f"           TTL={ip_layer.ttl}  ID={ip_layer.id}  Flags={ip_layer.flags}")

    # -- Optional CSV logging --
    if log_writer is not None:
        log_writer.writerow([
            timestamp,
            protocol,
            src_ip,
            src_port,
            dst_ip,
            dst_port,
            payload_size,
        ])


# -------------- Banner ---------------------------------
def print_banner():
    """Print a startup banner."""
    banner = f"""
{Colors.BOLD}{Colors.CYAN}+==============================================================+
|          REAL-TIME  NETWORK  PACKET  SNIFFER                 |
|          Cybersecurity / Network Security Tool               |
+==============================================================+{Colors.RESET}
"""
    print(banner)


def print_header():
    """Print the column header."""
    print(
        f"  {Colors.BOLD}{'#':<7} {'Time':<14} {'Proto':<7} "
        f"{'Source':<25} {'Direction':<5} {'Destination':<25} "
        f"Size{Colors.RESET}"
    )
    print("  " + "-" * 90)


# -------------- Summary Statistics ---------------------
def print_summary():
    """Print capture summary when the user stops sniffing."""
    elapsed = time.time() - start_time if start_time else 0
    print(f"\n{Colors.BOLD}{Colors.YELLOW}{'-' * 60}")
    print("  CAPTURE SUMMARY")
    print(f"{'-' * 60}{Colors.RESET}")
    print(f"  Duration        : {elapsed:.1f} seconds")
    print(f"  Total packets   : {packet_count}")
    print(f"    +-- TCP       : {tcp_count}")
    print(f"    +-- UDP       : {udp_count}")
    print(f"    +-- ICMP      : {icmp_count}")
    print(f"    +-- OTHER     : {other_count}")
    if elapsed > 0:
        print(f"  Packets/sec     : {packet_count / elapsed:.1f}")
    if log_file:
        print(f"  Log file        : {log_file.name}")
    print(f"{Colors.YELLOW}{'-' * 60}{Colors.RESET}\n")


# -------------- Argument Parser ------------------------
def parse_arguments():
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        description="Real-Time Network Packet Sniffer - capture and analyze network packets.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python packet_sniffer.py
  python packet_sniffer.py --count 100
  python packet_sniffer.py --filter "tcp port 80"
  python packet_sniffer.py --interface "Wi-Fi" --log captured.csv
  python packet_sniffer.py --verbose
        """,
    )
    parser.add_argument(
        "-i", "--interface",
        type=str,
        default=None,
        help="Network interface to sniff on (default: all interfaces)",
    )
    parser.add_argument(
        "-c", "--count",
        type=int,
        default=0,
        help="Number of packets to capture (0 = unlimited, default: 0)",
    )
    parser.add_argument(
        "-f", "--filter",
        type=str,
        default=None,
        help='BPF filter string, e.g. "tcp port 80"',
    )
    parser.add_argument(
        "-l", "--log",
        type=str,
        default=None,
        help="Path to CSV file for logging captured packets",
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Show extra packet details (TTL, ID, Flags)",
    )
    return parser.parse_args()


# -------------- Main Entry Point -----------------------
def main():
    """
    Step 1 : Start the program execution.
    Step 3 : Initialize the packet sniffer.
    Step 10: Continue sniffing packets continuously.
    Step 12: Stop only when the user manually interrupts.
    Step 13: End the program.
    """
    global start_time, log_writer, log_file

    Colors.enable_windows_ansi()
    args = parse_arguments()

    print_banner()

    # -- Interface info --
    iface = args.interface
    if iface:
        print(f"  Interface : {Colors.GREEN}{iface}{Colors.RESET}")
    else:
        print(f"  Interface : {Colors.GREEN}All available{Colors.RESET}")

    if args.filter:
        print(f"  Filter    : {Colors.CYAN}{args.filter}{Colors.RESET}")

    count_label = "Unlimited" if args.count == 0 else str(args.count)
    print(f"  Count     : {count_label}")

    # -- CSV logging setup --
    if args.log:
        try:
            log_file = open(args.log, "w", newline="", encoding="utf-8")
            log_writer = csv.writer(log_file)
            log_writer.writerow([
                "Timestamp", "Protocol", "Source IP", "Source Port",
                "Destination IP", "Destination Port", "Size (bytes)",
            ])
            print(f"  Logging   : {Colors.GREEN}{args.log}{Colors.RESET}")
        except IOError as e:
            print(f"  {Colors.RED}[ERROR] Cannot open log file: {e}{Colors.RESET}")
            sys.exit(1)

    print(f"\n  {Colors.YELLOW}Press Ctrl+C to stop capturing.{Colors.RESET}\n")
    print_header()

    # Step 3 – Initialize sniffer and Step 10 – Continuous monitoring
    start_time = time.time()
    try:
        sniff(
            iface=iface,
            prn=lambda pkt: process_packet(pkt, verbose=args.verbose),
            filter=args.filter,
            count=args.count if args.count > 0 else 0,
            store=False,
        )
    except KeyboardInterrupt:
        pass
    except PermissionError:
        print(f"\n  {Colors.RED}[ERROR] Permission denied. Please run as Administrator.{Colors.RESET}")
        print(f"         On Windows : Right-click -> Run as Administrator")
        print(f"         On Linux   : sudo python3 packet_sniffer.py\n")
        sys.exit(1)
    except OSError as e:
        print(f"\n  {Colors.RED}[ERROR] {e}{Colors.RESET}")
        if "No such device" in str(e) or "permission" in str(e).lower():
            print(f"         Check your interface name and permissions.\n")
        sys.exit(1)
    finally:
        # Step 12/13 – Stop & print summary
        print_summary()
        if log_file:
            log_file.close()
            print(f"  Packet log saved to {Colors.GREEN}{args.log}{Colors.RESET}\n")


if __name__ == "__main__":
    main()
