import argparse
import csv
import os
import sys
from collections import Counter
from datetime import datetime

from scapy.all import DNS, DNSQR, Ether, IP, Raw, TCP, UDP, rdpcap, sniff

# Dictionary mapping well-known ports to insecure (cleartext) protocols
CLEARTEXT_PORTS = {
    21: "FTP",
    23: "Telnet",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
}


class PacketAnalyzer:
    """
    Analyzes network packets, tracks protocol statistics, and flags
    unencrypted (cleartext) traffic for defensive monitoring.
    """

    def __init__(self):
        self.total_packets = 0
        self.protocol_counts = Counter()
        self.ip_counts = Counter()
        self.dns_queries = []
        self.alerts = []
        self.records = []

    def process_packet(self, pkt):
        """Parse a single packet across Ethernet, IP, TCP/UDP, and DNS layers."""
        self.total_packets += 1
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        # Default values if a specific layer is absent
        src_mac = pkt[Ether].src if pkt.haslayer(Ether) else "N/A"
        dst_mac = pkt[Ether].dst if pkt.haslayer(Ether) else "N/A"
        src_ip = dst_ip = "N/A"
        proto_name = "OTHER"
        src_port = dst_port = ""
        info = ""
        is_cleartext = False

        # Network layer (IPv4)
        if pkt.haslayer(IP):
            src_ip = pkt[IP].src
            dst_ip = pkt[IP].dst
            self.ip_counts[src_ip] += 1

        # Transport layer: TCP
        if pkt.haslayer(TCP):
            proto_name = "TCP"
            src_port = pkt[TCP].sport
            dst_port = pkt[TCP].dport
            flags = str(pkt[TCP].flags)
            info = f"Flags: {flags}"

            # Check if traffic uses a known cleartext protocol port
            for port in (dst_port, src_port):
                if port in CLEARTEXT_PORTS:
                    app = CLEARTEXT_PORTS[port]
                    proto_name = app
                    is_cleartext = True
                    alert_msg = (
                        f"[{timestamp}] ALERT: Cleartext {app} traffic "
                        f"{src_ip}:{src_port} -> {dst_ip}:{dst_port}"
                    )

                    # Inspect raw payload for potentially sensitive keywords
                    if pkt.haslayer(Raw):
                        payload = pkt[Raw].load.decode("utf-8", errors="ignore")
                        keywords = ("pass", "login", "user ", "authorization:", "get ", "post ")
                        if any(k in payload.lower() for k in keywords):
                            first_line = payload.splitlines()[0][:80] if payload.splitlines() else ""
                            alert_msg += f" | Payload: {first_line}"

                    self.alerts.append(alert_msg)
                    # Highlight alert in red in the terminal
                    print(f"\033[91m{alert_msg}\033[0m")
                    break

        # Transport layer: UDP and Application layer: DNS
        elif pkt.haslayer(UDP):
            proto_name = "UDP"
            src_port = pkt[UDP].sport
            dst_port = pkt[UDP].dport

            if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
                proto_name = "DNS"
                qname = pkt[DNSQR].qname.decode("utf-8", errors="ignore").rstrip(".")
                info = f"Query: {qname}"
                self.dns_queries.append(qname)

        # Update protocol statistics
        self.protocol_counts[proto_name] += 1

        # Store packet record for CSV export
        record = {
            "no": self.total_packets,
            "timestamp": timestamp,
            "src_mac": src_mac,
            "dst_mac": dst_mac,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "protocol": proto_name,
            "src_port": src_port,
            "dst_port": dst_port,
            "cleartext": "YES" if is_cleartext else "NO",
            "info": info,
        }
        self.records.append(record)

        print(
            f"[{self.total_packets:04d}] {proto_name:<6} | "
            f"{src_ip}:{src_port} -> {dst_ip}:{dst_port} | {info}"
        )

    def print_summary(self):
        """Display aggregated traffic statistics in the terminal."""
        print("\n" + "=" * 60)
        print("TRAFFIC ANALYSIS SUMMARY")
        print("=" * 60)
        print(f"Total packets analyzed: {self.total_packets}")

        print("\nProtocol distribution:")
        for proto, count in self.protocol_counts.most_common():
            pct = (count / self.total_packets * 100) if self.total_packets else 0
            print(f"  - {proto:<8}: {count} ({pct:.1f}%)")

        print("\nTop 5 source IPs:")
        for ip, count in self.ip_counts.most_common(5):
            print(f"  - {ip:<15}: {count} packets")

        if self.dns_queries:
            print(f"\nUnique DNS queries ({len(set(self.dns_queries))}):")
            for q in list(dict.fromkeys(self.dns_queries))[:10]:
                print(f"  - {q}")

        print(f"\nCleartext protocol alerts: {len(self.alerts)}")
        print("=" * 60)

    def export_csv(self, output_path):
        """Export all captured packet records to a CSV report file."""
        if not self.records:
            print("[!] No packets to export.")
            return

        # Ensure the output directory exists before writing
        os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
        fieldnames = list(self.records[0].keys())

        with open(output_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(self.records)

        print(f"[+] Report exported to: {output_path}")


def parse_args():
    """Parse and validate command-line arguments."""
    parser = argparse.ArgumentParser(
        description="Defensive Packet Sniffer and Protocol Analyzer (Lab use only)"
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "-i", "--interface",
        help="Network interface for live capture (e.g., lo, eth0)"
    )
    mode.add_argument(
        "-r", "--read",
        help="Path to an existing .pcap file"
    )
    parser.add_argument(
        "-c", "--count",
        type=int,
        default=50,
        help="Number of packets to capture (default: 50)"
    )
    parser.add_argument(
        "-o", "--output",
        default="reports/capture_report.csv",
        help="CSV report output path"
    )
    return parser.parse_args()


def main():
    args = parse_args()
    analyzer = PacketAnalyzer()

    # Mode 1: Read from an existing PCAP file
    if args.read:
        if not os.path.isfile(args.read):
            print(f"[!] Error: PCAP file not found: {args.read}", file=sys.stderr)
            sys.exit(1)

        print(f"[*] Reading packets from {args.read} ...")
        try:
            packets = rdpcap(args.read)
            for pkt in packets:
                analyzer.process_packet(pkt)
        except Exception as exc:
            print(f"[!] Failed to read PCAP: {exc}", file=sys.stderr)
            sys.exit(1)

    # Mode 2: Live packet capture on a specified lab interface
    else:
        print(
            f"[*] Starting live capture on '{args.interface}' "
            f"(max {args.count} packets). Press Ctrl+C to stop."
        )
        try:
            sniff(
                iface=args.interface,
                prn=analyzer.process_packet,
                count=args.count,
                store=False
            )
        except PermissionError:
            print("[!] Permission denied. Run with sudo for live capture.", file=sys.stderr)
            sys.exit(1)
        except Exception as exc:
            print(f"[!] Capture error: {exc}", file=sys.stderr)
            sys.exit(1)

    analyzer.print_summary()
    analyzer.export_csv(args.output)


if __name__ == "__main__":
    main()
