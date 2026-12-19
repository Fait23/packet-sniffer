# Packet Sniffer and Protocol Analyzer

A lightweight defensive network traffic analyzer built with **Python** and **Scapy** for the *Foundations of Cybersecurity* mini-project (Topic 14).

> **Ethical Notice:** This tool is strictly for defensive and educational use on authorized systems, local virtual machines (e.g., Kali Linux in VirtualBox), or offline `.pcap` files.

## Features
- Live packet capture on a specified network interface or offline `.pcap` file analysis.
- Protocol decoding across **Ethernet**, **IPv4**, **TCP** (with flags), **UDP**, and **DNS** queries.
- Real-time detection and terminal alerts for insecure **cleartext protocols** (`HTTP`, `FTP`, `Telnet`, `POP3`, `IMAP`).
- Keyword inspection in raw payloads for potentially exposed data (`pass`, `login`, `user`, `authorization`, `GET`, `POST`).
- Aggregated traffic statistics (protocol distribution, top 5 source IPs, unique DNS queries).
- **Extension:** Export of captured packet metadata and alerts to a structured **CSV report**.

## Requirements
- Python 3.8+
- `scapy>=2.5.0`
- Root/sudo privileges (required for live capture)

## Installation
```bash
pip install -r requirements.txt
# Or on Kali Linux / Debian:
sudo apt update && sudo apt install -y python3-scapy
```

## Usage
**Live capture (e.g., loopback interface `lo`):**
```bash
sudo python3 sniffer.py -i lo -c 30 -o reports/test_run.csv
```

**Offline PCAP analysis:**
```bash
python3 sniffer.py -r samples/sample.pcap -o reports/pcap_report.csv
```
