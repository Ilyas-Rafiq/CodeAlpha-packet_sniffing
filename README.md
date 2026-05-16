# Network Packet Analyzer

A Python tool to capture, analyze, and display live network traffic — with
colorized output, protocol decoding, payload inspection, and statistics.

---

## Features

| Feature | Details |
|---|---|
| **Dual backend** | Uses **scapy** if installed; falls back to raw sockets |
| **Protocols decoded** | TCP, UDP, ICMP, ARP, DNS, HTTP/HTTPS detection |
| **Per-packet display** | Timestamp · Protocol · Src/Dst IP · Ports · Size · Info |
| **Payload view** | Hex + ASCII dump of raw payload bytes (`-p`) |
| **Verbose mode** | TTL, IP ID, checksum fields (`-v`) |
| **BPF filters** | Any tcpdump-style expression (scapy only) |
| **Statistics** | Protocol breakdown + top talkers on exit (`--stats`) |
| **Color-coded** | Each protocol has its own ANSI color; disable with `--no-color` |

---

## Requirements

```bash
pip install scapy          # recommended — full protocol support
# OR run with raw sockets (Linux, no extra packages, but IP-layer only)
```

> **Root required** — packet capture needs elevated privileges on all OSes.

---

## Usage

```bash
# Basic capture (unlimited, default interface)
sudo python3 packet_capture.py

# Stop after 50 packets and show payload bytes
sudo python3 packet_capture.py -c 50 -p

# Capture on a specific interface with a BPF filter
sudo python3 packet_capture.py -i eth0 -f "tcp port 80" -p -v

# Capture 100 packets and print statistics summary
sudo python3 packet_capture.py -c 100 --stats

# Disable colors (e.g. for log files)
sudo python3 packet_capture.py --no-color > capture.log
```

### All flags

| Flag | Description |
|---|---|
| `-i / --iface` | Network interface (default: auto) |
| `-c / --count` | Stop after N packets (0 = unlimited) |
| `-f / --filter` | BPF filter string, e.g. `"udp port 53"` |
| `-p / --payload` | Show hex+ASCII payload dump |
| `-v / --verbose` | Show TTL, IP ID, checksum |
| `--stats` | Print protocol/IP statistics on exit |
| `--no-color` | Disable ANSI colors |

---

## Sample Output

```
  ╔═══════════════════════════════════════╗
  ║     NETWORK PACKET ANALYZER v1.0     ║
  ╚═══════════════════════════════════════╝

TIME          PROTO     SRC               DST             PORTS                  SIZE   INFO
────────────────────────────────────────────────────────────────────────────────────────────
14:32:01.042  TCP       192.168.1.5    →  93.184.216.34   :54312 → :443           74B   flags=SYN  svc=HTTPS
14:32:01.044  TCP       93.184.216.34  →  192.168.1.5     :443 → :54312           74B   flags=SYN|ACK  svc=HTTPS
14:32:01.101  DNS       192.168.1.5    →  8.8.8.8         :53021 → :53            55B   Q example.com.
14:32:01.140  DNS       8.8.8.8        →  192.168.1.5     :53 → :53021            71B   R 93.184.216.34
14:32:01.210  ICMP      192.168.1.5    →  8.8.8.8                                 84B   echo-request
14:32:01.215  ARP       192.168.1.1    →  192.168.1.5                             42B   is-at  hwsrc=aa:bb:cc:dd:ee:ff
```

---

## Protocol Understanding

### How data flows through the network

```
Application layer  ──  HTTP / DNS / SMTP / SSH
Transport layer    ──  TCP (reliable) / UDP (fast)
Network layer      ──  IP (routing between hosts)
Data-link layer    ──  Ethernet / ARP (local addressing)
```

### What each column means

- **TIME** — capture timestamp (HH:MM:SS.ms)
- **PROTO** — detected protocol (TCP/UDP/ICMP/DNS/HTTP/ARP)
- **SRC → DST** — source and destination IP addresses
- **PORTS** — ephemeral source port → well-known destination port
- **SIZE** — total packet size in bytes
- **INFO** — protocol-specific detail (flags, DNS name, ICMP type, service)

---

## Security & Ethics

Packet capture must only be performed on **networks you own or have explicit
permission to monitor**. Capturing traffic on shared/public networks without
authorization may violate local laws (CFAA, GDPR, etc.).
