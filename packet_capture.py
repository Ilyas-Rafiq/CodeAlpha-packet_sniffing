#!/usr/bin/env python3
"""
Network Packet Analyzer
=======================
Captures and analyzes network traffic using scapy or raw sockets.
Displays source/destination IPs, protocols, ports, and payload data.
"""

import sys
import time
import struct
import socket
import argparse
from datetime import datetime
from collections import defaultdict

# ── Try importing scapy (preferred) ──────────────────────────────────────────
try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP, DNS, Raw, ARP, Ether
    from scapy.layers.http import HTTP, HTTPRequest, HTTPResponse
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

# ── ANSI color codes ──────────────────────────────────────────────────────────
class Color:
    RESET   = "\033[0m"
    BOLD    = "\033[1m"
    DIM     = "\033[2m"
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    BLUE    = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    GRAY    = "\033[90m"

    @staticmethod
    def disable():
        for attr in ['RESET','BOLD','DIM','RED','GREEN','YELLOW',
                     'BLUE','MAGENTA','CYAN','WHITE','GRAY']:
            setattr(Color, attr, "")

# ── Protocol color map ────────────────────────────────────────────────────────
PROTO_COLOR = {
    "TCP":   Color.CYAN,
    "UDP":   Color.GREEN,
    "ICMP":  Color.YELLOW,
    "ARP":   Color.MAGENTA,
    "DNS":   Color.BLUE,
    "HTTP":  Color.RED,
    "HTTPS": Color.RED,
    "OTHER": Color.GRAY,
}

# ── Statistics tracker ────────────────────────────────────────────────────────
class Stats:
    def __init__(self):
        self.total       = 0
        self.by_proto    = defaultdict(int)
        self.by_src      = defaultdict(int)
        self.bytes_total = 0
        self.start_time  = time.time()

    def record(self, proto, src, size):
        self.total       += 1
        self.by_proto[proto] += 1
        self.by_src[src]     += 1
        self.bytes_total     += size

    def summary(self):
        elapsed = max(time.time() - self.start_time, 0.001)
        bps     = self.bytes_total / elapsed
        print(f"\n{Color.BOLD}{'═'*60}{Color.RESET}")
        print(f"{Color.BOLD}  CAPTURE SUMMARY{Color.RESET}")
        print(f"{'═'*60}")
        print(f"  Duration      : {elapsed:.1f}s")
        print(f"  Total packets : {self.total}")
        print(f"  Total bytes   : {self.bytes_total:,}  ({bps:.0f} B/s avg)")
        print(f"\n  Protocol breakdown:")
        for proto, count in sorted(self.by_proto.items(),
                                   key=lambda x: x[1], reverse=True):
            bar = "█" * min(count, 30)
            pct = 100 * count / max(self.total, 1)
            c   = PROTO_COLOR.get(proto, Color.GRAY)
            print(f"    {c}{proto:<8}{Color.RESET}  {bar:<30}  {count:>5}  ({pct:.1f}%)")
        print(f"\n  Top talkers (src IP):")
        top = sorted(self.by_src.items(), key=lambda x: x[1], reverse=True)[:5]
        for src, count in top:
            print(f"    {Color.CYAN}{src:<20}{Color.RESET}  {count} pkts")
        print(f"{'═'*60}\n")

# ── Helpers ───────────────────────────────────────────────────────────────────
def timestamp():
    return datetime.now().strftime("%H:%M:%S.%f")[:-3]

def fmt_payload(data: bytes, max_bytes: int = 64) -> str:
    """Return a printable hex + ASCII representation of payload bytes."""
    chunk = data[:max_bytes]
    hex_part  = " ".join(f"{b:02x}" for b in chunk)
    ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
    trunc = f"  …+{len(data)-max_bytes}B" if len(data) > max_bytes else ""
    return f"{hex_part}   |{ascii_part}|{trunc}"

def well_known_port(port: int) -> str:
    table = {
        20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet",
        25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
        80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
        993: "IMAPS", 995: "POP3S", 3306: "MySQL", 5432: "Postgres",
        6379: "Redis", 8080: "HTTP-alt", 8443: "HTTPS-alt",
    }
    return table.get(port, "")

# ══════════════════════════════════════════════════════════════════════════════
#  SCAPY-BASED CAPTURE
# ══════════════════════════════════════════════════════════════════════════════
def run_scapy(iface=None, count=0, bpf_filter="", verbose=False,
              show_payload=False, stats: Stats = None):

    print(f"{Color.BOLD}{Color.CYAN}[scapy]{Color.RESET} Starting capture"
          + (f" on {iface}" if iface else " on default interface")
          + (f"  filter='{bpf_filter}'" if bpf_filter else ""))

    def handle(pkt):
        proto = "OTHER"
        src = dst = sport = dport = info = ""
        size = len(pkt)

        # ── Layer 2: ARP ──────────────────────────────────────────────────
        if ARP in pkt:
            proto = "ARP"
            src   = pkt[ARP].psrc
            dst   = pkt[ARP].pdst
            op    = "who-has" if pkt[ARP].op == 1 else "is-at"
            info  = f"{op}  hwsrc={pkt[ARP].hwsrc}"

        # ── Layer 3: IP ───────────────────────────────────────────────────
        elif IP in pkt:
            src = pkt[IP].src
            dst = pkt[IP].dst

            if TCP in pkt:
                proto  = "TCP"
                sport  = pkt[TCP].sport
                dport  = pkt[TCP].dport
                flags  = pkt[TCP].flags
                fl_str = str(flags)
                info   = f"flags={fl_str}"
                svc    = well_known_port(dport) or well_known_port(sport)
                if svc:
                    proto = svc if svc in PROTO_COLOR else proto
                    info += f"  svc={svc}"

            elif UDP in pkt:
                proto  = "UDP"
                sport  = pkt[UDP].sport
                dport  = pkt[UDP].dport
                if DNS in pkt:
                    proto = "DNS"
                    dns   = pkt[DNS]
                    if dns.qr == 0 and dns.qd:          # query
                        info = f"Q {dns.qd.qname.decode(errors='replace')}"
                    elif dns.qr == 1 and dns.an:         # response
                        info = f"R {dns.an.rdata if hasattr(dns.an,'rdata') else ''}"

            elif ICMP in pkt:
                proto = "ICMP"
                t_map = {0: "echo-reply", 3: "unreachable",
                         8: "echo-request", 11: "time-exceeded"}
                info  = t_map.get(pkt[ICMP].type, f"type={pkt[ICMP].type}")

        # ── Build sport/dport string ──────────────────────────────────────
        port_str = ""
        if sport and dport:
            port_str = f":{sport} → :{dport}"

        # ── Color ─────────────────────────────────────────────────────────
        c = PROTO_COLOR.get(proto, Color.GRAY)

        print(
            f"{Color.GRAY}{timestamp()}{Color.RESET}  "
            f"{c}{proto:<8}{Color.RESET}  "
            f"{Color.WHITE}{src:<15}{Color.RESET}  →  "
            f"{Color.WHITE}{dst:<15}{Color.RESET}  "
            f"{Color.DIM}{port_str:<22}{Color.RESET}  "
            f"{Color.GRAY}{size:>5}B{Color.RESET}  "
            f"{info}"
        )

        if show_payload and Raw in pkt:
            raw = bytes(pkt[Raw])
            print(f"    {Color.DIM}{fmt_payload(raw)}{Color.RESET}")

        if verbose and IP in pkt:
            print(f"    {Color.DIM}TTL={pkt[IP].ttl}  ID={pkt[IP].id}"
                  f"  chksum={hex(pkt[IP].chksum)}{Color.RESET}")

        if stats:
            stats.record(proto, src, size)

    # ── Header row ────────────────────────────────────────────────────────────
    print(
        f"\n{Color.BOLD}"
        f"{'TIME':<12}  {'PROTO':<8}  {'SRC':<15}     {'DST':<15}  "
        f"{'PORTS':<22}  {'SIZE':>5}   INFO"
        f"{Color.RESET}"
    )
    print(Color.GRAY + "─" * 100 + Color.RESET)

    kwargs = dict(prn=handle, store=False)
    if iface:     kwargs["iface"]  = iface
    if count:     kwargs["count"]  = count
    if bpf_filter: kwargs["filter"] = bpf_filter

    sniff(**kwargs)


# ══════════════════════════════════════════════════════════════════════════════
#  RAW-SOCKET FALLBACK (Linux only)
# ══════════════════════════════════════════════════════════════════════════════
def parse_ip_header(data: bytes):
    """Minimal IPv4 header parser — returns a dict."""
    if len(data) < 20:
        return None
    ihl     = (data[0] & 0x0F) * 4
    proto   = data[9]
    src     = socket.inet_ntoa(data[12:16])
    dst     = socket.inet_ntoa(data[16:20])
    return dict(ihl=ihl, proto=proto, src=src, dst=dst)

def parse_tcp(data: bytes):
    if len(data) < 20:
        return None
    sport, dport, seq, ack, off_flags = struct.unpack("!HHIIH", data[:14])
    offset = ((off_flags >> 12) & 0xF) * 4
    flags  = off_flags & 0x3F
    flag_names = []
    for bit, name in [(0x20,"URG"),(0x10,"ACK"),(0x08,"PSH"),
                      (0x04,"RST"),(0x02,"SYN"),(0x01,"FIN")]:
        if flags & bit:
            flag_names.append(name)
    return dict(sport=sport, dport=dport, flags="|".join(flag_names),
                payload=data[offset:])

def parse_udp(data: bytes):
    if len(data) < 8:
        return None
    sport, dport, length = struct.unpack("!HHH", data[:6])
    return dict(sport=sport, dport=dport, length=length, payload=data[8:])

def parse_icmp(data: bytes):
    if len(data) < 4:
        return None
    t_map = {0:"echo-reply",3:"unreachable",8:"echo-request",11:"time-exceeded"}
    return dict(type=t_map.get(data[0], f"type={data[0]}"))

PROTO_NUM = {1: "ICMP", 6: "TCP", 17: "UDP"}

def run_raw_socket(count=0, show_payload=False, verbose=False,
                   stats: Stats = None):
    print(f"{Color.BOLD}{Color.YELLOW}[raw-socket]{Color.RESET} "
          f"Scapy not available — using raw AF_INET socket (IP packets only).")
    print(f"{Color.GRAY}Note: run as root for reliable capture.{Color.RESET}\n")

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    except PermissionError:
        print(f"{Color.RED}[!] Permission denied — run with sudo.{Color.RESET}")
        sys.exit(1)

    print(
        f"{Color.BOLD}"
        f"{'TIME':<12}  {'PROTO':<6}  {'SRC':<15}     {'DST':<15}  "
        f"{'PORTS':<22}  {'SIZE':>5}   INFO"
        f"{Color.RESET}"
    )
    print(Color.GRAY + "─" * 100 + Color.RESET)

    captured = 0
    try:
        while True:
            if count and captured >= count:
                break
            raw, _ = sock.recvfrom(65535)
            ip = parse_ip_header(raw)
            if not ip:
                continue

            proto_name = PROTO_NUM.get(ip["proto"], f"PROTO({ip['proto']})")
            payload    = raw[ip["ihl"]:]
            port_str   = info = ""

            if ip["proto"] == 6:    # TCP
                t = parse_tcp(payload)
                if t:
                    port_str = f":{t['sport']} → :{t['dport']}"
                    info     = f"flags={t['flags']}"
                    svc      = well_known_port(t['dport']) or well_known_port(t['sport'])
                    if svc:
                        info += f"  svc={svc}"
                    if show_payload and t['payload']:
                        info += f"\n    {Color.DIM}{fmt_payload(t['payload'])}{Color.RESET}"

            elif ip["proto"] == 17:  # UDP
                u = parse_udp(payload)
                if u:
                    port_str = f":{u['sport']} → :{u['dport']}"
                    info     = f"len={u['length']}"

            elif ip["proto"] == 1:   # ICMP
                ic = parse_icmp(payload)
                if ic:
                    info = ic["type"]

            c = PROTO_COLOR.get(proto_name, Color.GRAY)
            size = len(raw)
            print(
                f"{Color.GRAY}{timestamp()}{Color.RESET}  "
                f"{c}{proto_name:<6}{Color.RESET}  "
                f"{Color.WHITE}{ip['src']:<15}{Color.RESET}  →  "
                f"{Color.WHITE}{ip['dst']:<15}{Color.RESET}  "
                f"{Color.DIM}{port_str:<22}{Color.RESET}  "
                f"{Color.GRAY}{size:>5}B{Color.RESET}  "
                f"{info}"
            )

            if stats:
                stats.record(proto_name, ip["src"], size)
            captured += 1

    except KeyboardInterrupt:
        pass
    finally:
        sock.close()


# ══════════════════════════════════════════════════════════════════════════════
#  ENTRY POINT
# ══════════════════════════════════════════════════════════════════════════════
def main():
    parser = argparse.ArgumentParser(
        description="Network Packet Analyzer — capture and inspect live traffic",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  sudo python3 packet_capture.py
  sudo python3 packet_capture.py -c 50 -p
  sudo python3 packet_capture.py -i eth0 -f "tcp port 80" -p -v
  sudo python3 packet_capture.py -c 100 --stats
        """
    )
    parser.add_argument("-i", "--iface",   default=None,
                        help="Network interface (default: auto-detect)")
    parser.add_argument("-c", "--count",   type=int, default=0,
                        help="Stop after N packets (0 = unlimited)")
    parser.add_argument("-f", "--filter",  default="",
                        help="BPF filter string (scapy only), e.g. 'tcp port 80'")
    parser.add_argument("-p", "--payload", action="store_true",
                        help="Show raw payload bytes")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Show extra IP header fields (TTL, ID, checksum)")
    parser.add_argument("--stats",         action="store_true",
                        help="Print protocol/IP statistics on exit")
    parser.add_argument("--no-color",      action="store_true",
                        help="Disable ANSI colors")
    args = parser.parse_args()

    if args.no_color:
        Color.disable()

    print(f"""
{Color.BOLD}{Color.CYAN}
  ╔═══════════════════════════════════════╗
  ║     NETWORK PACKET ANALYZER v1.0     ║
  ╚═══════════════════════════════════════╝{Color.RESET}
  {Color.GRAY}Press Ctrl-C to stop capture{Color.RESET}
""")

    stats = Stats() if args.stats else None

    try:
        if SCAPY_AVAILABLE:
            run_scapy(
                iface=args.iface,
                count=args.count,
                bpf_filter=args.filter,
                verbose=args.verbose,
                show_payload=args.payload,
                stats=stats,
            )
        else:
            if args.filter:
                print(f"{Color.YELLOW}[!] BPF filter ignored — scapy not installed.{Color.RESET}")
            run_raw_socket(
                count=args.count,
                show_payload=args.payload,
                verbose=args.verbose,
                stats=stats,
            )
    except KeyboardInterrupt:
        print(f"\n{Color.YELLOW}[!] Capture interrupted by user.{Color.RESET}")

    if stats:
        stats.summary()


if __name__ == "__main__":
    main()
