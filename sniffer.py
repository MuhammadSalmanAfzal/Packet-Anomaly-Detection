"""
sniffer.py - NetPulse Packet Capture & Rule-Based Anomaly Detection Engine
Captures live IPv4 packets via Scapy, extracts Layer 3/4 headers, stores telemetry
in SQLite (WAL mode), and analyzes sliding-window behavioral anomalies.
"""

from __future__ import annotations

import argparse
import collections
import datetime
import os
import sys
import time
from typing import DefaultDict, Deque, Set, Tuple

# Ensure safe UTF-8 output on Windows terminal
if sys.platform == "win32" and hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

try:
    from scapy.all import IP, TCP, UDP, ICMP, sniff, conf
except ImportError:
    print("[!] Error: Scapy is not installed. Please run: pip install scapy")
    sys.exit(1)

from database import init_db, insert_packet, insert_alert

# Terminal color codes for sleek console logging
CYAN = "\033[96m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
BOLD = "\033[1m"
RESET = "\033[0m"


class AnomalyDetector:
    """
    In-memory sliding-window anomaly detection engine.
    Maintains a rolling 10-second history per source IP to detect:
      1. Traffic Spikes / Packet Flooding (> 100 packets in 10s) -> HIGH
      2. Horizontal Port Scans (> 15 distinct dst_ports in 10s) -> CRITICAL
    """

    def __init__(self, window_seconds: float = 10.0, cooldown_seconds: float = 30.0):
        self.window_seconds = window_seconds
        self.cooldown_seconds = cooldown_seconds

        # Deque of packet timestamps per src_ip: {src_ip: deque([t1, t2, ...])}
        self.packet_timestamps: DefaultDict[str, Deque[float]] = collections.defaultdict(collections.deque)

        # Deque of (timestamp, dst_port) tuples per src_ip: {src_ip: deque([(t1, p1), ...])}
        self.port_history: DefaultDict[str, Deque[Tuple[float, int]]] = collections.defaultdict(collections.deque)

        # Cooldown trackers to prevent alert spamming
        self.spike_cooldowns: DefaultDict[str, float] = collections.defaultdict(float)
        self.scan_cooldowns: DefaultDict[str, float] = collections.defaultdict(float)

    def process(self, src_ip: str, dst_port: int, now: float, iso_ts: str) -> None:
        """Evaluate incoming packet telemetry against detection heuristics."""
        cutoff = now - self.window_seconds

        # --- Rule 1: Traffic Spike / Flood Detection (> 100 pkts / 10s) ---
        ts_deque = self.packet_timestamps[src_ip]
        while ts_deque and ts_deque[0] < cutoff:
            ts_deque.popleft()
        ts_deque.append(now)

        pkt_count = len(ts_deque)
        if pkt_count > 100:
            if (now - self.spike_cooldowns[src_ip]) >= self.cooldown_seconds:
                details = f"Packet flood threshold exceeded: {pkt_count} packets in {self.window_seconds:.0f}s window."
                insert_alert(
                    timestamp=iso_ts,
                    alert_type="Traffic Spike Detected",
                    src_ip=src_ip,
                    details=details,
                    severity="HIGH",
                )
                self.spike_cooldowns[src_ip] = now
                print(
                    f"{YELLOW}{BOLD}[ALERT - HIGH] Traffic Spike Detected from {src_ip}: {details}{RESET}"
                )

        # --- Rule 2: Port Scan Detection (> 15 distinct ports / 10s) ---
        if dst_port > 0:
            ports_deque = self.port_history[src_ip]
            while ports_deque and ports_deque[0][0] < cutoff:
                ports_deque.popleft()
            ports_deque.append((now, dst_port))

            distinct_ports: Set[int] = {port for _, port in ports_deque}
            if len(distinct_ports) > 15:
                if (now - self.scan_cooldowns[src_ip]) >= self.cooldown_seconds:
                    sample_ports = sorted(list(distinct_ports))[:8]
                    details = (
                        f"Horizontal port scan: {len(distinct_ports)} distinct ports hit in "
                        f"{self.window_seconds:.0f}s window. Probed ports include: {sample_ports}..."
                    )
                    insert_alert(
                        timestamp=iso_ts,
                        alert_type="Port Scan Detected",
                        src_ip=src_ip,
                        details=details,
                        severity="CRITICAL",
                    )
                    self.scan_cooldowns[src_ip] = now
                    print(
                        f"{RED}{BOLD}[ALERT - CRITICAL] Port Scan Detected from {src_ip}: {details}{RESET}"
                    )


class NetPulseSniffer:
    """Live network packet capture orchestrator."""

    def __init__(self, iface: str | None = None):
        self.iface = iface
        self.detector = AnomalyDetector()
        self.packet_counter = 0
        self.start_time = time.time()

    def packet_callback(self, packet) -> None:
        """Callback invoked by Scapy for every captured frame."""
        if not packet.haslayer(IP):
            return

        now = time.time()
        iso_ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

        ip_layer = packet[IP]
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        length = len(packet)

        # Protocol header parsing
        src_port = 0
        dst_port = 0
        if packet.haslayer(TCP):
            protocol = "TCP"
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
        elif packet.haslayer(UDP):
            protocol = "UDP"
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport
        elif packet.haslayer(ICMP):
            protocol = "ICMP"
            src_port = 0
            dst_port = 0
        else:
            protocol = "OTHER"

        # Persist packet record to SQLite WAL database
        try:
            insert_packet(
                timestamp=iso_ts,
                src_ip=src_ip,
                dst_ip=dst_ip,
                protocol=protocol,
                src_port=src_port,
                dst_port=dst_port,
                length=length,
            )
        except Exception as db_err:
            print(f"[!] Database write error: {db_err}")

        # Anomaly heuristic evaluation
        self.detector.process(src_ip, dst_port, now, iso_ts)

        self.packet_counter += 1
        if self.packet_counter % 50 == 0:
            elapsed = max(1.0, time.time() - self.start_time)
            rate = self.packet_counter / elapsed
            print(
                f"{CYAN}[NetPulse Telemetry]{RESET} Processed {BOLD}{self.packet_counter}{RESET} packets "
                f"({rate:.1f} pkt/s) | Last: {src_ip}:{src_port} -> {dst_ip}:{dst_port} [{protocol}] ({length}B)"
            )

    def run(self) -> None:
        """Initiate packet capture loop with graceful permission & interrupt handling."""
        init_db()

        print(f"{GREEN}{BOLD}============================================================{RESET}")
        print(f"{GREEN}{BOLD}         NetPulse — Real-Time Packet Sniffer Engine         {RESET}")
        print(f"{GREEN}{BOLD}============================================================{RESET}")
        print(f"[+] Initialized SQLite WAL storage.")
        if self.iface:
            print(f"[+] Binding sniffer to interface: {self.iface}")
        else:
            print(f"[+] Sniffing across active default network interfaces...")
        print(f"[+] Rule 1: Traffic Spike (> 100 pkts / 10s) -> HIGH alert")
        print(f"[+] Rule 2: Port Scan (> 15 dst ports / 10s) -> CRITICAL alert")
        print(f"[+] Listening for IPv4 packets (Press Ctrl+C to terminate)...\n")

        try:
            sniff(
                prn=self.packet_callback,
                store=False,
                filter="ip",
                iface=self.iface,
            )
        except PermissionError:
            print(f"\n{RED}{BOLD}[!] PERMISSION ERROR:{RESET}")
            print(f"    Raw socket packet capture requires administrative/root privileges.")
            print(f"    - On Windows: Right-click your terminal and select 'Run as Administrator'.")
            print(f"    - Ensure Npcap is installed with WinPcap API-compatible mode enabled.")
            print(f"    - On Linux: Run with 'sudo python sniffer.py'")
            sys.exit(1)
        except KeyboardInterrupt:
            print(f"\n{YELLOW}[*] Packet capture terminated by operator.{RESET}")
            print(f"[+] Total packets captured in session: {self.packet_counter}")
            print(f"[+] Exiting cleanly. NetPulse database is preserved.")
        except Exception as err:
            err_str = str(err).lower()
            if "permission" in err_str or "admin" in err_str or "wpcap" in err_str or "npcap" in err_str:
                print(f"\n{RED}{BOLD}[!] Driver / Permission Notice:{RESET}")
                print(f"    {err}")
                print(f"    Make sure Npcap (https://npcap.com) is installed on Windows and terminal is elevated.")
            else:
                print(f"\n[!] Unexpected capture error: {err}")
            sys.exit(1)


def main():
    parser = argparse.ArgumentParser(description="NetPulse Live Packet Sniffer & Anomaly Engine")
    parser.add_argument(
        "-i", "--iface",
        type=str,
        default=None,
        help="Specific network interface name to sniff (e.g. 'Wi-Fi', 'Ethernet'). Defaults to auto-detect.",
    )
    args = parser.parse_args()

    sniffer = NetPulseSniffer(iface=args.iface)
    sniffer.run()


if __name__ == "__main__":
    main()

# ==============================================================================
# requirements.txt dependencies:
#   scapy>=2.5.0
#   streamlit>=1.30.0
#   pandas>=2.0.0
#   plotly>=5.18.0
# ==============================================================================
