"""
simulate_attack.py - NetPulse Safe Local Traffic & Anomaly Simulator
Generates controlled, benign network events strictly targeted at loopback (127.0.0.1)
to trigger and verify the NetPulse intrusion detection engine and dashboard alerts.

SAFETY NOTICE:
This script exclusively targets localhost (127.0.0.1) using Python standard sockets.
It is intended solely for local educational verification, testing, and interview demonstrations.
Do NOT modify target destinations to non-local external addresses.
"""

from __future__ import annotations

import socket
import sys
import time

# Ensure safe UTF-8 output on Windows terminal
if sys.platform == "win32" and hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

TARGET_HOST = "127.0.0.1"


def simulate_port_scan(target_ip: str = TARGET_HOST, start_port: int = 8000, end_port: int = 8025) -> None:
    """
    Simulate a horizontal port scan against localhost.
    Attempts connections to 25+ sequential ports to cross the > 15 distinct ports threshold.
    """
    print(f"\n[*] Starting Port Scan simulation against {target_ip} (Ports {start_port}-{end_port})...")
    print(f"[*] Expected IDS Rule Trigger: 'Port Scan Detected' [CRITICAL]")

    total_probed = 0
    start_time = time.time()

    for port in range(start_port, end_port + 1):
        # We use short-lived TCP sockets with low timeouts
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(0.05)
                # Connect attempt generates SYN / RST packets captured by sniffer
                sock.connect_ex((target_ip, port))
        except Exception:
            pass

        # Also send a quick UDP datagram to maximize probe visibility across protocols
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp_sock:
                udp_sock.sendto(b"NETPULSE_PROBE", (target_ip, port))
        except Exception:
            pass

        total_probed += 1
        time.sleep(0.02)  # Rapid 20ms pacing

    duration = time.time() - start_time
    print(f"[+] Port scan simulation completed: {total_probed} ports probed in {duration:.2f}s.")
    print(f"[+] Check your NetPulse dashboard (app.py) for the CRITICAL security alert badge!\n")


def simulate_traffic_burst(target_ip: str = TARGET_HOST, target_port: int = 9999, packet_count: int = 130) -> None:
    """
    Simulate a high-frequency packet burst against localhost.
    Sends 130 UDP datagrams in rapid succession to cross the > 100 packets/10s threshold.
    """
    print(f"\n[*] Starting Traffic Burst simulation against {target_ip}:{target_port} ({packet_count} packets)...")
    print(f"[*] Expected IDS Rule Trigger: 'Traffic Spike Detected' [HIGH]")

    start_time = time.time()
    payload = b"NETPULSE_SIMULATED_TRAFFIC_BURST_PAYLOAD_TEST"

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for i in range(1, packet_count + 1):
            try:
                sock.sendto(payload, (target_ip, target_port))
            except Exception as e:
                print(f"[!] Send error on packet {i}: {e}")
            time.sleep(0.005)  # 5ms interval (~130 packets in ~0.65 seconds)

    duration = time.time() - start_time
    print(f"[+] Traffic burst simulation completed: {packet_count} packets sent in {duration:.2f}s.")
    print(f"[+] Check your NetPulse dashboard (app.py) for the HIGH severity alert badge!\n")


def print_banner() -> None:
    banner = """
======================================================================
     NetPulse — Local Traffic & IDS Anomaly Simulator (Safe Loopback)
======================================================================
 [SAFETY NOTICE]: This utility ONLY sends packets to 127.0.0.1 (localhost).
 It generates test traffic to demonstrate the detection capabilities of
 NetPulse sniffer and dashboard rules without impacting external systems.
======================================================================
"""
    print(banner)


def cli_menu() -> None:
    print_banner()

    while True:
        print("Select a simulation test:")
        print("  [1] Simulate Horizontal Port Scan (8000-8025 -> triggers CRITICAL alert)")
        print("  [2] Simulate Traffic Spike / Packet Burst (130 pkts -> triggers HIGH alert)")
        print("  [3] Run Both Simulation Tests Sequentially")
        print("  [4] Exit Simulator")

        try:
            choice = input("\nEnter choice [1-4]: ").strip()
        except (KeyboardInterrupt, EOFError):
            print("\nExiting simulator.")
            break

        if choice == "1":
            simulate_port_scan()
        elif choice == "2":
            simulate_traffic_burst()
        elif choice == "3":
            simulate_port_scan()
            time.sleep(1.0)
            simulate_traffic_burst()
        elif choice == "4" or choice.lower() in ("q", "exit"):
            print("Exiting simulator. Happy monitoring!")
            break
        else:
            print("[!] Invalid option. Please enter 1, 2, 3, or 4.\n")


if __name__ == "__main__":
    if len(sys.argv) > 1:
        arg = sys.argv[1].lower()
        if arg in ("--scan", "-s", "scan"):
            simulate_port_scan()
        elif arg in ("--burst", "-b", "burst"):
            simulate_traffic_burst()
        elif arg in ("--all", "-a", "all"):
            simulate_port_scan()
            time.sleep(1.0)
            simulate_traffic_burst()
        else:
            print(f"Unknown argument '{sys.argv[1]}'. Usage: python simulate_attack.py [--scan|--burst|--all]")
    else:
        cli_menu()
