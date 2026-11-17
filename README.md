# NetPulse: Real-Time Network Telemetry & Intrusion Detection System

A lightweight, high-performance network monitoring and intrusion detection system (IDS) engine built with Python, Scapy, SQLite WAL, and Streamlit.

---

## Table of Contents
- [Project Overview](#project-overview)
- [System Architecture](#system-architecture)
- [Core Detection Capabilities](#core-detection-capabilities)
- [Database Schema & Concurrency Model](#database-schema--concurrency-model)
- [Directory Structure](#directory-structure)
- [Prerequisites & Environment Setup](#prerequisites--environment-setup)
- [Execution Guide](#execution-guide)
- [Local Attack Simulator](#local-attack-simulator)
- [Troubleshooting & Windows Tips](#troubleshooting--windows-tips)
- [Future Roadmap](#future-roadmap)
- [Author & Contribution](#author--contribution)

---

## Project Overview

Modern enterprise monitoring tools (such as Wireshark or Splunk) are feature-rich but introduce significant memory overhead and complex setup steps for local networks, development labs, and small business setups. 

**NetPulse** offers a streamlined alternative:
1. **Low-Latency Packet Ingestion:** Captures live IPv4 traffic frames via Scapy and extracts Layer 3 and Layer 4 headers (`TCP`, `UDP`, `ICMP`).
2. **Sub-Millisecond Heuristic Engine:** Leverages rolling in-memory deques to evaluate packet floods and horizontal port scans in real time.
3. **Lock-Free Concurrency:** Uses SQLite in Write-Ahead Logging (WAL) mode, allowing concurrent live writes from the sniffer process and reads from the Streamlit web dashboard.
4. **Interactive Dashboard:** Delivers immediate visibility into bandwidth usage, protocol breakdown, top network talkers, and categorized threat alerts.

---

## System Architecture

```text
  [ Physical Network Adapter (Ethernet / Wi-Fi) ]
                         │
                         ▼
             [ Scapy Ingestion Layer ]
          Header Dissection (L3/L4 Fields)
                         │
         ┌───────────────┴───────────────┐
         ▼                               ▼
 [ Sliding Window Engine ]      [ Database Ingestion ]
  • Rolling 10-second deque      • SQLite3 (WAL Mode)
  • Port scan heuristic          • Non-blocking concurrency
  • Traffic spike heuristic      • Indexed for fast lookup
         │                               │
         └───────────────┬───────────────┘
                         ▼
        [ Streamlit Monitoring Dashboard ]
         • Real-time KPI summary cards
         • Plotly protocol breakdown donut
         • Top talkers distribution
         • Color-coded alert stream & CSV export
```

---

## Core Detection Capabilities

| Anomaly Type | Severity | Heuristic Threshold | Mitigation / Response |
| :--- | :--- | :--- | :--- |
| **Traffic Spike / Flood** | `HIGH` | $> 100$ packets from a single source IP in a 10s rolling window | Logged to database; triggers 30s per-IP alert cooldown to prevent notification fatigue. |
| **Horizontal Port Scan** | `CRITICAL` | $> 15$ unique destination ports probed by a single source IP within 10s | Logged with list of target ports probed; flags source IP on dashboard. |

### Why In-Memory Deques Instead of SQL Queries?
Running aggregations like `SELECT COUNT(*) FROM packets WHERE timestamp > ...` on every captured packet incurs significant disk I/O and query overhead. NetPulse stores packet timestamps and probed ports in double-ended queues (`collections.deque`), enabling amortized $O(1)$ insertions and pruning with zero database strain.

---

## Database Schema & Concurrency Model

NetPulse configures SQLite with:
```sql
PRAGMA journal_mode = WAL;
PRAGMA busy_timeout = 5000;
PRAGMA synchronous = NORMAL;
```
This configuration enables simultaneous readers (`app.py`) and writers (`sniffer.py`) without `sqlite3.OperationalError: database is locked` exceptions.

### Tables & Indexes

#### 1. `packets` Table
- `id` (INTEGER, Primary Key, Autoincrement)
- `timestamp` (TEXT, ISO-8601 UTC)
- `src_ip` (TEXT)
- `dst_ip` (TEXT)
- `protocol` (TEXT: `TCP`, `UDP`, `ICMP`, `OTHER`)
- `src_port` (INTEGER)
- `dst_port` (INTEGER)
- `length` (INTEGER: packet size in bytes)
- *Indexes:* `idx_packets_timestamp`, `idx_packets_src_ip`

#### 2. `alerts` Table
- `id` (INTEGER, Primary Key, Autoincrement)
- `timestamp` (TEXT, ISO-8601 UTC)
- `alert_type` (TEXT)
- `src_ip` (TEXT)
- `details` (TEXT)
- `severity` (TEXT: `HIGH`, `CRITICAL`)
- *Indexes:* `idx_alerts_timestamp`, `idx_alerts_severity`

---

## Directory Structure

```text
Packet-Anomaly-Detection/
├── database.py         # SQLite connection manager, WAL pragmas, and CRUD helpers
├── sniffer.py          # Live Scapy packet sniffer and sliding-window anomaly engine
├── app.py              # Streamlit telemetry dashboard with Plotly charts
├── simulate_attack.py  # Safe localhost test generator (port scan & flood simulations)
├── requirements.txt    # Project runtime dependencies
├── .gitignore          # Excludes SQLite databases, caches, and virtual environments
├── assets/
│   └── demo.png        # Dashboard architecture and UI visual overview
└── README.md           # Technical documentation and execution guide
```

---

## Prerequisites & Environment Setup

### 1. System Requirements
- **Python:** Version 3.10 or higher (Tested on Python 3.11, 3.12, 3.13).
- **Packet Capture Driver:**
  - **Windows:** Requires [Npcap](https://npcap.com/#download). Install with the option **"Install Npcap in WinPcap API-compatible Mode"** enabled.
  - **Linux:** Requires `libpcap`:
    ```bash
    sudo apt update && sudo apt install -y libpcap-dev
    ```
  - **macOS:** Pre-packaged with system `libpcap`.

### 2. Virtual Environment Installation
```bash
# Clone the repository
git clone https://github.com/MuhammadSalmanAfzal/Packet-Anomaly-Detection.git
cd Packet-Anomaly-Detection

# Create virtual environment
python -m venv venv

# Activate virtual environment
# On Windows (Command Prompt / PowerShell):
venv\Scripts\activate
# On Linux / macOS:
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

---

## Execution Guide

To operate NetPulse in real time, run the capture engine and dashboard in separate terminal sessions.

### Step 1: Start Sniffer (Elevated / Administrator Terminal)
Network card promiscuous mode and raw socket sniffing require administrative privileges.

**Windows (PowerShell / CMD as Administrator):**
```powershell
python sniffer.py
```
*Optional:* Specify an interface explicitly if you have multiple network adapters:
```powershell
python sniffer.py --iface "Wi-Fi"
```

**Linux / macOS:**
```bash
sudo python3 sniffer.py
```

### Step 2: Launch Streamlit Dashboard (Standard Terminal)
In a regular user terminal session:
```bash
streamlit run app.py
```
The telemetry interface will open in your default browser at `http://localhost:8501`.

---

## Local Attack Simulator

To evaluate detection rules safely during presentations or QA without targeting external infrastructure, use `simulate_attack.py`:

```bash
python simulate_attack.py
```

### Interactive Test Options:
1. **Horizontal Port Scan:** Emits connection attempts against ports 8000–8025 on loopback `127.0.0.1`. Fired heuristic: `CRITICAL: Port Scan Detected`.
2. **Traffic Spike / Flood:** Emits 130 UDP packets in rapid succession to `127.0.0.1:9999`. Fired heuristic: `HIGH: Traffic Spike Detected`.
3. **Automated Batch Test:** Runs both simulation scenarios sequentially:
   ```bash
   python simulate_attack.py --all
   ```

*Safety Guarantee:* This script restricts all socket operations exclusively to loopback destination `127.0.0.1`.

---

## Troubleshooting & Windows Tips

- **CMD Drive Switch:** If running from Windows Command Prompt, remember that switching drives requires the `/d` parameter:
  ```cmd
  cd /d "e:\packet sniffing"
  ```
  Or change drive first:
  ```cmd
  e:
  cd "packet sniffing"
  ```
- **Permission Denied Error:** Ensure the terminal running `sniffer.py` was launched using **Run as Administrator**.
- **Npcap Driver Warning:** If Scapy warns that pcap cannot be found, reinstall [Npcap](https://npcap.com/#download) with WinPcap API compatibility checked.

---

## Future Roadmap

- [ ] **GeoIP & ASN Lookup:** Map public IP endpoints to country origins and autonomous systems via MaxMind GeoLite2.
- [ ] **Alert Webhooks:** Instant incident alerting via Slack, Discord, and Microsoft Teams incoming webhooks.
- [ ] **PCAP Session Export:** Download filtered packet traces in `.pcap` format for deep offline inspection in Wireshark.
- [ ] **Statistical Baseline Models:** Anomaly scoring using exponential moving averages and isolation forests for subtle behavioral shifts.

---

## Author & Contribution

Developed by **Muhammad Salman Afzal**.
- GitHub: [@MuhammadSalmanAfzal](https://github.com/MuhammadSalmanAfzal)
- Repository: [Packet-Anomaly-Detection](https://github.com/MuhammadSalmanAfzal/Packet-Anomaly-Detection.git)

Contributions, feature suggestions, and pull requests are welcome!
