# NetPulse — Real-Time Network Packet Sniffer & Anomaly Alert Dashboard

[![Python](https://img.shields.io/badge/Python-3.11%2B-blue.svg?logo=python&logoColor=white)](https://python.org)
[![Scapy](https://img.shields.io/badge/Capture-Scapy-red.svg)](https://scapy.net/)
[![Streamlit](https://img.shields.io/badge/UI-Streamlit-FF4B4B.svg?logo=streamlit&logoColor=white)](https://streamlit.io/)
[![SQLite](https://img.shields.io/badge/Storage-SQLite3%20(WAL)-003B57.svg?logo=sqlite&logoColor=white)](https://www.sqlite.org/)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

> **Lightweight, real-time Layer 3/Layer 4 network telemetry, automated intrusion detection, and interactive security operations dashboard.**

---

## 📌 Problem Statement

Small-to-medium local networks, university computer laboratories, and home offices frequently suffer from unmonitored bandwidth bottlenecks, horizontal port scans, and sudden packet-flooding anomalies. Enterprise packet analyzers (such as Wireshark or Splunk) impose steep learning curves, expensive infrastructure footprints, and heavy memory overhead—leaving system administrators without accessible, real-time visibility into Layer 3 and Layer 4 traffic patterns.

**NetPulse** solves this challenge by delivering an automated, low-overhead network monitoring and intrusion detection pipeline:
- Sniffs live IPv4 packets via Scapy.
- Dissects Layer 3/4 headers (`TCP`, `UDP`, `ICMP`).
- Employs an in-memory, rolling sliding-window heuristic to detect **Port Scans** and **Traffic Bursts / DoS Floods**.
- Persists telemetry asynchronously into a local **SQLite database with Write-Ahead Logging (WAL)**.
- Renders live KPIs, protocol distribution, top talkers, and security alerts in an interactive **Streamlit** dashboard.

---

## 📸 Dashboard Preview

![Dashboard Preview](assets/demo.png)

---

## 🏛️ System Architecture

The pipeline decouples high-speed packet ingestion from frontend rendering using SQLite WAL mode and in-memory time-series buffers:

```text
 ┌────────────────────────────────────────────────────────┐
 │           Live Network Interface (NIC / Npcap)         │
 └──────────────────────────┬─────────────────────────────┘
                            │ Raw IPv4 Ethernet Frames
                            ▼
 ┌────────────────────────────────────────────────────────┐
 │               Scapy Sniffer Engine                     │
 │                 (sniffer.py)                           │
 │  - IP / TCP / UDP / ICMP Header Parsing                │
 │  - Zero-Copy In-Memory Sliding Window Buffer (10s)     │
 └─────────────┬────────────────────────────┬─────────────┘
               │                            │
               │ Anomaly Rules              │ Packet Telemetry
               ▼                            ▼
  ┌─────────────────────────┐  ┌──────────────────────────┐
  │ Rule 1: Traffic Spike   │  │                          │
  │ (>100 pkts / 10s -> HIGH)│  │                          │
  │ Rule 2: Port Scan       │  │                          │
  │ (>15 ports / 10s-> CRIT)│  │                          │
  └────────────┬────────────┘  │                          │
               │ Alerts        │ Telemetry                │
               ▼               ▼                          │
 ┌────────────────────────────────────────────────────────┐
 │                SQLite3 Database (WAL Mode)             │
 │                      (netpulse.db)                     │
 │   - Non-blocking concurrent reader / writer channels   │
 │   - Indexed on timestamp and source IP                 │
 └──────────────────────────┬─────────────────────────────┘
                            │
                            │ Polling / Auto-refresh (3s)
                            ▼
 ┌────────────────────────────────────────────────────────┐
 │             Streamlit Web Dashboard (app.py)           │
 │  - KPI Cards: Total Volume, Packet Count, IPs, Alerts  │
 │  - Plotly Protocol Donut & Top Talkers Bar Chart       │
 │  - Color-Coded Security Threat Alert Badges            │
 │  - Live Feed Table & Alerts CSV Exporter               │
 └────────────────────────────────────────────────────────┘
```

---

## ⚡ Key Features

- **Real-Time Layer 3/4 Header Inspection:** Dissects source/destination IPv4 addresses, transport protocols (`TCP`, `UDP`, `ICMP`), port numbers, and packet payload lengths.
- **Sliding-Window Anomaly Detection:**
  - **Traffic Spike / Flood (HIGH):** Flags any source IP emitting > 100 packets inside a 10-second rolling window.
  - **Horizontal Port Scan (CRITICAL):** Flags any source IP probing > 15 distinct destination ports within 10 seconds.
  - **Alert Cooldown Engine:** 30-second per-IP cooldown prevents alert fatigue and database flooding.
- **Zero-Lock Database Concurrency (WAL Mode):** SQLite configured with `PRAGMA journal_mode=WAL;` and `busy_timeout=5000` allows the sniffer to write thousands of packets continuously while Streamlit reads and aggregates metrics concurrently without `database is locked` errors.
- **Enterprise Dark-Themed UI:** Features real-time metric cards, Plotly donut charts, top talker rankings, protocol filters, and one-click CSV threat exports.
- **Safe Local Attack Simulator:** Includes a built-in test suite (`simulate_attack.py`) targeted strictly at `127.0.0.1` loopback for safe demo verification and testing.

---

## 🗂️ Project Directory Structure

```text
Packet-Anomaly-Detection/
├── database.py         # SQLite schema, connection pool & WAL concurrency layer
├── sniffer.py          # Scapy packet capture & sliding-window anomaly rules
├── app.py              # Streamlit real-time dashboard & Plotly visualizer
├── simulate_attack.py  # Safe localhost traffic & attack generator for demos
├── requirements.txt    # Python dependencies
├── .gitignore          # Ignores database files, caches & virtual environments
├── assets/
│   └── demo.png        # Dashboard architecture & UI preview
└── README.md           # Engineering documentation & setup guide
```

---

## 🛠️ Prerequisites & Installation

### 1. Prerequisites
- **Python 3.11+** (Tested on Python 3.11, 3.12, 3.13)
- **Packet Capture Driver:**
  - **Windows:** Install [Npcap](https://npcap.com/#download). During installation, ensure you check **"Install Npcap in WinPcap API-compatible Mode"**.
  - **Linux:** Install `libpcap`: `sudo apt install libpcap-dev`
  - **macOS:** Pre-installed with macOS (`libpcap`).

### 2. Clone Repository
```bash
git clone https://github.com/MuhammadSalmanAfzal/Packet-Anomaly-Detection.git
cd Packet-Anomaly-Detection
```

### 3. Create Virtual Environment & Install Dependencies
```bash
# Create virtual environment
python -m venv venv

# Activate virtual environment
# On Windows (cmd/PowerShell):
venv\Scripts\activate
# On Linux/macOS:
source venv/bin/activate

# Install required dependencies
pip install -r requirements.txt
```

---

## 🚀 Step-by-Step Execution Guide

To run NetPulse, open **two separate terminal windows**:

### Terminal 1: Start Sniffer Engine (Administrative / Root)
Raw socket sniffing requires network interface binding privileges.

**Windows (Run PowerShell or CMD as Administrator):**
```powershell
python sniffer.py
```

**Linux / macOS:**
```bash
sudo python3 sniffer.py
```

*Optional:* Bind to a specific network interface if multiple NICs are present:
```bash
python sniffer.py --iface "Wi-Fi"
```

### Terminal 2: Launch Streamlit Dashboard
In a regular user terminal:
```bash
streamlit run app.py
```
The dashboard will open automatically in your browser at `http://localhost:8501`.

---

## 🧪 Safe Demonstration & Alert Verification

To demonstrate anomaly detection to an interviewer or verify alert rules without touching external networks, run the built-in localhost attack simulator:

In a **third terminal**:
```bash
python simulate_attack.py
```

Choose from the interactive menu:
1. **Option 1 (Horizontal Port Scan):** Sends connection attempts across 26 sequential ports (`8000-8025`) on `127.0.0.1`. The dashboard immediately triggers a **CRITICAL: Port Scan Detected** badge.
2. **Option 2 (Traffic Spike):** Emits 130 UDP datagrams to `127.0.0.1:9999` in under 1 second. The dashboard immediately triggers a **HIGH: Traffic Spike Detected** badge.
3. **Option 3:** Runs both simulations sequentially for an end-to-end demo.

Alternatively, execute via CLI flags:
```bash
python simulate_attack.py --all
```

---

## 💡 Engineering & Architectural Highlights

### 1. Why SQLite WAL Mode over Default Rollback Journal?
Standard SQLite locks the entire database file during writes (`SQLITE_BUSY`), crashing high-frequency sniffer applications when read queries execute simultaneously. Enabling **Write-Ahead Logging (WAL)**:
- Moves writes into a separate append-only `-wal` file.
- Allows concurrent readers (`app.py`) to access snapshot-consistent data without blocking the continuous writer (`sniffer.py`).
- Delivers substantially higher write throughput.

### 2. In-Memory Rolling Deque vs. SQL Aggregation for Detection
Querying `SELECT COUNT(*) FROM packets WHERE src_ip=? AND timestamp > ...` on every packet arrival introduces $O(N)$ database query overhead that degrades network capture rates. NetPulse implements in-memory `collections.deque` structures:
- Appending new packets and pruning expired entries older than 10 seconds runs in amortized **$O(1)$** time.
- Sliding windows are evaluated in microseconds without stressing disk I/O.

---

## 🗺️ Future Roadmap

- [ ] **GeoIP ASN Enrichment:** Integrate MaxMind GeoLite2 to enrich public source/destination IPs with country flags and autonomous system numbers (ASNs).
- [ ] **Webhook Alert Notifications:** Real-time push notifications via Discord, Slack, or Telegram webhooks when `CRITICAL` alerts fire.
- [ ] **ML Baseline Outlier Detection:** Isolation Forest / One-Class SVM models trained on normal baseline traffic to detect zero-day volume anomalies.
- [ ] **PCAP Export:** One-click download of filtered sessions in standard `.pcap` format for deep Wireshark forensic investigation.

---

## 📄 License

This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.
