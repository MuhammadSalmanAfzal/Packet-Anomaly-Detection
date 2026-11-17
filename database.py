"""
database.py - NetPulse Concurrency & Storage Layer
SQLite3 database manager with Write-Ahead Logging (WAL) for safe, concurrent read/write
between the background packet sniffer and the Streamlit monitoring dashboard.
"""

from __future__ import annotations

import os
import sqlite3
from datetime import datetime, timezone, timedelta
from typing import Any, Dict, List, Optional

DB_FILE = "netpulse.db"
DB_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), DB_FILE))


def get_connection(db_path: str = DB_PATH) -> sqlite3.Connection:
    """
    Establish a thread-safe SQLite connection configured for concurrent access.
    WAL mode enables non-blocking concurrent reads while sniffer writes packets.
    """
    conn = sqlite3.connect(db_path, check_same_thread=False, timeout=10.0)
    conn.row_factory = sqlite3.Row
    # Configure WAL and timeout pragmas
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA busy_timeout = 5000;")
    conn.execute("PRAGMA synchronous = NORMAL;")
    return conn


def init_db(db_path: str = DB_PATH) -> None:
    """
    Initialize SQLite database schema and indexes.
    Creates 'packets' and 'alerts' tables if they do not already exist.
    """
    with get_connection(db_path) as conn:
        cursor = conn.cursor()

        # Table: Packets
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS packets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                src_ip TEXT NOT NULL,
                dst_ip TEXT NOT NULL,
                protocol TEXT NOT NULL,
                src_port INTEGER NOT NULL,
                dst_port INTEGER NOT NULL,
                length INTEGER NOT NULL
            );
            """
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_packets_timestamp ON packets(timestamp);"
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_packets_src_ip ON packets(src_ip);"
        )

        # Table: Alerts
        cursor.execute(
            """
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                alert_type TEXT NOT NULL,
                src_ip TEXT NOT NULL,
                details TEXT NOT NULL,
                severity TEXT NOT NULL
            );
            """
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp);"
        )
        cursor.execute(
            "CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);"
        )
        conn.commit()


def insert_packet(
    timestamp: str,
    src_ip: str,
    dst_ip: str,
    protocol: str,
    src_port: int,
    dst_port: int,
    length: int,
    db_path: str = DB_PATH,
) -> None:
    """
    Insert a captured packet record into the 'packets' table.
    """
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO packets (timestamp, src_ip, dst_ip, protocol, src_port, dst_port, length)
            VALUES (?, ?, ?, ?, ?, ?, ?);
            """,
            (timestamp, src_ip, dst_ip, protocol, int(src_port), int(dst_port), int(length)),
        )
        conn.commit()


def insert_alert(
    timestamp: str,
    alert_type: str,
    src_ip: str,
    details: str,
    severity: str,
    db_path: str = DB_PATH,
) -> None:
    """
    Insert a detected security anomaly into the 'alerts' table.
    """
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO alerts (timestamp, alert_type, src_ip, details, severity)
            VALUES (?, ?, ?, ?, ?);
            """,
            (timestamp, alert_type, src_ip, details, severity.upper()),
        )
        conn.commit()


def get_recent_packets(limit: int = 500, db_path: str = DB_PATH) -> List[Dict[str, Any]]:
    """
    Fetch the most recent packet records, ordered chronologically descending.
    """
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT id, timestamp, src_ip, dst_ip, protocol, src_port, dst_port, length
            FROM packets
            ORDER BY id DESC
            LIMIT ?;
            """,
            (limit,),
        )
        rows = cursor.fetchall()
        return [dict(row) for row in rows]


def get_alerts(limit: int = 50, db_path: str = DB_PATH) -> List[Dict[str, Any]]:
    """
    Fetch the most recent security alerts, ordered chronologically descending.
    """
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT id, timestamp, alert_type, src_ip, details, severity
            FROM alerts
            ORDER BY id DESC
            LIMIT ?;
            """,
            (limit,),
        )
        rows = cursor.fetchall()
        return [dict(row) for row in rows]


def clear_old_data(minutes: int = 60, db_path: str = DB_PATH) -> int:
    """
    Delete packet records older than specified minutes to conserve disk space.
    Returns the number of deleted records.
    """
    cutoff = (datetime.now(timezone.utc) - timedelta(minutes=minutes)).isoformat()
    with get_connection(db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM packets WHERE timestamp < ?;", (cutoff,))
        deleted_count = cursor.rowcount
        conn.commit()
        return deleted_count


if __name__ == "__main__":
    init_db()
    print(f"[+] Initialized NetPulse database at: {DB_PATH}")
