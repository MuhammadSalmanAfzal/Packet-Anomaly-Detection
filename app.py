"""
app.py - NetPulse Real-Time Network Telemetry & IDS Dashboard
Interactive monitoring interface built with Streamlit, Plotly, and Pandas.
Visualizes live packet telemetry, protocol breakdown, top network talkers,
and automated security alert detections.
"""

from __future__ import annotations

import io
import time
from typing import List

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from database import clear_old_data, get_alerts, get_recent_packets, init_db

# Page Configuration
st.set_page_config(
    page_title="NetPulse — Real-Time Network Telemetry & IDS",
    page_icon="📡",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Initialize database schema if not present
init_db()

# Custom CSS for Cybersecurity / Network Operations Center (NOC) UI styling
st.markdown(
    """
    <style>
    /* Metric Card Styling */
    div[data-testid="metric-container"] {
        background: linear-gradient(135deg, rgba(30, 41, 59, 0.7) 0%, rgba(15, 23, 42, 0.9) 100%);
        border: 1px solid rgba(56, 189, 248, 0.2);
        padding: 16px 20px;
        border-radius: 12px;
        box-shadow: 0 4px 14px 0 rgba(0, 0, 0, 0.35);
        transition: transform 0.2s ease, border-color 0.2s ease;
    }
    div[data-testid="metric-container"]:hover {
        transform: translateY(-2px);
        border-color: rgba(56, 189, 248, 0.5);
    }
    div[data-testid="metric-container"] label {
        color: #94a3b8 !important;
        font-size: 0.85rem !important;
        font-weight: 600;
        text-transform: uppercase;
        letter-spacing: 0.05em;
    }
    div[data-testid="metric-container"] div[data-testid="stMetricValue"] {
        color: #38bdf8 !important;
        font-size: 1.9rem !important;
        font-weight: 700;
    }

    /* Alert Badges */
    .badge-critical {
        background-color: #ef4444;
        color: #ffffff;
        padding: 3px 10px;
        border-radius: 6px;
        font-weight: bold;
        font-size: 0.75rem;
        display: inline-block;
        letter-spacing: 0.05em;
    }
    .badge-high {
        background-color: #f97316;
        color: #ffffff;
        padding: 3px 10px;
        border-radius: 6px;
        font-weight: bold;
        font-size: 0.75rem;
        display: inline-block;
        letter-spacing: 0.05em;
    }
    .badge-medium {
        background-color: #eab308;
        color: #111827;
        padding: 3px 10px;
        border-radius: 6px;
        font-weight: bold;
        font-size: 0.75rem;
        display: inline-block;
    }
    .badge-info {
        background-color: #3b82f6;
        color: #ffffff;
        padding: 3px 10px;
        border-radius: 6px;
        font-weight: bold;
        font-size: 0.75rem;
        display: inline-block;
    }

    /* Subheader & Section Aesthetics */
    .section-title {
        font-size: 1.25rem;
        font-weight: 600;
        color: #f1f5f9;
        margin-top: 1rem;
        margin-bottom: 0.5rem;
        display: flex;
        align-items: center;
        gap: 8px;
    }
    </style>
    """,
    unsafe_allow_html=True,
)


def load_data(packet_limit: int = 1000, alert_limit: int = 100) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Retrieve packets and alerts safely from SQLite."""
    raw_packets = get_recent_packets(limit=packet_limit)
    raw_alerts = get_alerts(limit=alert_limit)

    if raw_packets:
        df_packets = pd.DataFrame(raw_packets)
        if "timestamp" in df_packets.columns:
            df_packets["datetime"] = pd.to_datetime(df_packets["timestamp"], errors="coerce")
    else:
        df_packets = pd.DataFrame(
            columns=["id", "timestamp", "src_ip", "dst_ip", "protocol", "src_port", "dst_port", "length"]
        )

    if raw_alerts:
        df_alerts = pd.DataFrame(raw_alerts)
    else:
        df_alerts = pd.DataFrame(
            columns=["id", "timestamp", "alert_type", "src_ip", "details", "severity"]
        )

    return df_packets, df_alerts


# ==============================================================================
# SIDEBAR CONTROLS
# ==============================================================================
with st.sidebar:
    st.image(
        "https://raw.githubusercontent.com/FortAwesome/Font-Awesome/6.x/svgs/solid/shield-halved.svg",
        width=48,
    )
    st.title("NetPulse Control")
    st.caption("Network Telemetry & Intrusion Detection")

    st.markdown("---")
    st.subheader("⚙️ Stream Settings")
    auto_refresh = st.toggle("Auto-Refresh Feed", value=True)
    refresh_rate = st.slider("Refresh Interval (seconds)", min_value=1, max_value=10, value=3)
    packet_history_limit = st.select_slider(
        "Packet Buffer Limit",
        options=[200, 500, 1000, 2000],
        value=500,
    )

    st.markdown("---")
    st.subheader("🔍 Protocol Filter")
    selected_protocols = st.multiselect(
        "Protocols",
        options=["TCP", "UDP", "ICMP", "OTHER"],
        default=["TCP", "UDP", "ICMP", "OTHER"],
    )

    st.markdown("---")
    st.subheader("💾 Data Actions")

    # Fetch alerts for CSV export
    _, current_alerts_df = load_data(packet_limit=50, alert_limit=500)
    if not current_alerts_df.empty:
        csv_buffer = io.StringIO()
        current_alerts_df.to_csv(csv_buffer, index=False)
        st.download_button(
            label="📥 Download Alerts CSV",
            data=csv_buffer.getvalue(),
            file_name=f"netpulse_alerts_{int(time.time())}.csv",
            mime="text/csv",
            use_container_width=True,
        )
    else:
        st.button("📥 Download Alerts CSV (No Alerts)", disabled=True, use_container_width=True)

    if st.button("🧹 Flush DB History", use_container_width=True):
        deleted = clear_old_data(minutes=0)
        st.success(f"Purged {deleted} old records.")
        st.rerun()

    st.markdown("---")
    st.caption("Developed for High-Throughput Packet Inspection")


# ==============================================================================
# MAIN DASHBOARD CONTENT
# ==============================================================================
st.title("📡 NetPulse — Real-Time Network Telemetry & IDS")
st.markdown(
    "Live Layer 3/4 network traffic telemetry, sliding-window anomaly detection, and automated threat classification."
)

# Fetch latest telemetry data
df_packets, df_alerts = load_data(packet_limit=packet_history_limit, alert_limit=100)

# Filter packets by selected protocols
if not df_packets.empty and selected_protocols:
    filtered_packets = df_packets[df_packets["protocol"].isin(selected_protocols)]
else:
    filtered_packets = df_packets

# ------------------------------------------------------------------------------
# 1. TOP KPI ROW
# ------------------------------------------------------------------------------
kpi_c1, kpi_c2, kpi_c3, kpi_c4 = st.columns(4)

total_packets = len(df_packets)
total_bytes = df_packets["length"].sum() if not df_packets.empty else 0
total_kb = total_bytes / 1024.0
unique_ips = df_packets["src_ip"].nunique() if not df_packets.empty else 0
total_alerts = len(df_alerts)

with kpi_c1:
    st.metric(label="Total Packets Captured", value=f"{total_packets:,}")

with kpi_c2:
    if total_kb > 1024:
        st.metric(label="Total Traffic Volume", value=f"{total_kb / 1024.0:.2f} MB")
    else:
        st.metric(label="Total Traffic Volume", value=f"{total_kb:.1f} KB")

with kpi_c3:
    st.metric(label="Active Source IPs", value=f"{unique_ips:,}")

with kpi_c4:
    st.metric(label="Security Alerts", value=f"{total_alerts:,}", delta=f"{total_alerts} detected" if total_alerts > 0 else None, delta_color="inverse")

st.markdown("<br>", unsafe_allow_html=True)

# ------------------------------------------------------------------------------
# 2. CHARTS ROW (Protocol Distribution & Top Talkers)
# ------------------------------------------------------------------------------
chart_col1, chart_col2 = st.columns(2)

with chart_col1:
    st.markdown('<div class="section-title">📊 Protocol Distribution</div>', unsafe_allow_html=True)
    if not filtered_packets.empty:
        proto_counts = filtered_packets["protocol"].value_counts().reset_index()
        proto_counts.columns = ["Protocol", "Count"]

        color_map = {
            "TCP": "#38bdf8",     # Cyan
            "UDP": "#818cf8",     # Indigo
            "ICMP": "#f43f5e",    # Rose / Red
            "OTHER": "#94a3b8",   # Slate Gray
        }

        fig_proto = px.pie(
            proto_counts,
            names="Protocol",
            values="Count",
            hole=0.55,
            color="Protocol",
            color_discrete_map=color_map,
        )
        fig_proto.update_traces(
            textposition="inside",
            textinfo="percent+label",
            marker=dict(line=dict(color="#0f172a", width=2)),
        )
        fig_proto.update_layout(
            margin=dict(l=10, r=10, t=20, b=20),
            height=300,
            showlegend=True,
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            font=dict(color="#e2e8f0"),
        )
        st.plotly_chart(fig_proto, use_container_width=True)
    else:
        st.info("Awaiting live packets from `sniffer.py` to plot protocol distribution...")

with chart_col2:
    st.markdown('<div class="section-title">🏆 Top 5 Talkers (Source IPs)</div>', unsafe_allow_html=True)
    if not filtered_packets.empty:
        top_talkers = (
            filtered_packets["src_ip"]
            .value_counts()
            .head(5)
            .reset_index()
        )
        top_talkers.columns = ["Source IP", "Packet Count"]
        top_talkers = top_talkers.sort_values(by="Packet Count", ascending=True)

        fig_talkers = px.bar(
            top_talkers,
            x="Packet Count",
            y="Source IP",
            orientation="h",
            text="Packet Count",
            color="Packet Count",
            color_continuous_scale=["#0284c7", "#38bdf8", "#34d399"],
        )
        fig_talkers.update_traces(textposition="outside")
        fig_talkers.update_layout(
            margin=dict(l=10, r=10, t=20, b=20),
            height=300,
            coloraxis_showscale=False,
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            font=dict(color="#e2e8f0"),
            xaxis=dict(showgrid=True, gridcolor="rgba(255,255,255,0.08)"),
            yaxis=dict(showgrid=False),
        )
        st.plotly_chart(fig_talkers, use_container_width=True)
    else:
        st.info("Awaiting live packets from `sniffer.py` to identify top talkers...")

# ------------------------------------------------------------------------------
# 3. SECURITY ALERTS SECTION
# ------------------------------------------------------------------------------
st.markdown('<div class="section-title">🚨 Detected Network Anomalies & Security Alerts</div>', unsafe_allow_html=True)

if not df_alerts.empty:
    for _, alert in df_alerts.head(10).iterrows():
        sev = str(alert.get("severity", "HIGH")).upper()
        badge_cls = "badge-critical" if "CRIT" in sev else "badge-high"

        col_time, col_type, col_ip, col_detail = st.columns([1.5, 2.2, 1.5, 4.8])
        with col_time:
            st.write(f"⏱️ `{alert.get('timestamp')}`")
        with col_type:
            st.markdown(
                f'<span class="{badge_cls}">{sev}</span> <b>{alert.get("alert_type")}</b>',
                unsafe_allow_html=True,
            )
        with col_ip:
            st.write(f"🎯 `{alert.get('src_ip')}`")
        with col_detail:
            st.caption(f"{alert.get('details')}")
        st.markdown("<hr style='margin: 4px 0; border-color: rgba(255,255,255,0.06);'>", unsafe_allow_html=True)
else:
    st.success("✅ Network Status Normal: No active anomaly alerts detected within the current sliding window.")

# ------------------------------------------------------------------------------
# 4. LIVE PACKET STREAM FEED TABLE
# ------------------------------------------------------------------------------
with st.expander("🔍 Live Packet Feed (Latest 50 Packets)", expanded=True):
    if not filtered_packets.empty:
        display_df = filtered_packets[
            ["id", "timestamp", "src_ip", "dst_ip", "protocol", "src_port", "dst_port", "length"]
        ].head(50)
        st.dataframe(
            display_df,
            column_config={
                "id": st.column_config.NumberColumn("ID", width="small"),
                "timestamp": st.column_config.TextColumn("Timestamp"),
                "src_ip": st.column_config.TextColumn("Source IP"),
                "dst_ip": st.column_config.TextColumn("Destination IP"),
                "protocol": st.column_config.TextColumn("Proto", width="small"),
                "src_port": st.column_config.NumberColumn("Src Port", format="%d"),
                "dst_port": st.column_config.NumberColumn("Dst Port", format="%d"),
                "length": st.column_config.NumberColumn("Bytes", format="%d B"),
            },
            hide_index=True,
            use_container_width=True,
        )
    else:
        st.info(
            "Waiting for packet data. Start the sniffer engine in an administrative terminal:\n"
            "```bash\n"
            "python sniffer.py\n"
            "```"
        )

# ------------------------------------------------------------------------------
# 5. AUTO-REFRESH TRIGGER
# ------------------------------------------------------------------------------
if auto_refresh:
    time.sleep(refresh_rate)
    st.rerun()
