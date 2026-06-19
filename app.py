import io

import pandas as pd
import streamlit as st

from db import get_all_logs, insert_logs
from parser import parse_log_file

st.set_page_config(page_title="Log Analysis Dashboard", layout="wide")
st.title("📊 Log Analysis Dashboard")

mode = st.sidebar.radio("View", ["Upload & Analyze", "Stored MongoDB Data"])


def apply_filters(df):
    """Render sidebar filter widgets for ip, path, status, timestamp and return filtered df."""
    st.sidebar.subheader("🔍 Filters")

    ip_options = ["All"] + sorted(df["ip"].dropna().unique().tolist())
    selected_ip = st.sidebar.selectbox("IP Address", ip_options, key="filter_ip")

    path_options = ["All"] + sorted(df["path"].dropna().unique().tolist())
    selected_path = st.sidebar.selectbox("Path", path_options, key="filter_path")

    status_options = ["All"] + sorted(df["status"].dropna().unique().tolist())
    selected_status = st.sidebar.selectbox("Status Code", status_options, key="filter_status")

    timestamp_search = st.sidebar.text_input(
        "Timestamp contains (e.g. 24/Oct/2025)", key="filter_ts"
    )

    filtered = df.copy()
    if selected_ip != "All":
        filtered = filtered[filtered["ip"] == selected_ip]
    if selected_path != "All":
        filtered = filtered[filtered["path"] == selected_path]
    if selected_status != "All":
        filtered = filtered[filtered["status"] == selected_status]
    if timestamp_search:
        filtered = filtered[
            filtered["timestamp"].str.contains(timestamp_search, case=False, na=False)
        ]

    if st.sidebar.button("Reset Filters"):
        for k in ["filter_ip", "filter_path", "filter_status", "filter_ts"]:
            if k in st.session_state:
                del st.session_state[k]
        st.rerun()

    return filtered


def to_excel_bytes(df):
    """Convert a dataframe to an in-memory Excel file (with a summary sheet too)."""
    buffer = io.BytesIO()
    with pd.ExcelWriter(buffer, engine="openpyxl") as writer:
        df.to_excel(writer, index=False, sheet_name="Log Data")

        summary = pd.DataFrame(
            {
                "Metric": ["Total Logs", "Unique IPs", "Error Rate (4xx/5xx)"],
                "Value": [
                    len(df),
                    df["ip"].nunique() if len(df) else 0,
                    f"{(df['status'] >= 400).mean() * 100:.1f}%" if len(df) else "0.0%",
                ],
            }
        )
        summary.to_excel(writer, index=False, sheet_name="Summary")

        status_counts = df["status"].value_counts().sort_index().reset_index()
        status_counts.columns = ["Status Code", "Count"]
        status_counts.to_excel(writer, index=False, sheet_name="Status Breakdown")

    return buffer.getvalue()


def show_dashboard(df, source_label):
    filtered_df = apply_filters(df)
    st.caption(f"Showing {len(filtered_df)} of {len(df)} {source_label} entries after filters.")

    col1, col2, col3 = st.columns(3)
    col1.metric("Total Logs", len(filtered_df))
    col2.metric("Unique IPs", filtered_df["ip"].nunique())
    error_rate = f"{(filtered_df['status'] >= 400).mean() * 100:.1f}%" if len(filtered_df) else "0.0%"
    col3.metric("Error Rate (4xx/5xx)", error_rate)

    if len(filtered_df) == 0:
        st.warning("No entries match the current filters.")
        return

    excel_data = to_excel_bytes(filtered_df)
    st.download_button(
        label="📥 Download Report as Excel",
        data=excel_data,
        file_name="log_analysis_report.xlsx",
        mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    )

    st.subheader("Status Code Distribution")
    st.bar_chart(filtered_df["status"].value_counts().sort_index())

    st.subheader("Top 10 Requested Paths")
    st.bar_chart(filtered_df["path"].value_counts().head(10))

    st.subheader("Top 10 IP Addresses")
    st.bar_chart(filtered_df["ip"].value_counts().head(10))

    st.subheader("HTTP Methods")
    st.bar_chart(filtered_df["method"].value_counts())

    st.subheader("Parsed Log Data")
    st.dataframe(filtered_df, use_container_width=True)


if mode == "Upload & Analyze":
    uploaded_file = st.file_uploader("Upload an Apache/Nginx log file", type=["txt", "log"])

    if uploaded_file is not None:
        lines = uploaded_file.read().decode("utf-8", errors="ignore").splitlines()
        parsed_logs = parse_log_file(lines)

        if not parsed_logs:
            st.error("No valid log lines could be parsed. Check the log format.")
        else:
            df = pd.DataFrame(parsed_logs)
            st.success(f"Parsed {len(parsed_logs)} log entries.")

            try:
                inserted = insert_logs(parsed_logs)
                st.info(f"Stored {inserted} entries in MongoDB.")
            except Exception as e:
                st.warning(f"Could not connect to MongoDB: {e}")

            show_dashboard(df, "uploaded")
    else:
        st.info("Upload a log file to begin analysis.")

else:  # Stored MongoDB Data
    try:
        stored = get_all_logs()
        if stored:
            stored_df = pd.DataFrame(stored)
            show_dashboard(stored_df, "stored")
        else:
            st.write("No entries stored in MongoDB yet.")
    except Exception as e:
        st.warning(f"Could not connect to MongoDB: {e}")
