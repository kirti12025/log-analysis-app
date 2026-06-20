import pandas as pd
import streamlit as st

from db import get_all_logs, insert_logs
from parser import parse_log_file

# IMPORTANT: set_page_config must be the very first Streamlit command in the file
st.set_page_config(page_title="Log Analysis Dashboard", layout="wide")

# Login Session
if "logged_in" not in st.session_state:
    st.session_state.logged_in = False


def apply_filters(df, key_prefix):
    """Render sidebar filter widgets for ip, path, status, timestamp and return filtered df."""
    st.sidebar.subheader(f"🔍 Filters")

    ip_options = ["All"] + sorted(df["ip"].dropna().unique().tolist())
    selected_ip = st.sidebar.selectbox("IP Address", ip_options, key=f"{key_prefix}_ip")

    path_options = ["All"] + sorted(df["path"].dropna().unique().tolist())
    selected_path = st.sidebar.selectbox("Path", path_options, key=f"{key_prefix}_path")

    status_options = ["All"] + sorted(df["status"].dropna().unique().tolist())
    selected_status = st.sidebar.selectbox("Status Code", status_options, key=f"{key_prefix}_status")

    timestamp_search = st.sidebar.text_input(
        "Timestamp contains (e.g. 24/Oct/2025)", key=f"{key_prefix}_ts"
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

    if st.sidebar.button("Reset Filters", key=f"{key_prefix}_reset"):
        for k in [f"{key_prefix}_ip", f"{key_prefix}_path", f"{key_prefix}_status", f"{key_prefix}_ts"]:
            if k in st.session_state:
                del st.session_state[k]
        st.rerun()

    return filtered


# ----- Everything below only renders if logged in -----
if not st.session_state.logged_in:

    st.title("🔐 Log File Analyzer Login")

    username = st.text_input("Username")
    password = st.text_input("Password", type="password")

    if st.button("Login"):
        if username == "admin" and password == "admin":
            st.session_state.logged_in = True
            st.rerun()
        else:
            st.error("Invalid Username or Password")

else:
    st.title("📊 Log Analysis Dashboard")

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

            filtered_df = apply_filters(df, "upload")
            st.caption(f"Showing {len(filtered_df)} of {len(df)} entries after filters.")

            col1, col2, col3 = st.columns(3)
            col1.metric("Total Logs", len(filtered_df))
            col2.metric("Unique IPs", filtered_df["ip"].nunique())
            error_rate = f"{(filtered_df['status'] >= 400).mean() * 100:.1f}%" if len(filtered_df) else "0.0%"
            col3.metric("Error Rate (4xx/5xx)", error_rate)

            if len(filtered_df) == 0:
                st.warning("No entries match the current filters.")
            else:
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
    else:
        st.info("Upload a log file to begin analysis.")

    st.divider()
    if st.button("Show stored logs from MongoDB"):
        try:
            stored = get_all_logs()
            if stored:
                stored_df = pd.DataFrame(stored)
                filtered_stored = apply_filters(stored_df, "stored")
                st.write(f"Showing {len(filtered_stored)} of {len(stored_df)} stored entries.")
                st.dataframe(filtered_stored, use_container_width=True)
            else:
                st.write("No entries stored in MongoDB yet.")
        except Exception as e:
            st.warning(f"Could not connect to MongoDB: {e}")

    if st.button("Logout"):
        st.session_state.logged_in = False
        st.rerun()