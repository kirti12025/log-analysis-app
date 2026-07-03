import logging

import pandas as pd
import streamlit as st

from config import init_config
from db import get_all_logs, insert_logs
from log_parser import parse_log_file, get_parse_stats
from anomalies import detect_anomalies
from auth import create_user, authenticate_user, get_all_users

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# ----- Load config once at startup (regex patterns, anomaly rules, settings) -----
init_config()

st.set_page_config(page_title="Log Analysis Dashboard", layout="wide")

# ----- Session state -----
if "logged_in" not in st.session_state:
    st.session_state.logged_in = False
if "role" not in st.session_state:
    st.session_state.role = None
if "username" not in st.session_state:
    st.session_state.username = None


def apply_filters(df, key_prefix):
    """Render sidebar filter widgets for ip, path, status, timestamp and return filtered df."""
    st.sidebar.subheader("🔍 Filters")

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


def paginate_dataframe(df, key_prefix, page_size=100):
    """Render df in pages of `page_size` rows, with paging controls below the grid."""
    total_rows = len(df)
    total_pages = max(1, (total_rows - 1) // page_size + 1)

    page_key = f"{key_prefix}_page"
    if page_key not in st.session_state:
        st.session_state[page_key] = 1

    # Clamp current page in case the row count shrank (e.g. filters changed)
    if st.session_state[page_key] > total_pages:
        st.session_state[page_key] = total_pages
    if st.session_state[page_key] < 1:
        st.session_state[page_key] = 1

    current_page = st.session_state[page_key]
    start = (current_page - 1) * page_size
    end = start + page_size

    st.dataframe(df.iloc[start:end], use_container_width=True)

    nav_col1, nav_col2, nav_col3, nav_col4, nav_col5 = st.columns([1, 1, 2, 1, 1])

    with nav_col1:
        if st.button("⏮ First", key=f"{key_prefix}_first", disabled=current_page <= 1):
            st.session_state[page_key] = 1
            st.rerun()
    with nav_col2:
        if st.button("◀ Prev", key=f"{key_prefix}_prev", disabled=current_page <= 1):
            st.session_state[page_key] = current_page - 1
            st.rerun()
    with nav_col3:
        st.markdown(
            f"<div style='text-align:center; padding-top:0.4rem;'>"
            f"Page {current_page} of {total_pages} &nbsp;|&nbsp; "
            f"Rows {start + 1}-{min(end, total_rows)} of {total_rows}</div>",
            unsafe_allow_html=True,
        )
    with nav_col4:
        if st.button("Next ▶", key=f"{key_prefix}_next", disabled=current_page >= total_pages):
            st.session_state[page_key] = current_page + 1
            st.rerun()
    with nav_col5:
        if st.button("Last ⏭", key=f"{key_prefix}_last", disabled=current_page >= total_pages):
            st.session_state[page_key] = total_pages
            st.rerun()


def show_login():
    st.title("🔐 Log File Analyzer Login")
    st.caption("Accounts are created by an Administrator. Contact your admin if you don't have one yet.")

    login_username = st.text_input("Username", key="login_username")
    login_password = st.text_input("Password", type="password", key="login_password")

    if st.button("Login", key="login_btn"):
        if not login_username or not login_password:
            st.error("Please enter both username and password.")
        else:
            try:
                success, role, message = authenticate_user(login_username, login_password)
            except Exception as e:
                logger.error(f"Login failed unexpectedly: {e}")
                st.error(f"Login failed due to an unexpected error: {e}")
                return

            if success:
                st.session_state.logged_in = True
                st.session_state.role = role
                st.session_state.username = login_username
                st.success(message)
                st.rerun()
            else:
                st.error(message)


def show_admin_panel():
    st.subheader("🛠️ Admin Panel")

    with st.expander("➕ Add a new user", expanded=False):
        new_username = st.text_input("Username", key="new_username")
        new_email = st.text_input("Email", key="new_email")
        new_phone = st.text_input("Phone Number", key="new_phone")
        new_password = st.text_input("Password", type="password", key="new_password")
        new_role = st.selectbox("Role", ["User", "Admin"], key="new_role")

        if st.button("Add User", key="add_user_btn"):
            if not all([new_username, new_email, new_phone, new_password]):
                st.error("Please fill in all fields.")
            elif len(new_password) < 6:
                st.error("Password should be at least 6 characters.")
            else:
                try:
                    success, message = create_user(
                        new_username, new_password, new_email, new_phone, new_role
                    )
                except Exception as e:
                    logger.error(f"User creation failed unexpectedly: {e}")
                    st.error(f"Could not create user due to an unexpected error: {e}")
                else:
                    if success:
                        st.success(message)
                    else:
                        st.error(message)

    with st.expander("👥 Registered Users", expanded=False):
        try:
            users = get_all_users()
        except Exception as e:
            logger.error(f"Could not fetch users: {e}")
            st.warning(f"Could not load users: {e}")
            users = []

        if users:
            st.dataframe(pd.DataFrame(users), use_container_width=True)
        else:
            st.write("No users found yet.")


def show_dashboard():
    st.sidebar.write(f"👤 Logged in as **{st.session_state.username}** ({st.session_state.role})")
    if st.sidebar.button("Logout"):
        st.session_state.logged_in = False
        st.session_state.role = None
        st.session_state.username = None
        st.rerun()

    st.title("📊 Log Analysis Dashboard")

    if st.session_state.role == "Admin":
        show_admin_panel()
        st.divider()

    uploaded_file = st.file_uploader(
        "Upload a log file — Apache, Nginx, syslog, JSON Lines, CSV, key=value, or IIS/W3C",
        type=["txt", "log", "csv", "json"],
    )

    if uploaded_file is not None:
        try:
            lines = uploaded_file.read().decode("utf-8", errors="ignore").splitlines()
        except Exception as e:
            logger.error(f"Could not read uploaded file: {e}")
            st.error(f"Could not read the uploaded file: {e}")
            return

        try:
            parsed_logs, total_lines, skipped_lines = get_parse_stats(lines)
        except Exception as e:
            logger.error(f"Parsing failed unexpectedly: {e}")
            st.error(f"An unexpected error occurred while parsing the file: {e}")
            return

        if not parsed_logs:
            st.error(
                "No valid log lines could be parsed. None of the configured log "
                "formats (see config.py) matched this file."
            )
        else:
            df = pd.DataFrame(parsed_logs)

            if skipped_lines:
                st.success(
                    f"Parsed {len(parsed_logs)} of {total_lines} lines "
                    f"({skipped_lines} line(s) skipped — unrecognized format)."
                )
            else:
                st.success(f"Parsed all {len(parsed_logs)} log entries.")

            # Show which formats were detected — useful proof this isn't
            # hardcoded to one specific log layout.
            if "pattern_used" in df.columns:
                detected = df["pattern_used"].value_counts()
                st.caption(
                    "Detected format(s): "
                    + ", ".join(f"{name} ({count})" for name, count in detected.items())
                )

            try:
                inserted = insert_logs(parsed_logs)
                st.info(f"Stored {inserted} entries in MongoDB.")
            except Exception as e:
                logger.warning(f"Could not store logs in MongoDB: {e}")
                st.warning(f"Could not connect to MongoDB: {e}")

            filtered_df = apply_filters(df, "upload")
            st.caption(f"Showing {len(filtered_df)} of {len(df)} entries after filters.")

            # ----- Anomaly detection (config-driven, see config.ANOMALY_RULES) -----
            try:
                anomalies = detect_anomalies(filtered_df)
            except Exception as e:
                logger.warning(f"Anomaly detection failed: {e}")
                anomalies = []

            if anomalies:
                with st.expander(f"⚠️ {len(anomalies)} anomaly/anomalies detected", expanded=True):
                    for finding in anomalies:
                        st.warning(finding)

            col1, col2, col3 = st.columns(3)
            col1.metric("Total Logs", len(filtered_df))
            col2.metric("Unique IPs", filtered_df["ip"].nunique())
            error_rate = (
                f"{(filtered_df['status'] >= 400).mean() * 100:.1f}%" if len(filtered_df) else "0.0%"
            )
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
                paginate_dataframe(filtered_df, "upload_grid")
    else:
        st.info("Upload a log file to begin analysis.")

    st.divider()
    if st.button("Show stored logs from MongoDB"):
        try:
            stored = get_all_logs()
        except Exception as e:
            logger.warning(f"Could not fetch stored logs: {e}")
            st.warning(f"Could not connect to MongoDB: {e}")
        else:
            if stored:
                stored_df = pd.DataFrame(stored)
                filtered_stored = apply_filters(stored_df, "stored")
                st.write(f"Showing {len(filtered_stored)} of {len(stored_df)} stored entries.")
                paginate_dataframe(filtered_stored, "stored_grid")
            else:
                st.write("No entries stored in MongoDB yet.")


# ----- Page routing -----
if not st.session_state.logged_in:
    show_login()
else:
    show_dashboard()
