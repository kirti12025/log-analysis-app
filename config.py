"""
config.py
---------
Central configuration for the Log Analyzer.

This is the ONLY place log formats, anomaly thresholds, and dynamic
settings should live. parser.py and anomalies.py read from here instead
of hardcoding any of this — so adding support for a new log format, or
tuning an anomaly threshold, never requires touching the parsing logic.

Loaded once at application startup via init_config() (called from app.py).
"""

import re
import logging

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# 1. LOG PATTERNS
# ---------------------------------------------------------------------------
# Each entry is (name, compiled_regex_with_named_groups).
# parser.py tries these IN ORDER, top to bottom, for every single line,
# and uses the first one that matches. This is what makes the analyzer
# work on ANY log file, not just one specific dataset.
#
# To support a new log format in the future: add a new tuple here.
# Nothing in parser.py needs to change.

LOG_PATTERNS = [
    (
        "apache_common",
        # 127.0.0.1 - - [10/Oct/2000:13:55:36 -0700] "GET /home HTTP/1.1" 200 1234
        re.compile(
            r'(?P<ip>\S+) \S+ \S+ \[(?P<timestamp>[^\]]+)\] '
            r'"(?P<method>\S+) (?P<path>\S+) (?P<protocol>[^"]+)" '
            r'(?P<status>\d{3}) (?P<size>\S+)'
        ),
    ),
    (
        "apache_combined",
        # Same as common, plus referrer and user-agent in quotes at the end.
        # 203.0.113.5 - - [22/Jun/2026:09:15:02 +0530] "POST /api/login HTTP/1.1" 401 512 "https://ref/" "Mozilla/5.0"
        re.compile(
            r'(?P<ip>\S+) \S+ \S+ \[(?P<timestamp>[^\]]+)\] '
            r'"(?P<method>\S+) (?P<path>\S+) (?P<protocol>[^"]+)" '
            r'(?P<status>\d{3}) (?P<size>\S+) '
            r'"(?P<referrer>[^"]*)" "(?P<user_agent>[^"]*)"'
        ),
    ),
    (
        "nginx_default",
        # 10.0.0.7 - jdoe [22/Jun/2026:10:00:00 +0530] "GET /dashboard HTTP/2.0" 200 8891
        re.compile(
            r'(?P<ip>\S+) - (?P<user>\S+) \[(?P<timestamp>[^\]]+)\] '
            r'"(?P<method>\S+) (?P<path>\S+) (?P<protocol>[^"]+)" '
            r'(?P<status>\d{3}) (?P<size>\S+)'
        ),
    ),
    (
        "syslog",
        # Jun 22 09:15:02 myhost sshd[1234]: Failed password for invalid user admin
        re.compile(
            r'^(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+'
            r'(?P<ip>\S+)\s+(?P<process>\S+?)(\[(?P<pid>\d+)\])?:\s*(?P<message>.*)$'
        ),
    ),
    (
        "generic_fallback",
        # Loosest regex-based pattern. Used as a last resort for log formats
        # that roughly follow "ip ... [timestamp] ... 'method path' ... status size"
        # but don't exactly match any of the stricter patterns above.
        re.compile(
            r'(?P<ip>\S+).*?\[(?P<timestamp>[^\]]+)\].*?'
            r'"(?P<method>\S+) (?P<path>\S+)(?: (?P<protocol>[^"]*))?".*?'
            r'(?P<status>\d{3})\s+(?P<size>\S+)'
        ),
    ),
]

# ---------------------------------------------------------------------------
# 1b. KEY=VALUE LOG SUPPORT
# ---------------------------------------------------------------------------
# Some applications log lines like: ip=1.2.3.4 status=200 path=/home method=GET
# This isn't a single fixed-shape regex (the pairs can appear in any order /
# any combination), so it's handled by its own extraction function in
# parser.py rather than being one entry in LOG_PATTERNS.
KEY_VALUE_PATTERN = re.compile(r'(\w+)=("(?:[^"\\]|\\.)*"|\S+)')
KEY_VALUE_MIN_PAIRS = 2  # need at least this many key=value pairs to trust the match

# ---------------------------------------------------------------------------
# 1c. FIELD NAME ALIASES
# ---------------------------------------------------------------------------
# Different log formats name the same concept differently
# (e.g. "client_ip" vs "remote_addr" vs "ip"). This maps any of those
# names onto one standard internal field name, so JSON, CSV, and IIS/W3C
# logs all end up with the same column names the dashboard already knows
# how to filter and chart on.
STANDARD_FIELDS = ["ip", "timestamp", "method", "path", "protocol", "status", "size"]

FIELD_ALIASES = {
    "ip": ["ip", "client_ip", "remote_addr", "src_ip", "c-ip", "clientip", "host", "hostname"],
    "timestamp": ["timestamp", "time", "datetime", "date", "ts", "@timestamp", "date_time", "time_local", "date_local"],
    "method": ["method", "http_method", "verb", "cs-method", "request_method"],
    "path": ["path", "url", "uri", "request", "cs-uri-stem", "endpoint", "request_uri"],
    "protocol": ["protocol", "http_version", "proto", "cs-version"],
    "status": ["status", "status_code", "response_code", "sc-status", "code", "statuscode", "http_status"],
    "size": ["size", "bytes", "response_size", "sc-bytes", "content_length", "bytes_sent", "body_bytes_sent"],
}

# ---------------------------------------------------------------------------
# 2. ANOMALY RULES
# ---------------------------------------------------------------------------
# Thresholds used by anomalies.py to flag unusual activity in a parsed
# log file. Tune these without touching any detection logic.

ANOMALY_RULES = {
    # Flag if more than this fraction of requests are 4xx/5xx
    "error_rate_threshold": 0.20,

    # Flag any single IP making more requests than this
    "high_traffic_ip_threshold": 100,

    # Flag any single IP with more failed (4xx/5xx) requests than this
    "repeated_failure_threshold": 5,

    # Status codes that are always worth calling out if present
    "suspicious_status_codes": [401, 403, 404, 500, 502, 503],

    # Flag individual responses larger than this (in bytes)
    "large_response_size_bytes": 5_000_000,
}

# ---------------------------------------------------------------------------
# 3. DYNAMIC SETTINGS
# ---------------------------------------------------------------------------
# General runtime settings that previously would have been hardcoded
# inline in app.py / db.py / parser.py.

SETTINGS = {
    "mongo_db_name": "log_analysis",
    "mongo_collection_name": "logs",
    "max_lines_per_batch": 5000,
    # How many unparsed/skipped lines to keep as samples for on-screen debugging
    "unparsed_line_log_limit": 20,
    # How many leading lines to sample when guessing whether a file is
    # JSON-lines or CSV before committing to a whole-file parsing strategy
    "format_detection_sample_size": 8,
    # Fraction of sampled lines that must successfully parse as JSON for the
    # whole file to be treated as JSON-lines
    "json_detection_success_ratio": 0.6,
    # Fraction of sampled CSV rows that must match the header's column count
    # for the whole file to be trusted as CSV
    "csv_column_consistency_ratio": 0.8,
}

_initialized = False


def init_config():
    """
    Called once at application startup (see app.py).
    Validates that all configured patterns are well-formed compiled regexes
    before the app starts accepting uploads, so a bad config fails fast and
    loudly instead of crashing mid-upload on some unlucky log line.
    """
    global _initialized
    if _initialized:
        return

    try:
        for name, pattern in LOG_PATTERNS:
            if not hasattr(pattern, "match"):
                raise ValueError(f"Pattern '{name}' is not a compiled regex.")
        if not LOG_PATTERNS:
            raise ValueError("LOG_PATTERNS is empty — no formats configured.")
    except Exception as e:
        logger.error(f"Config initialization failed: {e}")
        raise

    _initialized = True
    logger.info(f"Config initialized with {len(LOG_PATTERNS)} log pattern(s).")
