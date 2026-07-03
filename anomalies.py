"""
anomalies.py
------------
Lightweight anomaly detection over parsed log data.

All thresholds come from config.ANOMALY_RULES — nothing here is
hardcoded. To tune sensitivity (e.g. what counts as "high traffic"),
edit config.py only; this file never needs to change.
"""

import logging

from config import ANOMALY_RULES

logger = logging.getLogger(__name__)


def detect_anomalies(df):
    """
    Given a parsed-logs DataFrame, return a list of human-readable
    anomaly messages based on config.ANOMALY_RULES.

    Designed to be safe to call on ANY parsed log file — missing
    columns or empty data simply produce fewer (or zero) findings,
    they never raise.
    """
    findings = []

    try:
        if df is None or len(df) == 0:
            return findings

        # 1. Overall error rate
        if "status" in df.columns:
            try:
                error_rate = (df["status"] >= 400).mean()
                if error_rate > ANOMALY_RULES["error_rate_threshold"]:
                    findings.append(
                        f"High error rate: {error_rate * 100:.1f}% of requests returned "
                        f"4xx/5xx (threshold: "
                        f"{ANOMALY_RULES['error_rate_threshold'] * 100:.0f}%)."
                    )
            except Exception as e:
                logger.debug(f"Error-rate check skipped: {e}")

        # 2. High-traffic single IPs
        if "ip" in df.columns:
            try:
                ip_counts = df["ip"].value_counts()
                noisy_ips = ip_counts[ip_counts > ANOMALY_RULES["high_traffic_ip_threshold"]]
                for ip, count in noisy_ips.items():
                    findings.append(
                        f"IP {ip} made {count} requests "
                        f"(threshold: {ANOMALY_RULES['high_traffic_ip_threshold']})."
                    )
            except Exception as e:
                logger.debug(f"High-traffic IP check skipped: {e}")

        # 3. Repeated failures per IP
        if "ip" in df.columns and "status" in df.columns:
            try:
                failed = df[df["status"] >= 400]
                fail_counts = failed["ip"].value_counts()
                repeat_offenders = fail_counts[
                    fail_counts > ANOMALY_RULES["repeated_failure_threshold"]
                ]
                for ip, count in repeat_offenders.items():
                    findings.append(
                        f"IP {ip} had {count} failed requests "
                        f"(threshold: {ANOMALY_RULES['repeated_failure_threshold']})."
                    )
            except Exception as e:
                logger.debug(f"Repeated-failure check skipped: {e}")

        # 4. Suspicious status codes present at all
        if "status" in df.columns:
            try:
                present = set(int(x) for x in df["status"].unique())
                hits = present.intersection(set(ANOMALY_RULES["suspicious_status_codes"]))
                if hits:
                    findings.append(
                        f"Suspicious status code(s) present in this log: {sorted(hits)}."
                    )
            except Exception as e:
                logger.debug(f"Suspicious-status-code check skipped: {e}")

        # 5. Unusually large responses
        if "size" in df.columns:
            try:
                big = df[df["size"] > ANOMALY_RULES["large_response_size_bytes"]]
                if len(big) > 0:
                    findings.append(
                        f"{len(big)} response(s) exceeded "
                        f"{ANOMALY_RULES['large_response_size_bytes']:,} bytes."
                    )
            except Exception as e:
                logger.debug(f"Large-response check skipped: {e}")

    except Exception as e:
        # Top-level safety net: anomaly detection must never break the dashboard.
        logger.warning(f"Anomaly detection skipped entirely due to error: {e}")

    return findings
