"""
log_parser.py
-------------
Generic, multi-format log parser.

Two layers of detection, in order:

  LAYER 1 — Whole-file format detection (formats that need to be
  understood as a single structured document, not line-by-line):
    - IIS / W3C Extended Log Format (has a '#Fields:' header line)
    - JSON Lines (one JSON object per line)
    - CSV (header row + delimited columns)

  LAYER 2 — Per-line cascade (used for everything else, including
  standard Apache/Nginx/syslog logs and anything unrecognized by Layer 1):
    1. Try every regex in config.LOG_PATTERNS, in order.
    2. Try key=value extraction (e.g. ip=1.2.3.4 status=200 ...).
    3. Try heuristic extraction — pull out an IP, a timestamp, and/or a
       status code from the raw text using loose, general-purpose
       sub-patterns, even if the line doesn't match any known format.
    4. If literally nothing is recognizable, the raw line is still kept
       (never silently dropped) as an "unparsed_raw" record so no data
       disappears invisibly — it just won't have structured fields.

Every record — regardless of which stage produced it — is normalized to
the same standard column set (config.STANDARD_FIELDS) via normalize_record(),
so the dashboard, filters, and anomaly detector work identically no matter
what format the original log was in.

HARD LIMIT (by design, not a missing feature): this only works on
TEXT-based logs. A binary/compiled log format (e.g. a protobuf blob or a
raw packet capture) has no self-describing structure to extract without
an external schema — no parser, regex-based or otherwise, can recover
structure from data that doesn't expose any.
"""

import csv
import json
import logging
import re

from config import (
    LOG_PATTERNS,
    KEY_VALUE_PATTERN,
    KEY_VALUE_MIN_PAIRS,
    STANDARD_FIELDS,
    FIELD_ALIASES,
    SETTINGS,
    init_config,
)

logger = logging.getLogger(__name__)

init_config()


# ---------------------------------------------------------------------------
# Normalization — every record, from every stage, ends up in this shape.
# ---------------------------------------------------------------------------

def normalize_record(raw_dict, pattern_used):
    """
    Map an arbitrary dict of extracted fields onto config.STANDARD_FIELDS,
    using FIELD_ALIASES to recognize differently-named equivalents
    (e.g. 'remote_addr' -> 'ip'). Any extra fields that don't map to a
    standard one are preserved as-is. Missing standard fields get a safe,
    explicit default so downstream filtering/charting code never breaks
    on a None or a missing column.
    """
    lower_map = {str(k).lower(): v for k, v in raw_dict.items() if k is not None}
    normalized = {}

    for field in STANDARD_FIELDS:
        value = lower_map.get(field)
        if value is None:
            for alias in FIELD_ALIASES.get(field, []):
                if alias in lower_map:
                    value = lower_map[alias]
                    break
        normalized[field] = value

    # Safe, explicit defaults — never leave a None in a column the
    # dashboard does numeric comparisons or groupbys on.
    normalized["ip"] = normalized["ip"] if normalized["ip"] not in (None, "") else "unknown"
    normalized["timestamp"] = normalized["timestamp"] or ""
    normalized["method"] = normalized["method"] or "N/A"
    normalized["path"] = normalized["path"] or "N/A"
    normalized["protocol"] = normalized["protocol"] or "N/A"

    try:
        normalized["status"] = int(normalized["status"]) if normalized["status"] not in (None, "", "-") else 0
    except (ValueError, TypeError):
        normalized["status"] = 0

    try:
        normalized["size"] = int(normalized["size"]) if normalized["size"] not in (None, "", "-") else 0
    except (ValueError, TypeError):
        normalized["size"] = 0

    # Preserve any extra, format-specific fields (e.g. syslog's 'message',
    # or arbitrary CSV columns) instead of discarding them.
    consumed_keys = set(STANDARD_FIELDS)
    for alias_list in FIELD_ALIASES.values():
        consumed_keys.update(alias_list)
    for k, v in raw_dict.items():
        if k is not None and str(k).lower() not in consumed_keys and k not in normalized:
            normalized[k] = v

    normalized["pattern_used"] = pattern_used
    return normalized


# ---------------------------------------------------------------------------
# LAYER 2 helpers — per-line cascade
# ---------------------------------------------------------------------------

def _try_regex_patterns(line, only_pattern_name=None):
    """Try every regex in LOG_PATTERNS, or — if only_pattern_name is set —
    try ONLY that one named pattern (used when the user manually picks a
    format from the dropdown instead of relying on auto-detection)."""
    for pattern_name, pattern in LOG_PATTERNS:
        if only_pattern_name and pattern_name != only_pattern_name:
            continue
        try:
            match = pattern.match(line)
            if match:
                return match.groupdict(), pattern_name
        except Exception as e:
            logger.debug(f"Pattern '{pattern_name}' raised on line '{line[:80]}': {e}")
            continue
    return None, None


def _try_key_value(line):
    try:
        pairs = KEY_VALUE_PATTERN.findall(line)
        if len(pairs) >= KEY_VALUE_MIN_PAIRS:
            data = {k: v.strip('"') for k, v in pairs}
            return data, "key_value"
    except Exception as e:
        logger.debug(f"Key=value extraction failed on line '{line[:80]}': {e}")
    return None, None


def _try_json_line(line):
    """Handles a single JSON object line, even one mixed into an otherwise
    non-JSON file (whole-file JSON-lines detection only fires when MOST
    lines are JSON; this catches the occasional one-off JSON line too)."""
    stripped = line.strip()
    if not (stripped.startswith("{") and stripped.endswith("}")):
        return None, None
    try:
        obj = json.loads(stripped)
        if isinstance(obj, dict):
            return obj, "json"
    except (json.JSONDecodeError, ValueError) as e:
        logger.debug(f"Single-line JSON parse failed on '{line[:80]}': {e}")
    return None, None


_HEURISTIC_IP = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
_HEURISTIC_STATUS = re.compile(r'(?<![\d.])([1-5]\d{2})(?![\d.])')
_HEURISTIC_TIMESTAMP_PATTERNS = [
    re.compile(r'\[[^\]]+\]'),                                   # [bracketed timestamp]
    re.compile(r'\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}'),        # ISO 8601
    re.compile(r'\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}'),           # "Jun 22 09:15:02"
]


def _try_heuristic(line):
    """
    Absolute last resort before giving up on a line entirely. Pulls out
    whatever loosely recognizable pieces exist (an IP-looking token, a
    timestamp-looking substring, a plausible 3-digit status code) even
    when no known format matches. Returns None only if NONE of these
    are found at all.
    """
    found = {}
    try:
        ip_match = _HEURISTIC_IP.search(line)
        if ip_match:
            found["ip"] = ip_match.group(0)

        for ts_pattern in _HEURISTIC_TIMESTAMP_PATTERNS:
            ts_match = ts_pattern.search(line)
            if ts_match:
                found["timestamp"] = ts_match.group(0).strip("[]")
                break

        status_match = _HEURISTIC_STATUS.search(line)
        if status_match:
            found["status"] = status_match.group(1)

    except Exception as e:
        logger.debug(f"Heuristic extraction failed on line '{line[:80]}': {e}")
        return None, None

    if found:
        found["message"] = line
        return found, "heuristic_partial"
    return None, None


def parse_log_line(line, forced_format=None):
    """
    Run the full per-line cascade (regex patterns -> key=value -> heuristic)
    against a single line and return a normalized record, or a normalized
    'unparsed_raw' record if nothing at all was recognizable.

    If forced_format is given (e.g. "apache_combined", "syslog",
    "key_value"), ONLY that mechanism is tried instead of the cascade —
    used when the user manually picks a format instead of auto-detecting.

    Never raises.
    """
    try:
        line = line.strip()
    except Exception as e:
        logger.warning(f"Could not strip line ({type(line)}): {e}")
        return None

    if not line:
        return None

    if forced_format and forced_format != "auto":
        try:
            if forced_format == "key_value":
                raw, pattern_name = _try_key_value(line)
            elif forced_format == "json":
                raw, pattern_name = _try_json_line(line)
            else:
                # One of config.LOG_PATTERNS' names, e.g. apache_common,
                # apache_combined, nginx_default, syslog, generic_fallback
                raw, pattern_name = _try_regex_patterns(line, only_pattern_name=forced_format)
        except Exception as e:
            logger.debug(f"Forced-format parsing errored on line: {e}")
            raw, pattern_name = None, None

        if raw:
            return normalize_record(raw, pattern_name)
        return normalize_record({"message": line}, "unparsed_raw")

    for stage_fn in (_try_regex_patterns, _try_json_line, _try_key_value, _try_heuristic):
        try:
            raw, pattern_name = stage_fn(line)
            if raw:
                return normalize_record(raw, pattern_name)
        except Exception as e:
            logger.debug(f"Stage {stage_fn.__name__} errored on line: {e}")
            continue

    # Truly nothing recognizable — keep the raw line rather than losing it.
    return normalize_record({"message": line}, "unparsed_raw")


# ---------------------------------------------------------------------------
# LAYER 1 — whole-file format detection
# ---------------------------------------------------------------------------

def _looks_like_known_log_line(line):
    """Quick check: does the FIRST line already match a known regex format?
    If so, we trust the file is a normal line-oriented log and skip all the
    JSON/CSV/IIS sniffing entirely (avoids false positives on real Apache/
    Nginx files that happen to contain commas or brace characters)."""
    raw, name = _try_regex_patterns(line)
    return raw is not None


def _detect_iis_fields(lines):
    """Look for a '#Fields:' header line (IIS / W3C Extended Log Format)."""
    for line in lines[:200]:
        if line.strip().startswith("#Fields:"):
            field_line = line.strip()[len("#Fields:"):].strip()
            fields = field_line.split()
            if fields:
                return fields
    return None


def _parse_iis(lines, field_names):
    records = []
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        try:
            values = stripped.split()
            raw = dict(zip(field_names, values))
            records.append(normalize_record(raw, "iis_w3c"))
        except Exception as e:
            logger.debug(f"IIS line failed to parse, keeping raw: {e}")
            records.append(normalize_record({"message": stripped}, "unparsed_raw"))
    return records


def _looks_like_json_lines(sample_lines):
    if not sample_lines:
        return False
    successes = 0
    for line in sample_lines:
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            if isinstance(obj, dict):
                successes += 1
        except (json.JSONDecodeError, ValueError):
            continue
    non_empty = [l for l in sample_lines if l.strip()]
    if not non_empty:
        return False
    return (successes / len(non_empty)) >= SETTINGS["json_detection_success_ratio"]


def _parse_json_lines(lines):
    records = []
    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped)
            if isinstance(obj, dict):
                records.append(normalize_record(obj, "json"))
            else:
                records.append(normalize_record({"message": stripped}, "unparsed_raw"))
        except (json.JSONDecodeError, ValueError) as e:
            logger.debug(f"JSON line failed to decode, keeping raw: {e}")
            records.append(normalize_record({"message": stripped}, "unparsed_raw"))
    return records


def _looks_like_csv(sample_lines):
    """Conservative CSV detection: requires the csv module's own sniffer
    to both find a dialect AND confirm a header row, plus a reasonably
    consistent column count across the sample."""
    non_empty = [l for l in sample_lines if l.strip()]
    if len(non_empty) < 2:
        return None

    sample_text = "\n".join(non_empty)
    try:
        dialect = csv.Sniffer().sniff(sample_text)
        has_header = csv.Sniffer().has_header(sample_text)
    except csv.Error:
        return None

    if not has_header:
        return None

    try:
        reader = csv.reader(non_empty, dialect)
        rows = list(reader)
    except Exception:
        return None

    if len(rows) < 2:
        return None

    header_len = len(rows[0])
    if header_len < 2:
        return None

    consistent = sum(1 for r in rows[1:] if len(r) == header_len)
    ratio = consistent / len(rows[1:]) if len(rows[1:]) else 0
    if ratio >= SETTINGS["csv_column_consistency_ratio"]:
        return dialect
    return None


def _parse_csv(lines, dialect):
    records = []
    try:
        reader = csv.DictReader(lines, dialect=dialect)
        for row in reader:
            try:
                records.append(normalize_record(row, "csv"))
            except Exception as e:
                logger.debug(f"CSV row failed to normalize, keeping raw: {e}")
                records.append(normalize_record({"message": str(row)}, "unparsed_raw"))
    except Exception as e:
        logger.warning(f"CSV parsing failed entirely, falling back to raw lines: {e}")
        for line in lines:
            if line.strip():
                records.append(normalize_record({"message": line.strip()}, "unparsed_raw"))
    return records


# ---------------------------------------------------------------------------
# Top-level entry points
# ---------------------------------------------------------------------------

def parse_log_file(filepath_or_lines, forced_format=None):
    """
    Parse a log file (path) or an iterable of lines into a list of
    normalized dicts.

    If forced_format is None or "auto" (default): detects whole-file
    formats (IIS/W3C, JSON Lines, CSV) first, then falls back to a
    per-line cascade (regex -> key=value -> heuristic -> raw-preserved)
    for everything else.

    If forced_format is set (e.g. "apache_combined", "syslog", "json",
    "csv", "key_value", "iis_w3c") — the user picked a specific format
    from the dropdown — only that mechanism is used, auto-detection is
    skipped entirely.

    Nothing is ever silently discarded — lines that can't be structured
    are kept as 'unparsed_raw' records instead of being dropped.
    """
    try:
        if isinstance(filepath_or_lines, str):
            with open(filepath_or_lines, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()
        else:
            lines = [
                line.decode("utf-8", errors="ignore") if isinstance(line, bytes) else line
                for line in filepath_or_lines
            ]
    except (FileNotFoundError, PermissionError, OSError) as e:
        logger.error(f"Could not read log source: {e}")
        return []
    except Exception as e:
        logger.error(f"Unexpected error opening log source: {e}")
        return []

    non_empty_lines = [l for l in lines if l.strip()]
    if not non_empty_lines:
        return []

    # ----- User-forced format: skip auto-detection entirely -----
    if forced_format and forced_format != "auto":
        if forced_format == "iis_w3c":
            iis_fields = _detect_iis_fields(lines)
            if iis_fields:
                logger.info("Forced IIS/W3C parsing.")
                return _parse_iis(lines, iis_fields)
            logger.warning(
                "IIS/W3C format was forced, but no '#Fields:' header was "
                "found in this file — no records produced."
            )
            return []

        if forced_format == "json":
            logger.info("Forced JSON Lines parsing.")
            return _parse_json_lines(lines)

        if forced_format == "csv":
            logger.info("Forced CSV parsing.")
            sample = non_empty_lines[: SETTINGS["format_detection_sample_size"]]
            dialect = _looks_like_csv(sample) or csv.excel
            return _parse_csv(non_empty_lines, dialect)

        # Forced per-line mechanism: a LOG_PATTERNS name (apache_common,
        # apache_combined, nginx_default, syslog, generic_fallback) or
        # "key_value".
        records = []
        for line in lines:
            try:
                result = parse_log_line(line, forced_format=forced_format)
                if result:
                    records.append(result)
            except Exception as e:
                logger.warning(f"Unexpected error parsing a line, keeping it raw: {e}")
                try:
                    records.append(normalize_record({"message": str(line).strip()}, "unparsed_raw"))
                except Exception:
                    pass
        return records

    # ----- Auto-detect (existing behavior, unchanged) -----
    try:
        # Fast path: if the first real line already matches a known
        # web-log regex, trust it's a normal line-oriented log and skip
        # straight to the per-line cascade (avoids JSON/CSV false positives).
        if not _looks_like_known_log_line(non_empty_lines[0]):

            iis_fields = _detect_iis_fields(lines)
            if iis_fields:
                logger.info("Detected IIS/W3C Extended Log Format.")
                return _parse_iis(lines, iis_fields)

            sample_size = SETTINGS["format_detection_sample_size"]
            sample = non_empty_lines[:sample_size]

            if _looks_like_json_lines(sample):
                logger.info("Detected JSON Lines format.")
                return _parse_json_lines(lines)

            csv_dialect = _looks_like_csv(sample)
            if csv_dialect:
                logger.info("Detected CSV format.")
                return _parse_csv(non_empty_lines, csv_dialect)

    except Exception as e:
        logger.warning(f"Whole-file format detection failed, falling back to per-line cascade: {e}")

    # Default path: per-line cascade for every line.
    records = []
    for line in lines:
        try:
            result = parse_log_line(line)
            if result:
                records.append(result)
        except Exception as e:
            logger.warning(f"Unexpected error parsing a line, keeping it raw: {e}")
            try:
                records.append(normalize_record({"message": str(line).strip()}, "unparsed_raw"))
            except Exception:
                pass
    return records


def get_parse_stats(filepath_or_lines, forced_format=None):
    """
    Convenience helper for the UI.
    forced_format: None/"auto" for normal auto-detection, or a specific
    format value (e.g. "apache_combined", "syslog", "json", "csv",
    "key_value", "iis_w3c") to force one mechanism, skipping auto-detect.
    Returns: (parsed_list, total_lines, unrecognized_count)
    'unrecognized_count' = records that fell all the way through to
    'unparsed_raw' (i.e. no structure could be extracted at all).
    """
    try:
        if isinstance(filepath_or_lines, str):
            with open(filepath_or_lines, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()
        else:
            lines = list(filepath_or_lines)
    except Exception as e:
        logger.error(f"Could not read log source for stats: {e}")
        return [], 0, 0

    parsed = parse_log_file(lines, forced_format=forced_format)
    total = len([
        l for l in lines
        if (l.decode("utf-8", "ignore") if isinstance(l, bytes) else l).strip()
    ])
    unrecognized = sum(1 for r in parsed if r.get("pattern_used") == "unparsed_raw")
    return parsed, total, unrecognized


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)

    print("=== Multi-format generalization smoke test ===\n")

    test_cases = {
        "Apache common": '127.0.0.1 - - [10/Oct/2000:13:55:36 -0700] "GET /home HTTP/1.1" 200 1234',
        "Apache combined": (
            '203.0.113.5 - - [22/Jun/2026:09:15:02 +0530] "POST /api/login HTTP/1.1" 401 512 '
            '"https://example.com/" "Mozilla/5.0"'
        ),
        "Nginx-style": '10.0.0.7 - jdoe [22/Jun/2026:10:00:00 +0530] "GET /dashboard HTTP/2.0" 200 8891',
        "Syslog": 'Jun 22 09:15:02 myhost sshd[1234]: Failed password for invalid user admin',
        "Key=value": 'ip=192.168.1.5 method=GET path=/api/orders status=500 size=128',
        "JSON": '{"ip": "172.16.0.5", "status": 200, "path": "/health", "method": "GET"}',
        "Truly broken": 'asdkj 12931 !!! nothing recognizable here at all',
    }

    for label, line in test_cases.items():
        result = parse_log_line(line)
        print(f"[{result['pattern_used']:>16}] {label:<16} -> ip={result['ip']}, "
              f"status={result['status']}, path={result.get('path')}")
