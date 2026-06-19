import re

# Matches standard Apache/Nginx "common" log format, e.g.:
# 127.0.0.1 - - [10/Oct/2000:13:55:36 -0700] "GET /home HTTP/1.1" 200 1234
LOG_PATTERN = re.compile(
    r'(?P<ip>\S+) \S+ \S+ \[(?P<timestamp>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<path>\S+) (?P<protocol>[^"]+)" '
    r'(?P<status>\d{3}) (?P<size>\S+)'
)


def parse_log_line(line):
    """Parse a single log line into a dict. Returns None if it doesn't match."""
    match = LOG_PATTERN.match(line.strip())
    if not match:
        return None
    data = match.groupdict()
    data["status"] = int(data["status"])
    try:
        data["size"] = int(data["size"]) if data["size"] != "-" else 0
    except ValueError:
        data["size"] = 0
    return data


def parse_log_file(filepath_or_lines):
    """
    Parse a log file or a list of lines (e.g. from a Streamlit file upload).
    Skips lines that don't match the expected format.
    """
    if isinstance(filepath_or_lines, str):
        with open(filepath_or_lines, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
    else:
        lines = filepath_or_lines

    parsed = []
    for line in lines:
        if isinstance(line, bytes):
            line = line.decode("utf-8", errors="ignore")
        result = parse_log_line(line)
        if result:
            parsed.append(result)
    return parsed


if __name__ == "__main__":
    sample = '127.0.0.1 - - [10/Oct/2000:13:55:36 -0700] "GET /home HTTP/1.1" 200 1234'
    print(parse_log_line(sample))
