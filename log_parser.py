#!/usr/bin/env python3
"""Offline SSH, Nginx access and API JSONL log parser."""

import argparse
import ipaddress
import json
import os
import re
import sys
import uuid
from contextlib import nullcontext
from datetime import datetime, timezone

from secure_io import normalize_hostname, normalize_log_id, private_output, read_object, record_id

# English month names in syslog and Nginx are independent of the system locale.
MONTHS = {
    month: number
    for number, month in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)
}

SSH_LINE = re.compile(
    r"^(?P<timestamp>[A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\S+)"
    r"\s+(?:(?P<hostname>\S+)\s+)?sshd(?:-session|-auth)?(?:\[\d+\])?:\s*(?P<message>.*)$"
)
SSH_AUTH = re.compile(
    r"^(?P<result>Accepted|Failed) (?P<method>\S+) for "
    r"(?:invalid user )?(?P<username>\S+) from (?P<ip>\S+) port (?P<port>\d+)(?:\s|$)"
)
SSH_INVALID = re.compile(
    r"^Invalid user (?P<username>\S+) from (?P<ip>\S+)(?:\s|$)"
)

# Standard Nginx common/combined access-log prefix.
NGINX_LINE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+(?P<username>\S+)\s+'
    r'\[(?P<timestamp>[^\]]+)\]\s+'
    r'"(?P<request>(?:[^"\\]|\\.)*)"\s+'
    r'(?P<status>\d{3})\s+(?:\d+|-)(?:\s|$)'
)

def normalize_ip(value):
    """Validate IPv4/IPv6 without making any network requests."""
    if not isinstance(value, str):
        raise ValueError("IP address must be a string")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        raise ValueError("Invalid IP address") from None

def utc_timestamp(value):
    """Convert a timezone-aware datetime to ISO 8601 UTC."""
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("Timestamp has no timezone")
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")

def parse_iso_timestamp(value):
    if not isinstance(value, str):
        raise ValueError("Timestamp must be a string")
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    return utc_timestamp(datetime.fromisoformat(value))

def ssh_timestamp(value, year=None, offset=None):
    if re.match(r"^\d{4}-", value):
        return parse_iso_timestamp(value)

    # Classic auth.log does not include the year or timezone.
    if year is None or offset is None:
        raise ValueError("Legacy SSH timestamps require --ssh-year and --ssh-offset")
    month, day, clock = value.split()
    if month not in MONTHS:
        raise ValueError("Invalid syslog month")
    dt = datetime.strptime(f"{year} {MONTHS[month]} {day} {clock}", "%Y %m %d %H:%M:%S")
    return utc_timestamp(dt.replace(tzinfo=offset))

def nginx_timestamp(value):
    day, month, rest = value.split("/", 2)
    if month not in MONTHS:
        raise ValueError("Invalid Nginx month")
    dt = datetime.strptime(f"{day}/{MONTHS[month]}/{rest}", "%d/%m/%Y:%H:%M:%S %z")
    return utc_timestamp(dt)

def parse_ssh(line, year=None, offset=None):
    """Parse SSH authentication events. Ignore unrelated syslog messages."""
    match = SSH_LINE.match(line)
    if not match:
        if re.search(r"\bsshd(?:-session|-auth)?(?:\[\d+\])?:", line):
            raise ValueError("Unsupported SSH log prefix")
        return None

    message = match["message"]
    auth = SSH_AUTH.match(message)
    invalid = SSH_INVALID.match(message)

    if auth:
        event_type = ("ssh_auth_failure" if auth["result"] == "Failed" else "ssh_auth_success")
        port = int(auth["port"])
        if not 0 < port <= 65535:
            raise ValueError("Invalid SSH source port")
        return {
            "timestamp": ssh_timestamp(match["timestamp"], year, offset),
            "source": "ssh",
            "hostname": normalize_hostname(match["hostname"]),
            "event_type": event_type,
            "ip": normalize_ip(auth["ip"]),
            "username": auth["username"],
            "auth_method": auth["method"],
            "port": port,
        }

    # Invalid user is a separate event, not a second failed login.
    if invalid:
        return {
            "timestamp": ssh_timestamp(match["timestamp"], year, offset),
            "source": "ssh",
            "hostname": normalize_hostname(match["hostname"]),
            "event_type": "ssh_invalid_user",
            "ip": normalize_ip(invalid["ip"]),
            "username": invalid["username"],
        }

    if message.startswith(("Accepted ", "Failed ", "Invalid user ")):
        raise ValueError("Unsupported SSH authentication message")
    return None

def parse_nginx(line):
    """Parse standard common/combined Nginx access logs."""
    match = NGINX_LINE.match(line)
    if not match:
        raise ValueError("Unsupported Nginx access-log format")

    status = int(match["status"])
    if status != 0 and not 100 <= status <= 599:
        raise ValueError("Invalid Nginx status")

    request = match["request"].split()
    # Retain IP/status even if Nginx could not parse an HTTP request.
    method = request[0] if len(request) >= 2 else None
    path = request[1].split("?", 1)[0] if len(request) >= 2 else None

    return {
        "timestamp": nginx_timestamp(match["timestamp"]),
        "source": "nginx",
        "hostname": None,  # Standard combined logs do not identify their server.
        "event_type": "http_request",
        "ip": normalize_ip(match["ip"]),
        "username": None if match["username"] == "-" else match["username"],
        "method": method,
        "path": path,
        "status": status,
    }

def parse_api(line):
    """Parse API JSONL logs: timestamp, ip, method, path, status, optional username."""
    data = read_object(line)

    required = ("timestamp", "ip", "method", "path", "status")
    if any(key not in data for key in required):
        raise ValueError("Missing API log fields")

    method = data["method"]
    path = data["path"]
    status = data["status"]
    username = data.get("username")

    if not isinstance(method, str) or not method or any(c.isspace() for c in method):
        raise ValueError("Invalid API method")
    if not isinstance(path, str) or not path.startswith("/"):
        raise ValueError("API path must start with /")
    if type(status) is not int or not 100 <= status <= 599:
        raise ValueError("Invalid API HTTP status")
    if username is not None and not isinstance(username, str):
        raise ValueError("Invalid API username")

    return {
        "timestamp": parse_iso_timestamp(data["timestamp"]),
        "source": "api",
        "hostname": normalize_hostname(data.get("hostname")),
        "event_type": "http_request",
        "ip": normalize_ip(data["ip"]),
        "username": username,
        "method": method.upper(),
        "path": path.split("?", 1)[0],
        "status": status,
    }

def parse_line(source, line, ssh_year=None, ssh_offset=None):
    """Return a normalized event, None for ignored lines, or raise ValueError."""
    line = line.strip()
    if not line:
        return None
    if "\ufffd" in line:
        raise ValueError("Invalid text encoding")

    if source == "ssh":
        return parse_ssh(line, ssh_year, ssh_offset)
    if source == "nginx":
        return parse_nginx(line)
    if source == "api":
        return parse_api(line)
    raise ValueError("Unsupported log source")

def identify_event(event, log_id, line_number, hostname=None):
    """Attach stable provenance without storing the raw log or its query string."""
    reported = normalize_hostname(event.get("hostname"))
    supplied = normalize_hostname(hostname)
    if supplied is not None and reported is not None and supplied != reported:
        raise ValueError("Configured hostname conflicts with log hostname")
    if type(line_number) is not int or line_number < 1:
        raise ValueError("Invalid line number")
    log_id = normalize_log_id(log_id)
    if log_id is None:
        raise ValueError("Event identification requires a log ID")
    result = dict(event)
    result["hostname"] = reported or supplied
    result["log_id"] = log_id
    result["line_number"] = line_number
    result["event_id"] = record_id(result)
    return result

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", choices=("ssh", "nginx", "api"))
    parser.add_argument("file", help="Log file path, or - for stdin")
    parser.add_argument("--ssh-year", type=int, help="Year for legacy SSH logs")
    parser.add_argument("--ssh-offset", help="UTC offset for legacy SSH logs, e.g. +03:00")
    parser.add_argument("--host", help="Known source hostname for imported or hostless logs")
    parser.add_argument("--log-id", help="Stable ID of this input log/capture")
    parser.add_argument("--output", help="New output file in an existing private directory")
    args = parser.parse_args()

    offset = None
    if (args.ssh_year is None) != (args.ssh_offset is None):
        parser.error("--ssh-year and --ssh-offset must be provided together")
    if args.ssh_year is not None:
        if not 1 <= args.ssh_year <= 9999:
            parser.error("Invalid SSH year")
        try:
            offset = datetime.strptime(args.ssh_offset, "%z").tzinfo
        except ValueError:
            parser.error("Invalid offset; use +03:00 or +0000")

    try:
        hostname = normalize_hostname(args.host)
        explicit_log_id = normalize_log_id(args.log_id)
    except ValueError as error:
        parser.error(str(error))

    parsed = skipped = errors = 0
    try:
        stream = nullcontext(sys.stdin) if args.file == "-" else open(
            args.file, encoding="utf-8", errors="replace"
        )
        with stream as logs, private_output(args.output) as output:
            # The default file ID is stable for the same path/inode. For archived,
            # relocated or streamed input, supply a unique, stable capture ID.
            if explicit_log_id is not None:
                log_id = explicit_log_id
            elif args.file == "-":
                log_id = "stdin:" + uuid.uuid4().hex
            else:
                info = os.fstat(logs.fileno())
                log_id = f"file:{os.path.abspath(args.file)}:{info.st_dev}:{info.st_ino}"
            for number, line in enumerate(logs, 1):
                try:
                    event = parse_line(args.source, line, args.ssh_year, offset)
                    if event is not None:
                        event = identify_event(event, log_id, number, hostname)
                except (ValueError, OverflowError, RecursionError):
                    print(f"Line {number}: malformed or unsupported {args.source} record", file=sys.stderr)
                    errors += 1
                    continue

                if event is None:
                    skipped += 1
                    continue

                print(json.dumps(event, ensure_ascii=True), file=output)
                parsed += 1
    except (OSError, ValueError) as error:
        print(f"Log input/output error: {error}", file=sys.stderr)
        return 2

    print(f"Parsed={parsed} Skipped={skipped} Errors={errors}", file=sys.stderr)
    return 1 if errors else 0

if __name__ == "__main__":
    sys.exit(main())
