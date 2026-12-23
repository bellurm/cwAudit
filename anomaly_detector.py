#!/usr/bin/env python3
"""Offline, rule-based anomaly detection over log_parser.py JSONL events."""

import argparse
import ipaddress
import json
import sys
from collections import Counter, defaultdict, deque
from contextlib import nullcontext
from datetime import datetime, timedelta, timezone
from urllib.parse import unquote, urlsplit

from secure_io import normalize_hostname, normalize_log_id, private_output, read_object, record_id, trusted_policy

# Demo thresholds, NOT a universal production baseline.
# IP/account/path counters are independent; all timestamps are UTC.
DEFAULT_POLICY = {
    "window_seconds": 60,                       # Fast attacks and immediate-alert cooldown
    "ssh_failure_threshold": 3,                 # Failed authentication attempts from one IP
    "ssh_distinct_users_threshold": 5,          # Multiple target accounts from one IP (spray-like)
    "ssh_distinct_ips_threshold": 5,            # Different source IPs failing the same account
    "ssh_account_failure_threshold": 5,         # All failed attempts against one account, even across IPs
    "ssh_failure_before_success_threshold": 3,  # Same IP/account failures before a success
    "http_denial_threshold": 5,                 # Repeated 401/403 responses from one IP
    "http_account_denial_threshold": 5,         # 401/403 for one logged username across IPs
    "http_request_threshold": 100,              # Total HTTP requests per client, not proof of DoS
    "http_distinct_paths_threshold": 5,         # Distinct 403/404 paths per IP (probable probing)
    "http_server_error_threshold": 10,          # 5xx responses per service, operational anomaly
    # Independent slower windows cover low-and-slow behavior, not just bursts.
    # Each window activates only the thresholds explicitly listed here.
    "additional_windows": [
        {
            "window_seconds": 1800,  # 30 minutes
            "thresholds": {
                "ssh_failure_threshold": 5,
                "ssh_distinct_users_threshold": 5,
                "ssh_distinct_ips_threshold": 5,
                "ssh_account_failure_threshold": 5,
                "ssh_failure_before_success_threshold": 3,
                "http_denial_threshold": 5,
                "http_account_denial_threshold": 5,
                "http_request_threshold": 1500,
                "http_distinct_paths_threshold": 5,
                "http_server_error_threshold": 30,
            },
        },
        {
            "window_seconds": 86400,  # 24 hours
            "thresholds": {
                "ssh_failure_threshold": 10,
                "ssh_distinct_users_threshold": 10,
                "ssh_distinct_ips_threshold": 10,
                "ssh_account_failure_threshold": 10,
                "ssh_failure_before_success_threshold": 5,
                "http_denial_threshold": 10,
                "http_account_denial_threshold": 10,
                "http_request_threshold": 30000,
                "http_distinct_paths_threshold": 10,
                "http_server_error_threshold": 100,
            },
        },
    ],
    # These are log-review policies, not firewall enforcement or identity proof.
    "allowed_networks": {},  # Per-service approved IP/CIDRs; unset = not assessed
    "blocked_networks": {},  # Per-service explicitly disallowed IP/CIDRs
    "watched_ssh_users": ["root"],  # Successful privileged-account logins
    "sensitive_paths": ["/.env", "/.git", "/.ssh", "/etc/passwd", "/etc/shadow"],
    "watched_http_methods": ["TRACE", "CONNECT"],  # Watch only; can be legitimate
}
# All sliding-window rules have configurable positive integer thresholds.
THRESHOLD_KEYS = {
    key for key, value in DEFAULT_POLICY.items()
    if type(value) is int and key != "window_seconds"
}
SOURCES = ("ssh", "nginx", "api")

def load_policy(overrides=None):
    """Validate optional JSON settings and compile local IP policies."""
    if overrides is None:
        overrides = {}
    if not isinstance(overrides, dict):
        raise ValueError("Policy must be a JSON object")
    if any(key not in DEFAULT_POLICY for key in overrides):
        raise ValueError("Unknown policy setting")

    policy = {**DEFAULT_POLICY, **overrides}
    for key, default in DEFAULT_POLICY.items():
        value = policy[key]
        if key == "additional_windows":
            if not isinstance(value, list):
                raise ValueError("additional_windows must be a list")
            profiles = []
            for profile in value:
                if not isinstance(profile, dict) or set(profile) != {"window_seconds", "thresholds"}:
                    raise ValueError("Each window requires window_seconds and thresholds")
                seconds = profile["window_seconds"]
                thresholds = profile["thresholds"]
                if type(seconds) is not int or not 1 <= seconds <= 604800:
                    raise ValueError("Window duration must be between 1 and 604800 seconds")
                if not isinstance(thresholds, dict) or not thresholds:
                    raise ValueError("Additional window thresholds must be a nonempty object")
                for setting, limit in thresholds.items():
                    if setting not in THRESHOLD_KEYS or type(limit) is not int or limit < 1:
                        raise ValueError(f"Invalid additional-window threshold: {setting}")
                profiles.append({"window_seconds": seconds, "thresholds": dict(thresholds)})
            policy[key] = profiles
        elif type(default) is int:
            if type(value) is not int or value < 1:
                raise ValueError(f"{key} must be a positive integer")
        elif isinstance(default, list):
            if not isinstance(value, list) or any(
                not isinstance(item, str) or not item for item in value
            ):
                raise ValueError(f"{key} must be a list of nonempty strings")
        elif isinstance(default, dict):
            if not isinstance(value, dict):
                raise ValueError(f"{key} must be an object keyed by log source")
            networks = {}
            for source, entries in value.items():
                if source not in SOURCES or not isinstance(entries, list):
                    raise ValueError(f"Invalid source or network list in {key}")
                if any(not isinstance(entry, str) for entry in entries):
                    raise ValueError(f"Invalid IP/CIDR in {key}")
                networks[source] = [
                    ipaddress.ip_network(entry, strict=True) for entry in entries
                ]
            policy[key] = networks

    if policy["window_seconds"] > 604800:
        raise ValueError("window_seconds must not exceed seven days")
    durations = [policy["window_seconds"]] + [
        profile["window_seconds"] for profile in policy["additional_windows"]
    ]
    if len(durations) != len(set(durations)):
        raise ValueError("Window durations must be distinct")
    if any(not path.startswith("/") for path in policy["sensitive_paths"]):
        raise ValueError("Sensitive paths must start with /")
    return policy

def normalize_event(event):
    """Check the parser's event contract and return a UTC time and event copy."""
    if not isinstance(event, dict):
        raise ValueError("Event must be an object")
    timestamp = event.get("timestamp")
    ip = event.get("ip")
    source = event.get("source")
    kind = event.get("event_type")
    if not isinstance(timestamp, str) or not isinstance(ip, str):
        raise ValueError("Missing timestamp or IP")
    now = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("Timestamp must have a timezone")
    now = now.astimezone(timezone.utc)
    address = ipaddress.ip_address(ip)
    # Treat IPv4-mapped IPv6 addresses as the same client for rate correlation.
    client = getattr(address, "ipv4_mapped", None) or address

    username = event.get("username")
    if username is not None and not isinstance(username, str):
        raise ValueError("Invalid username")
    if source == "ssh":
        if kind not in ("ssh_auth_success", "ssh_auth_failure", "ssh_invalid_user"):
            raise ValueError("Unsupported SSH event")
        if not username:
            raise ValueError("SSH event requires username")
    elif source in ("nginx", "api"):
        if kind != "http_request":
            raise ValueError("Unsupported HTTP event")
        status = event.get("status")
        if type(status) is not int or not (
            100 <= status <= 599 or (source == "nginx" and status == 0)
        ):
            raise ValueError("Invalid HTTP status")
        for field in ("method", "path"):
            value = event.get(field)
            if value is not None and not isinstance(value, str):
                raise ValueError(f"Invalid HTTP {field}")
    else:
        raise ValueError("Unsupported event source")

    line = event.get("line_number")
    if line is not None and (type(line) is not int or line < 1):
        raise ValueError("Invalid line number")

    hostname = normalize_hostname(event.get("hostname"))
    log_id = normalize_log_id(event.get("log_id"))
    event_id = event.get("event_id")
    if event_id is not None:
        # The ID is a reproducible record fingerprint, not an authenticated
        # signature. This detects an inconsistent ID, not an intentional rewrite
        # by someone capable of recomputing hashes.
        if (not isinstance(event_id, str) or log_id is None or line is None
                or event_id != record_id(event)):
            raise ValueError("Invalid event ID or provenance")

    normalized = dict(event)
    normalized["hostname"] = hostname
    normalized["log_id"] = log_id
    normalized["event_id"] = event_id
    normalized["timestamp"] = now.isoformat().replace("+00:00", "Z")
    normalized["ip"] = str(client)
    normalized["username"] = username
    return now, normalized, address

class SlidingWindow:
    """Maintain counts (and distinct counts) inside a rolling time window."""
    def __init__(self, seconds):
        self.duration = timedelta(seconds=seconds)
        self.queues = defaultdict(deque)
        self.values = defaultdict(Counter)

    def prune(self, key, now):
        queue = self.queues[key]
        counts = self.values[key]
        while queue and now - queue[0][0] > self.duration:
            _, old = queue.popleft()
            counts[old] -= 1
            if counts[old] == 0:
                del counts[old]

    def add(self, key, now, value=None, distinct=False):
        self.prune(key, now)
        self.queues[key].append((now, value))
        self.values[key][value] += 1
        return len(self.values[key]) if distinct else len(self.queues[key])

    def count(self, key, now, distinct=False):
        self.prune(key, now)
        return len(self.values[key]) if distinct else len(self.queues[key])

    def clear(self, key):
        self.queues.pop(key, None)
        self.values.pop(key, None)

def network_policy_reason(policy, source, address):
    """Blocklist takes priority; no configured allowlist means no IP restriction."""
    addresses = [address]
    mapped = getattr(address, "ipv4_mapped", None)
    if mapped is not None:
        addresses.append(mapped)

    def matches(networks):
        return any(candidate in network for candidate in addresses for network in networks)

    if matches(policy["blocked_networks"].get(source, [])):
        return "blocked_network"
    if source in policy["allowed_networks"] and not matches(policy["allowed_networks"][source]):
        return "outside_allowed_networks"
    return None

def inspect_path(path):
    """Decode up to two layers for heuristics; application routing may differ."""
    if not path:
        return ""
    if path.lower().startswith(("http://", "https://")):
        try:
            path = urlsplit(path).path
        except ValueError:
            return ""
    # Do not remove dot segments: their presence is useful evidence.
    for _ in range(2):
        decoded = unquote(path)
        if decoded == path:
            break
        path = decoded
    # Preserve case for distinct-path counting on case-sensitive servers.
    return path.replace("\\", "/")

def event_scope(event):
    """Keep evidence from separate servers apart; do not invent a host."""
    hostname = event.get("hostname")
    # If the hostname is unknown, restrict correlation to the named input.
    # Legacy events with neither field retain the single-input behavior.
    return (hostname, None) if hostname is not None else (None, event.get("log_id"))

def detect_anomalies(events, policy_overrides=None):
    """Return JSON-serializable alerts, sorted by event time."""
    policy = load_policy(policy_overrides)
    # Offline batch sorting also handles logs merged in different file order.
    # Deduplicate only identical verified event IDs, never merely similar
    # timestamps/IPs or repeated identical text from different line positions.
    ordered = []
    seen_ids = set()
    for event in events:
        record = normalize_event(event)
        event_id = record[1]["event_id"]
        if event_id is not None:
            if event_id in seen_ids:
                continue
            seen_ids.add(event_id)
        ordered.append(record)
    ordered.sort(key=lambda record: record[0])
    # Every duration gets its own counters; a short-window expiry must not
    # erase evidence needed by a long-window rule.
    profiles = [
        {
            "window_seconds": policy["window_seconds"],
            "thresholds": {key: policy[key] for key in THRESHOLD_KEYS},
        },
        *policy["additional_windows"],
    ]
    windows = [
        (profile["window_seconds"], profile["thresholds"],
         SlidingWindow(profile["window_seconds"]))
        for profile in sorted(profiles, key=lambda item: item["window_seconds"])
    ]
    alerts = []
    last_alert = {}
    watched_methods = {method.upper() for method in policy["watched_http_methods"]}
    sensitive_prefixes = [path.lower().rstrip("/") or "/" for path in policy["sensitive_paths"]]

    def ready(rule, group, now, seconds, scope):
        # Independent cooldowns per rule, group and window. A fast-window
        # alert cannot suppress a later low-and-slow finding.
        key = (scope, rule, *group, seconds)
        if key in last_alert and now - last_alert[key] < timedelta(seconds=seconds):
            return False
        last_alert[key] = now
        return True

    def emit_alert(rule, group, event, severity, **evidence):
        finding = {
            "timestamp": event["timestamp"],
            "source": event["source"],
            "hostname": event.get("hostname"),
            "log_id": event.get("log_id"),
            "trigger_event_id": event.get("event_id"),
            "event_type": "anomaly",
            "rule": rule,
            "severity": severity,
            "ip": event["ip"],  # IP of the triggering event, not proof of identity
            "username": event.get("username"),
            "group": list(group),
            "trigger_line": event.get("line_number"),
            "trigger_event": {
                key: event[key] for key in ("event_type", "method", "path", "status", "auth_method")
                if key in event
            },
            "evidence": evidence,
        }
        # Stable finding ID if the trigger has verified provenance. Legacy
        # records without provenance are explicitly not given a fake stable ID.
        finding["event_id"] = record_id(finding) if event.get("event_id") else None
        alerts.append(finding)

    def alert(rule, group, now, event, severity, *, suppress_repeat=True, **evidence):
        # Rate-limit repeated indicators, not separately recorded successful logins.
        # Verified duplicate event IDs have already been excluded.
        if not suppress_repeat or ready(rule, group, now, policy["window_seconds"], event_scope(event)):
            emit_alert(rule, group, event, severity, **evidence)

    def window_alert(rule, group, now, event, severity, matches, *, suppress_repeat=True, **evidence):
        eligible = [
            match for match in matches
            if not suppress_repeat
            or ready(rule, group, now, match["window_seconds"], event_scope(event))
        ]
        if eligible:
            emit_alert(rule, group, event, severity, **eligible[0],
                       matched_windows=eligible, **evidence)

    def threshold(rule, group, now, event, setting, severity, value=None,
                  distinct=False):
        matches = []
        for seconds, limits, window in windows:
            if setting not in limits:
                continue
            count = window.add((event_scope(event), rule, *group), now, value, distinct)
            if count >= limits[setting]:
                matches.append({
                    "count": count,
                    "threshold": limits[setting],
                    "window_seconds": seconds,
                    "distinct": distinct,
                })
        window_alert(rule, group, now, event, severity, matches)

    for now, event, address in ordered:
        source = event["source"]
        ip = event["ip"]
        username = event["username"]
        kind = event["event_type"]

        # Log IP policy is only a comparison against configured CIDRs.
        # It cannot authenticate a device or detect DHCP/ARP/IP-spoofing
        # without trusted network-layer telemetry; never block from this rule.
        reason = network_policy_reason(policy, source, address)
        if reason:
            success = kind == "ssh_auth_success" or (kind == "http_request" and 200 <= event["status"] < 300)
            outcome = "success_recorded" if success else "attempt_or_other"
            alert("ip_policy_violation", (source, ip, reason, outcome),
                now, event, "high" if success and source == "ssh" else "medium",
                suppress_repeat=kind != "ssh_auth_success",
                reason=reason, outcome=outcome, status=event.get("status"),
                access_event=kind)

        if source == "ssh":
            scope = event_scope(event)
            account_key = (scope, "ssh_account_failures", ip, username)
            distributed_key = (scope, "ssh_account_distinct_ips_before_success", username)
            # Total failures against the user, regardless of changing IP.
            account_total_key = (scope, "ssh_total_failures_before_success", username)
            if kind == "ssh_auth_failure":
                # Per-IP brute force, distinct usernames (spray-like), and
                # distinct IPs targeting one account are independent signals.
                threshold("ssh_brute_force_suspected", (ip,), now, event,
                          "ssh_failure_threshold", "medium")
                threshold("ssh_multi_account_failures", (ip,), now, event,
                          "ssh_distinct_users_threshold", "medium",
                          value=username, distinct=True)
                threshold("ssh_distributed_failures", (username,), now, event,
                          "ssh_distinct_ips_threshold", "medium",
                          value=ip, distinct=True)
                # Catch repeated targeting even if an attacker uses only a
                # small pool of addresses and never reaches the distinct-IP threshold.
                threshold("ssh_account_targeted", (username,), now, event,
                          "ssh_account_failure_threshold", "medium")
                for _, limits, window in windows:
                    if "ssh_failure_before_success_threshold" in limits:
                        window.add(account_key, now)
                        window.add(account_total_key, now)
                    if "ssh_distinct_ips_threshold" in limits:
                        window.add(distributed_key, now, ip, distinct=True)

            elif kind == "ssh_invalid_user":
                # Separate OpenSSH message: do not double-count a failed login.
                alert("ssh_invalid_user", (ip, username), now, event, "low")

            elif kind == "ssh_auth_success":
                # Correlate a successful login with earlier failures, including
                # failures from other IPs. These are warning signals, not proof
                # that the person behind the connection is an attacker.
                same_ip_matches = []
                distributed_matches = []
                account_matches = []
                for seconds, limits, window in windows:
                    if "ssh_failure_before_success_threshold" in limits:
                        failures = window.count(account_key, now)
                        limit = limits["ssh_failure_before_success_threshold"]
                        if failures >= limit:
                            same_ip_matches.append({
                                "count": failures, "threshold": limit,
                                "window_seconds": seconds, "distinct": False,
                            })
                        # Account-wide count closes the gap where a small
                        # rotating pool of IPs avoids the distinct-IP threshold.
                        total = window.count(account_total_key, now)
                        if total >= limit:
                            account_matches.append({
                                "count": total, "threshold": limit,
                                "window_seconds": seconds, "distinct": False,
                            })
                        window.clear(account_key)
                        window.clear(account_total_key)
                    if "ssh_distinct_ips_threshold" in limits:
                        distinct_ips = window.count(distributed_key, now, distinct=True)
                        limit = max(2, limits["ssh_distinct_ips_threshold"])
                        if distinct_ips >= limit:
                            distributed_matches.append({
                                "count": distinct_ips, "threshold": limit,
                                "window_seconds": seconds, "distinct": True,
                            })
                        window.clear(distributed_key)

                if same_ip_matches:
                    window_alert("ssh_success_after_failures", (ip, username),
                                now, event, "high", same_ip_matches,
                                suppress_repeat=False,
                                previous_failures=max(m["count"] for m in same_ip_matches))
                if distributed_matches:
                    window_alert("ssh_success_after_distributed_failures", (username,),
                                now, event, "high", distributed_matches,
                                suppress_repeat=False)

                if account_matches and not same_ip_matches and not distributed_matches:
                    window_alert("ssh_success_after_account_failures", (username,),
                                now, event, "medium", account_matches,
                                suppress_repeat=False,
                                previous_failures=max(m["count"] for m in account_matches))
                if username in policy["watched_ssh_users"]:
                    # A privileged login is noteworthy, not automatically unauthorized.
                    alert("ssh_watched_account_login", (ip, username), now, event, "low", suppress_repeat=False)
            continue

        # Keep Nginx and API counters separate: the same request may be
        # recorded by both a reverse proxy and the application.
        group = (source, ip)
        status = event["status"]

        # A successful HTTP response must not share a cooldown with a denial.
        # A 2xx response is an observation, not proof of sensitive-data exposure.
        response_group = "2xx" if 200 <= status < 300 else "other"

        path = event.get("path")
        checked_path = inspect_path(path)

        # Sustained request volume, repeated authentication/authorization
        # denials, and distinct denied/missing paths are separate indicators.
        threshold("http_request_burst", group, now, event,
                  "http_request_threshold", "medium")
        if status in (401, 403):
            threshold("http_access_denial_burst", group, now, event,
                      "http_denial_threshold", "medium")
            # Only correlate identities actually present in the input log.
            # Do not infer the account from an IP or request path.
            if username and username != "-":
                threshold("http_account_denial_burst", (source, username),
                          now, event, "http_account_denial_threshold", "medium")
        if status in (403, 404) and checked_path:
            threshold("http_path_probing_suspected", group, now, event,
                      "http_distinct_paths_threshold", "medium",
                      value=checked_path, distinct=True)
        # 5xx volume can indicate service failure; it does not attribute an attack.
        if 500 <= status <= 599:
            threshold("http_server_error_burst", (source,), now, event,
                      "http_server_error_threshold", "low")

        # Path inspection is limited to the recorded URL path, not query
        # parameters, HTTP bodies, filesystem access, or successful disclosure.
        if ".." in checked_path.split("/"):
            alert("http_path_traversal_indicator",
            (*group, response_group), now, event, "medium",
            path=path, status=status)

        # Case-insensitive sensitive-path heuristic (without changing the
        # distinct-path counters above). A request alone is not disclosure.
        sensitive_path = checked_path.lower()
        for prefix in sensitive_prefixes:
            if (sensitive_path == prefix
                or (prefix == "/" and sensitive_path.startswith("/"))
                or sensitive_path.startswith(prefix + "/")
                or (prefix.endswith("/.env") and sensitive_path.startswith(prefix + "."))):
                alert("http_sensitive_path_request",
                    (*group, prefix, response_group),
                    now, event, "medium", path=path, status=status)
                break

        # Configured method watchlist is observational, not an HTTP block policy.
        method = event.get("method")
        if method and method.upper() in watched_methods:
            alert("http_watched_method", (*group, method.upper()), now, event,
                  "low", method=method, path=path, status=status)

    return alerts

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", help="Parsed JSONL event file, or - for stdin")
    parser.add_argument("--policy", help="Optional JSON policy file")
    parser.add_argument("--output", help="New output file in an existing private directory")
    args = parser.parse_args()

    try:
        overrides = None
        if args.policy:
            with trusted_policy(args.policy) as policy_file:
                overrides = read_object(policy_file.read())
        policy = load_policy(overrides)
    except (OSError, ValueError, RecursionError) as error:
        print(f"Invalid policy: {error}", file=sys.stderr)
        return 2

    events = []
    errors = 0
    try:
        stream = nullcontext(sys.stdin) if args.file == "-" else open(
            args.file, encoding="utf-8", errors="replace"
        )
        with stream as records:
            for number, line in enumerate(records, 1):
                if not line.strip():
                    continue
                try:
                    record = read_object(line)
                    normalize_event(record)
                    events.append(record)
                except (ValueError, OverflowError, RecursionError):
                    print(f"Line {number}: malformed event", file=sys.stderr)
                    errors += 1
    except OSError as error:
        print(f"Cannot read events: {error}", file=sys.stderr)
        return 2

    alerts = detect_anomalies(events, overrides)
    try:
        with private_output(args.output) as output:
            for item in alerts:
                print(json.dumps(item, ensure_ascii=True), file=output)
    except (OSError, ValueError) as error:
        print(f"Cannot write findings: {error}", file=sys.stderr)
        return 2
    ids = [event["event_id"] for event in events if event.get("event_id")]
    duplicates = len(ids) - len(set(ids))
    print(f"Events={len(events)} Alerts={len(alerts)} Errors={errors} Duplicates={duplicates}", file=sys.stderr)
    if not policy["allowed_networks"] and not any(policy["blocked_networks"].values()):
        print("IP authorization: no local network policy configured", file=sys.stderr)
    return 1 if errors else 0

if __name__ == "__main__":
    sys.exit(main())
