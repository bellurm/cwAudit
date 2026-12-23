#!/usr/bin/env python3
"""Central offline CLI: Linux/Docker audit, log processing, integrity and reports."""

import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import tempfile

from anomaly_detector import load_policy, normalize_event
from audit_log import create_audit_log, read_records, validate_event, verify_audit_log
from docker_audit import audit_snapshot, collect_local, load_snapshot, unpack_snapshot, write_json
from report_generator import make_report, write_reports
from secure_io import (canonical_json, normalize_hostname, normalize_log_id, open_directory,
                       private_output, read_object, trusted_policy, unique_keys)

ROOT = Path(__file__).resolve().parent
SOURCES = ("ssh", "nginx", "api")
PARSER_SUMMARY = re.compile(r"^Parsed=(\d+) Skipped=(\d+) Errors=(\d+)$", re.M)
ERRORS = (OSError, ValueError, RuntimeError, OverflowError, RecursionError)
TSV_HEADER = "status\tcheck_id\tevidence\trecommendation"
NOTES = [
    "Read-only assessment: no SSH, firewall, account, capability or Docker configuration is changed.",
    "Linux results describe only the execution environment and accessible namespaces. Missing tools, "
    "insufficient privileges and incomplete scans are UNKNOWN, not evidence of safety.",
    "SSH global configuration and firewall candidate rules are not a complete effective-access analysis.",
    "Docker reports inspect configuration only, including imported snapshots whose origin is not authenticated. "
    "It does not prove kernel enforcement, effective UID, actual networking or bind-source contents.",
    "Demo log events and insecure Docker fixtures are synthetic. They are not evidence of an actual incident.",
    "The parser retains normalized events, not original raw lines, HTTP query strings or request bodies. "
    "Original inputs are not altered or automatically copied.",
    "Anomaly thresholds are heuristic and policy-dependent. NAT, proxies, clock precision and incomplete logs affect results.",
    "Audit integrity covers normalized access events and anomaly records, not the Linux/Docker report itself. "
    "A checkpoint must be protected separately from the chain in real deployments.",
    "Artifacts contain operational metadata. Keep the run directory private; the same UID/root can still alter or delete files.",
]

def utc_now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

def new_run_directory(output_root):
    """Create a unique private run rather than overwrite an earlier run."""
    root = Path(output_root).absolute()
    # The operator chooses a trusted parent; do not create arbitrary missing ancestors.
    try:
        root.mkdir(mode=0o700)
    except FileExistsError:
        pass
    fd = open_directory(root)
    os.close(fd)
    run = Path(tempfile.mkdtemp(prefix="run-", dir=root))
    os.chmod(run, 0o700)
    return run

def read_text(path):
    with open(path, encoding="utf-8", errors="replace") as stream:
        return stream.read()

def parse_linux_tsv(path, target):
    """Strict four-column contract. Retain good rows and report bad ones."""
    findings, errors = [], []
    with open(path, encoding="utf-8", errors="strict") as stream:
        header = stream.readline().rstrip("\n")
        if header != TSV_HEADER:
            return [], ["Missing or invalid TSV header"]
        for number, line in enumerate(stream, 2):
            fields = line.rstrip("\n").split("\t")
            if len(fields) != 4 or fields[0] not in ("PASS", "WARN", "FAIL", "UNKNOWN") or not fields[1]:
                errors.append(f"Malformed TSV row {number}")
                continue
            status, check, evidence, recommendation = fields
            findings.append({"domain": "linux", "target": target, "origin": "local Bash audit",
                             "status": status, "check_id": check, "evidence": evidence,
                             "recommendation": recommendation})
    if not findings:
        errors.append("No valid findings in TSV")
    return findings, errors

def jsonable_policy(value):
    """Serialize compiled ipaddress policy objects without changing rule settings."""
    if isinstance(value, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
        return str(value)
    if isinstance(value, dict):
        return {key: jsonable_policy(item) for key, item in value.items()}
    if isinstance(value, list):
        return [jsonable_policy(item) for item in value]
    return value

def read_manifest(path):
    """Per-input parser options, including host, capture identity and SSH time context."""
    manifest = Path(path).absolute()
    with trusted_policy(manifest) as stream:
        data = json.loads(stream.read(), object_pairs_hook=unique_keys)
    canonical_json(data)
    if not isinstance(data, list) or not data:
        raise ValueError("Input manifest must be a nonempty JSON array")
    allowed = {"source", "path", "host", "log_id", "ssh_year", "ssh_offset"}
    inputs = []
    for entry in data:
        if not isinstance(entry, dict) or not {"source", "path"} <= entry.keys() or entry.keys() - allowed:
            raise ValueError("Manifest entries require source/path and support host/log_id/ssh_year/ssh_offset")
        if entry["source"] not in SOURCES or not isinstance(entry["path"], str) or not entry["path"]:
            raise ValueError("Invalid manifest log source/path")
        item = dict(entry)
        if item["path"] != "-":
            item["path"] = str(manifest.parent / item["path"])
        inputs.append(item)
    return inputs

def resolve_inputs(args):
    """No implicit merging of unrelated hosts; preserve per-input provenance."""
    inputs = []
    if args.demo:
        if any(getattr(args, source) for source in SOURCES) or args.input_manifest:
            raise ValueError("--demo uses its own synthetic log inputs; don't mix real logs into it")
        inputs = [
            {"source": source, "path": str(ROOT / "samples" / filename),
             "host": "demo", "log_id": f"demo-{source}"}
            for source, filename in (("ssh", "ssh.log"), ("nginx", "nginx.log"), ("api", "api.jsonl"))
        ]
    else:
        for source in SOURCES:
            for path in getattr(args, source):
                entry = {"source": source, "path": path}
                if source == "ssh":
                    entry.update(ssh_year=args.ssh_year, ssh_offset=args.ssh_offset)
                inputs.append(entry)
        if args.input_manifest:
            inputs.extend(read_manifest(args.input_manifest))
    if args.host is not None or args.log_id is not None:
        if args.demo or len(inputs) != 1:
            raise ValueError("--host/--log-id require exactly one real input; use a manifest for several")
        if args.host is not None:
            inputs[0]["host"] = args.host
        if args.log_id is not None:
            inputs[0]["log_id"] = args.log_id
    if sum(item["path"] == "-" for item in inputs) > 1:
        raise ValueError("Only one log input can use stdin")
    for entry in inputs:
        if entry["path"] != "-":
            entry["path"] = str(Path(entry["path"]).absolute())
        normalize_hostname(entry.get("host"))
        normalize_log_id(entry.get("log_id"))
        year, offset = entry.get("ssh_year"), entry.get("ssh_offset")
        if (year is None) != (offset is None):
            raise ValueError("SSH year/offset must be supplied together")
        if year is not None and (entry["source"] != "ssh" or type(year) is not int
                                 or not 1 <= year <= 9999 or not isinstance(offset, str)):
            raise ValueError("Invalid SSH legacy time parameters")
    return inputs

class AuditRun:
    """Own one run's stage status, private evidence paths and dependencies."""
    def __init__(self, args, inputs):
        self.args = args
        self.inputs = inputs
        self.path = new_run_directory(args.output_root)
        self.stages = []
        self.findings = []
        self.anomalies = []
        self.input_stats = []
        self.artifacts = {}
        self.audit = {"status": "NOT_ASSESSED", "record_count": None,
                      "final_hash": None, "coverage": "normalized events and anomaly records only"}
        self.target = socket.gethostname()
        self.started_at = utc_now()
        self.notes = list(NOTES)
        if args.demo:
            self.notes.append("Linux audit reflects the auditor environment, not a simulated vulnerable host.")
        for directory in ("evidence", "diagnostics", "references"):
            (self.path / directory).mkdir(mode=0o700)
        print(f"RUN_DIR={self.path}", flush=True)

    def stage(self, name, status, detail, *files):
        self.stages.append({"name": name, "status": status, "detail": str(detail),
                            "artifacts": [str(file.relative_to(self.path)) for file in files if file.exists()]})

    def track(self, file, purpose):
        if file.exists():
            self.artifacts[str(file.relative_to(self.path))] = purpose

    def unknown(self, domain, check, evidence, recommendation, origin):
        self.findings.append({"domain": domain, "target": self.target if domain == "linux" else "inventory",
                              "origin": origin, "status": "UNKNOWN", "check_id": check,
                              "evidence": str(evidence), "recommendation": recommendation})

    def run_command(self, command, diagnostics, stdout=None, *, inherit_stdin=False):
        """Keep stdout evidence distinct from diagnostics and preserve partial files.

        A timeout kills the child process group (including Bash child commands).
        No shell interpolation and no untrusted command names.
        """
        with ExitStack() as stack:
            err = stack.enter_context(private_output(diagnostics))
            out = stack.enter_context(private_output(stdout)) if stdout is not None else subprocess.DEVNULL
            try:
                process = subprocess.Popen(
                    command, cwd=ROOT, stdin=None if inherit_stdin else subprocess.DEVNULL,
                    stdout=out, stderr=err, start_new_session=True,
                )
            except OSError as error:
                err.write(f"Cannot start command: {error}\n")
                return 125
            try:
                return process.wait(timeout=self.args.timeout)
            except (subprocess.TimeoutExpired, KeyboardInterrupt) as error:
                # Allow Bash EXIT/TERM traps to remove temporary files first.
                # The Linux audit uses timeout --foreground so its commands
                # remain in this session's process group.
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass

                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    pass

                # Terminate remaining group members even if the leader exited.
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass

                process.wait()
                err.write(f"Command interrupted: {type(error).__name__}\n")
                if isinstance(error, KeyboardInterrupt):
                    raise
                return 124

    def linux(self):
        if self.args.skip_linux:
            self.unknown("linux", "linux.scope", "Linux audit explicitly skipped",
                         "Run the Linux audit for host/container findings.", "CLI")
            self.stage("linux", "skipped", "Explicitly skipped")
            return
        out = self.path / "evidence" / "linux_audit.tsv"
        diag = self.path / "diagnostics" / "linux.txt"
        command = ["/bin/bash", str(ROOT / "linux_audit.sh")]
        if self.args.scan_root:
            command += ["--scan-root", str(Path(self.args.scan_root).absolute())]
        if self.args.suid_allowlist:
            command += ["--suid-allowlist", str(Path(self.args.suid_allowlist).absolute())]
        rc = self.run_command(command, diag, out)
        self.track(out, "Raw Linux TSV (may be partial if the stage failed)")
        self.track(diag, "Linux process diagnostics")
        try:
            findings, problems = parse_linux_tsv(out, self.target)
            self.findings.extend(findings)
        except ERRORS as error:
            findings, problems = [], [str(error)]
        if rc:
            problems.append(f"Linux audit process exit {rc}")
        if problems:
            for problem in problems:
                self.unknown("linux", "linux.collection", problem, "Review raw TSV and diagnostics.", "local Bash audit")
            self.stage("linux", "error", "; ".join(problems), out, diag)
        else:
            status = "limited" if any(f["status"] == "UNKNOWN" for f in findings) else "ok"
            self.stage("linux", status, f"{len(findings)} findings; exit {rc}", out, diag)

    def docker(self):
        if self.args.skip_docker:
            self.unknown("docker", "docker.scope", "Docker audit explicitly skipped",
                         "Collect or provide Docker inspect data.", "CLI")
            self.stage("docker", "skipped", "Explicitly skipped")
            return
        sources = []
        if self.args.demo:
            sources.extend((ROOT / "samples" / "docker" / name, f"synthetic fixture: {name}")
                           for name in ("hardened.json", "misconfigured.json"))
        sources.extend((Path(path), f"imported snapshot: {path}") for path in self.args.docker_inspect)
        live = self.args.docker_live or (not self.args.demo and not sources)
        if live:
            snapshot = collect_local(self.args.docker_socket, self.args.container)
            sources.append((snapshot, "local Docker daemon (Unix socket)"))
        for index, (source, origin) in enumerate(sources, 1):
            out = self.path / "evidence" / f"docker_{index:03d}.json"
            name = f"docker:{index:03d}"
            try:
                data = source if isinstance(source, dict) else load_snapshot(source)
                entries, problems = unpack_snapshot(data)
                # Never save raw inspect Env/Args/labels. Preserve selected fields and collection error state.
                snapshot = {"schema_version": 1, "containers": entries, "errors": problems,
                            "origin": origin, "collected_at": data.get("collected_at") if isinstance(data, dict) else None}
                write_json(out, snapshot)
                self.track(out, "Sanitized Docker inspect evidence; not a runtime attestation")
                findings = audit_snapshot(snapshot, origin)
                self.findings.extend(findings)
                status = "error" if problems else "limited" if any(f["status"] == "UNKNOWN" for f in findings) else "ok"
                collected_at = snapshot["collected_at"]
                timestamp = f"; reported collection time {collected_at}" if isinstance(collected_at, str) else ""
                self.stage(name, status, f"{len(entries)} containers; {len(problems)} collection errors; {origin}{timestamp}", out)
            except ERRORS as error:
                self.track(out, "Partial Docker evidence; stage failed")
                self.unknown("docker", "docker.collection", str(error), "Review snapshot format or daemon access.", origin)
                self.stage(name, "error", str(error), out)

    def parse_inputs(self):
        """Run all parser inputs independently; never silently discard a failed file."""
        if not self.inputs:
            self.stage("parse", "skipped", "No access log inputs provided")
            return None
        paths = []
        failed = False
        for index, entry in enumerate(self.inputs, 1):
            source = entry["source"]
            out = self.path / "evidence" / f"events_{index:03d}_{source}.jsonl"
            diag = self.path / "diagnostics" / f"parse_{index:03d}.txt"
            command = [sys.executable, "-B", str(ROOT / "log_parser.py"), source, entry["path"],
                       "--output", str(out)]
            for key, option in (("host", "--host"), ("log_id", "--log-id"),
                                ("ssh_year", "--ssh-year"), ("ssh_offset", "--ssh-offset")):
                if entry.get(key) is not None:
                    command.append(f"{option}={entry[key]}")
            rc = self.run_command(command, diag, inherit_stdin=entry["path"] == "-")
            self.track(out, "Per-input normalized events; partial if parser failed")
            self.track(diag, "Parser stderr and processing summary")
            info = dict(entry)
            info.update(status="error", exit_code=rc, artifact=str(out.relative_to(self.path)))
            matches = PARSER_SUMMARY.findall(read_text(diag))
            parsed = 0
            ids = set()
            problems = []
            try:
                for event in read_records(out):
                    validate_event(event)
                    normalize_event(event)
                    if event["source"] != source or not event.get("log_id"):
                        raise ValueError("Parser source/provenance mismatch")
                    ids.add(event["log_id"])
                    parsed += 1
            except ERRORS as error:
                problems.append(str(error))
            info["parsed"] = parsed
            if len(ids) == 1:
                info["log_id"] = next(iter(ids))
            elif len(ids) > 1:
                problems.append("Parser output contains multiple capture IDs")
            if matches:
                expected, skipped, errors = map(int, matches[-1])
                info.update(skipped=skipped, errors=errors)
                if expected != parsed or errors:
                    problems.append(f"Parser summary: parsed={expected}, validated={parsed}, errors={errors}")
            else:
                problems.append("Parser completion summary missing")
            if rc:
                problems.append(f"Parser exit {rc}")
            if problems:
                failed = True
                self.stage(f"parse:{index:03d}:{source}", "error", "; ".join(problems), out, diag)
            else:
                info["status"] = "ok"
                self.stage(f"parse:{index:03d}:{source}", "ok" if parsed else "limited",
                           f"Validated {parsed} events; ignored {info['skipped']} lines", out, diag)
                paths.append(out)
            self.input_stats.append(info)
        if failed:
            self.stage("merge", "blocked", "At least one parser failed; individual evidence retained; no complete merged dataset")
            return None
        merged = self.path / "evidence" / "events.jsonl"
        count = 0
        try:
            # Keep original input order and all normal records, including duplicate IDs.
            with private_output(merged) as stream:
                for path in paths:
                    for record in read_records(path):
                        stream.write(canonical_json(record) + "\n")
                        count += 1
            if count != sum(item["parsed"] for item in self.input_stats):
                raise ValueError("Merged count does not match parser outputs")
            self.track(merged, "Complete normalized access events in input order")
            self.stage("merge", "ok", f"{count} records retained without deduplication", merged)
            return merged
        except ERRORS as error:
            self.track(merged, "Partial merge; downstream blocked")
            self.stage("merge", "error", str(error), merged)
            return None

    def detect(self, events):
        if events is None:
            self.stage("anomaly", "blocked" if self.inputs else "skipped",
                       "Complete normalized events unavailable")
            return None
        policy_source = self.args.policy or (str(ROOT / "policies" / "anomaly_policy.json") if self.args.demo else None)
        policy = self.path / "evidence" / "policy.json"
        effective = self.path / "evidence" / "policy_effective.json"
        out = self.path / "evidence" / "anomalies.jsonl"
        diag = self.path / "diagnostics" / "anomaly.txt"
        try:
            overrides = {}
            if policy_source:
                with trusted_policy(policy_source) as stream:
                    overrides = read_object(stream.read())
            compiled = load_policy(overrides)
            write_json(policy, overrides)
            write_json(effective, jsonable_policy(compiled))
            self.track(policy, "Frozen policy overrides used by anomaly detector")
            self.track(effective, "Effective policy, including default thresholds")
            # Pass the frozen overrides, not the mutable original policy path.
            rc = self.run_command(
                [sys.executable, "-B", str(ROOT / "anomaly_detector.py"), str(events),
                 "--policy", str(policy), "--output", str(out)], diag)
            self.track(out, "Detector output; partial if stage failed")
            self.track(diag, "Detector diagnostics")
            if rc:
                raise ValueError(f"Anomaly detector exit {rc}")
            original = {}
            total = 0
            for event in read_records(events):
                validate_event(event)
                original[event["event_id"]] = event
                total += 1
            anomalies = []
            for alert in read_records(out):
                validate_event(alert)
                event = original.get(alert.get("trigger_event_id"))
                if not event or alert.get("event_type") != "anomaly":
                    raise ValueError("Anomaly trigger is not present in normalized events")
                for key in ("source", "hostname", "log_id"):
                    if alert.get(key) != event.get(key):
                        raise ValueError(f"Anomaly trigger provenance mismatch: {key}")
                if alert.get("trigger_line") != event.get("line_number"):
                    raise ValueError("Anomaly trigger line mismatch")
                trigger = {k: event[k] for k in ("event_type", "method", "path", "status", "auth_method") if k in event}
                if alert.get("trigger_event") != trigger:
                    raise ValueError("Anomaly trigger evidence mismatch")
                anomalies.append(alert)
            # Verify the detector's own completion counts as another contract boundary.
            summary = re.search(r"^Events=(\d+) Alerts=(\d+) Errors=(\d+) Duplicates=(\d+)$", read_text(diag), re.M)
            if not summary or tuple(map(int, summary.groups())) != (total, len(anomalies), 0, total - len(original)):
                raise ValueError("Detector completion summary/count mismatch")
            self.anomalies = anomalies
            self.stage("anomaly", "ok" if total else "limited",
                       f"{len(anomalies)} findings; {total} input events; {total - len(original)} duplicate IDs excluded from detection",
                       policy, effective, out, diag)
            return out
        except ERRORS as error:
            for file, purpose in ((policy, "Policy overrides"), (effective, "Effective policy"),
                                  (out, "Unverified detector output; retained"), (diag, "Detector diagnostics")):
                self.track(file, purpose)
            self.stage("anomaly", "error", str(error), policy, effective, out, diag)
            return None

    def integrity(self, events, anomalies):
        """Only chain a complete, validated event/anomaly pair. Never sign a partial run as complete."""
        if events is None or anomalies is None:
            self.audit["status"] = "NOT_CREATED"
            self.stage("audit_create", "blocked" if self.inputs else "skipped",
                       "Complete events and anomalies required")
            self.stage("audit_verify", "blocked" if self.inputs else "skipped", "No new audit chain available")
            return
        log = self.path / "evidence" / "audit.jsonl"
        checkpoint = self.path / "references" / "checkpoint.json"
        self.audit.update(status="NOT_VERIFIED", log=str(log.relative_to(self.path)),
                          checkpoint=str(checkpoint.relative_to(self.path)))
        try:
            records = (record for path in (events, anomalies) for record in read_records(path))
            created = create_audit_log(records, log, checkpoint)
            expected = sum(item["parsed"] for item in self.input_stats) + len(self.anomalies)
            if created["record_count"] != expected:
                raise ValueError("Audit record count mismatch")
            self.stage("audit_create", "ok", f"{expected} normal and anomaly records chained", log, checkpoint)
        except ERRORS as error:
            self.track(log, "Partial/unverified chain; do not trust as complete")
            self.track(checkpoint, "Unverified checkpoint")
            self.audit.update(status="CREATE_FAILED", detail=str(error))
            self.stage("audit_create", "error", str(error), log, checkpoint)
            self.stage("audit_verify", "blocked", "Audit creation did not complete")
            return
        self.track(log, "SHA-256 chain of normalized events and anomalies")
        self.track(checkpoint, "Local reference; export/protect independently")
        try:
            verified = verify_audit_log(log, checkpoint)
            if verified != created:
                raise ValueError("Verification result does not match creation result")
            self.audit.update(status="VALID", record_count=verified["record_count"],
                              final_hash=verified["final_hash"])
            self.stage("audit_verify", "ok", f"Verified {verified['record_count']} records against checkpoint", log, checkpoint)
        except ERRORS as error:
            self.audit.update(status="VERIFY_FAILED", detail=str(error))
            self.stage("audit_verify", "error", str(error), log, checkpoint)

    def execute(self):
        # Independent Linux/Docker audits cannot mask or block access-log processing.
        self.linux()
        self.docker()
        events = self.parse_inputs()
        anomalies = self.detect(events)
        self.integrity(events, anomalies)
        self.artifacts.update({"security_report.json": "Machine-readable report",
                               "security_report.md": "Human-readable report"})
        report = make_report(
            run={"id": self.path.name, "mode": "demo" if self.args.demo else "audit",
                 "started_at": self.started_at, "finished_at": utc_now(), "target": self.target},
            stages=self.stages, findings=self.findings, anomalies=self.anomalies,
            inputs=self.input_stats, audit=self.audit, artifacts=self.artifacts, notes=self.notes,
        )
        write_reports(report, self.path)
        print(f"STATUS={report['status']} Audit={self.audit['status']} "
              f"Findings={len(self.findings)} Anomalies={len(self.anomalies)}")
        print(f"JSON={self.path / 'security_report.json'}")
        print(f"Markdown={self.path / 'security_report.md'}")
        if report["status"] == "incomplete":
            return 2
        if self.args.fail_on_findings and any(f["status"] == "FAIL" for f in self.findings):
            return 1
        return 0

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    audit = sub.add_parser("audit", help="Run audits and access-log pipeline")
    audit.add_argument("--demo", action="store_true", help="Use synthetic examples and Docker fixtures")
    audit.add_argument("--output-root", default="reports", help="Private output directory; created if parent exists")
    audit.add_argument("--skip-linux", action="store_true")
    audit.add_argument("--scan-root", help="Only SUID/SGID scan root (not alternate system root)")
    audit.add_argument("--suid-allowlist", help="Trusted SUID/SGID approval policy")
    audit.add_argument("--skip-docker", action="store_true")
    audit.add_argument("--docker-inspect", action="append", default=[], help="Local Docker inspect JSON; repeatable")
    audit.add_argument("--docker-live", action="store_true", help="Also query local Docker daemon")
    audit.add_argument("--docker-socket", default="/var/run/docker.sock", help="Explicit local Unix socket only")
    audit.add_argument("--container", action="append", default=[], help="Local Docker container ID; repeatable")
    for source in SOURCES:
        audit.add_argument("--" + source, action="append", default=[], help="Log path; repeatable (one input may be -)")
    audit.add_argument("--input-manifest", help="Trusted JSON array of per-input source/path/host/log_id/ssh_year/ssh_offset")
    audit.add_argument("--ssh-year", type=int)
    audit.add_argument("--ssh-offset")
    audit.add_argument("--host")
    audit.add_argument("--log-id")
    audit.add_argument("--policy", help="Trusted anomaly policy JSON")
    audit.add_argument("--timeout", type=int, default=600, help="Maximum seconds per subprocess")
    audit.add_argument("--fail-on-findings", action="store_true", help="Exit 1 for any FAIL finding after a completed run")
    verify = sub.add_parser("verify", help="Reverify an existing audit log against a trusted checkpoint")
    verify.add_argument("--log", required=True)
    verify.add_argument("--checkpoint", required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "verify":
            result = verify_audit_log(args.log, args.checkpoint)
            print(f"VALID Records={result['record_count']} FinalHash={result['final_hash']}")
            return 0
        if args.timeout < 1:
            raise ValueError("--timeout must be positive")
        if args.skip_docker and (args.docker_inspect or args.docker_live or args.container):
            raise ValueError("--skip-docker conflicts with Docker inputs")
        if args.container and not (args.docker_live or (not args.demo and not args.docker_inspect)):
            raise ValueError("--container requires live Docker collection")
        if args.skip_linux and (args.scan_root or args.suid_allowlist):
            raise ValueError("--skip-linux conflicts with Linux inputs")
        if args.demo and (args.ssh_year is not None or args.ssh_offset is not None):
            raise ValueError("Demo SSH already uses ISO timestamps")
        inputs = resolve_inputs(args)
        return AuditRun(args, inputs).execute()
    except KeyboardInterrupt:
        print("Interrupted; existing evidence left in the run directory", file=sys.stderr)
        return 130
    except ERRORS as error:
        print(f"{'VERIFY FAILED' if args.command == 'verify' else 'AUDIT ERROR'}: {error}", file=sys.stderr)
        return 1 if args.command == "verify" else 2

if __name__ == "__main__":
    sys.exit(main())
