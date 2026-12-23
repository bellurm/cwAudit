#!/usr/bin/env python3
"""cwAudit offline security audit - automated test runner.

Run from the project directory on a Linux host with Python 3 and Bash.
Use --help for test groups, examples and Docker runtime requirements.
"""

import argparse
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from anomaly_detector import detect_anomalies, load_policy
from audit_log import create_audit_log, read_records, verify_audit_log
from docker_audit import audit_snapshot, collect_local, load_snapshot, unpack_snapshot
from log_parser import identify_event, parse_line
from main import parse_linux_tsv
from report_generator import make_report, render_markdown, write_reports
from secure_io import private_output, read_object, record_id, trusted_policy

ROOT = Path(__file__).resolve().parent
REQUIRE_DOCKER_RUNTIME = False

def ssh_event(i, *, seconds=None, result="Failed", user="alice", ip="192.0.2.10",
              host="demo", log_id="ssh-test"):
    dt = datetime(2026, 12, 22, 12, tzinfo=timezone.utc) + timedelta(seconds=i if seconds is None else seconds)
    raw = f"{dt.isoformat()} {host} sshd[42]: {result} password for {user} from {ip} port 2200 ssh2"
    return identify_event(parse_line("ssh", raw), log_id, i + 1)

def api_event(i, *, ip="192.0.2.12", path="/health", status=200, method="GET", host="demo"):
    dt = datetime(2026, 12, 22, 12, tzinfo=timezone.utc) + timedelta(seconds=i)
    raw = json.dumps({"timestamp": dt.isoformat(), "ip": ip, "path": path, "status": status,
                      "method": method, "hostname": host})
    return identify_event(parse_line("api", raw), "api-test", i + 1)

def rules(events, policy=None):
    return [item["rule"] for item in detect_anomalies(events, policy)]

class PrivateTestCase(unittest.TestCase):
    """Each test owns a fresh private directory; no real system config is modified."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="cwaudit-test-")
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        os.chmod(self.directory, 0o700)

    def write(self, name, value):
        path = self.directory / name
        path.write_text(value, encoding="utf-8")
        path.chmod(0o600)
        return path

    def cli(self, *args, input_text=None, timeout=120):
        return subprocess.run([sys.executable, "-B", str(ROOT / "main.py"), *map(str, args)],
                              cwd=ROOT, text=True, input=input_text,
                              capture_output=True, timeout=timeout)

class ParserTests(PrivateTestCase):
    def test_ssh_iso_and_legacy(self):
        event = ssh_event(0)
        self.assertEqual(event["event_type"], "ssh_auth_failure")
        self.assertEqual(event["timestamp"], "2026-12-22T12:00:00Z")
        raw = "Dec 22 15:00:00 demo sshd[42]: Accepted publickey for alice from 192.0.2.10 port 2200 ssh2"
        legacy = parse_line("ssh", raw, 2026, timezone(timedelta(hours=3)))
        self.assertEqual(legacy["timestamp"], event["timestamp"])
        self.assertEqual(legacy["event_type"], "ssh_auth_success")
        with self.assertRaises(ValueError):
            parse_line("ssh", raw)

    def test_nginx_query_privacy(self):
        event = parse_line("nginx", '192.0.2.11 - - [22/Dec/2026:12:00:35 +0000] "GET /health?token=secret HTTP/1.1" 200 10')
        self.assertEqual(event["path"], "/health")
        self.assertNotIn("secret", json.dumps(event))
        self.assertEqual(event["status"], 200)

    def test_api_duplicate_keys(self):
        raw = '{"timestamp":"2026-12-22T12:00:00Z","ip":"192.0.2.1","method":"GET","path":"/health","status":403,"status":200}'
        with self.assertRaises(ValueError):
            parse_line("api", raw)

    def test_api_validation(self):
        event = api_event(0, method="get")
        self.assertEqual(event["method"], "GET")
        with self.assertRaises(ValueError):
            api_event(0, status=True)
        with self.assertRaises(ValueError):
            api_event(0, ip="not-an-ip")

    def test_identity_and_host_conflict(self):
        first = ssh_event(0)
        second = ssh_event(0)
        self.assertEqual(first["event_id"], second["event_id"])
        self.assertNotEqual(first["event_id"], ssh_event(1)["event_id"])
        self.assertEqual(first["event_id"], record_id(first))
        raw = parse_line("ssh", "2026-12-22T12:00:00Z demo sshd[42]: Failed password for alice from 192.0.2.10 port 2200 ssh2")
        with self.assertRaises(ValueError):
            identify_event(raw, "capture", 1, "different-host")

    def test_unrelated_syslog_ignored(self):
        self.assertIsNone(parse_line("ssh", "Dec 22 12:00:00 demo cron[1]: Job complete"))

class AnomalyTests(PrivateTestCase):
    def test_brute_force_and_slow_window(self):
        fast = [ssh_event(i) for i in range(3)]
        self.assertIn("ssh_brute_force_suspected", rules(fast))
        slow = [ssh_event(i, seconds=i * 180) for i in range(5)]
        alerts = detect_anomalies(slow)
        brute = next(a for a in alerts if a["rule"] == "ssh_brute_force_suspected")
        self.assertEqual(brute["evidence"]["window_seconds"], 1800)

    def test_independent_success_episodes(self):
        events = [ssh_event(i, seconds=i * 5, result="Accepted" if i in (3, 7) else "Failed")
                  for i in range(8)]
        result = rules(events)
        self.assertEqual(result.count("ssh_success_after_failures"), 2)
        self.assertEqual(result, rules(events + [events[-1]]))

    def test_duplicate_and_host_isolation(self):
        event = ssh_event(0)
        self.assertNotIn("ssh_brute_force_suspected", rules([event] * 5))
        events = [ssh_event(i, host=f"host-{i}") for i in range(3)]
        self.assertNotIn("ssh_brute_force_suspected", rules(events))

    def test_blocked_network_priority(self):
        policy = {"allowed_networks": {"api": ["192.0.2.0/24"]},
                  "blocked_networks": {"api": ["192.0.2.12/32"]}}
        events = detect_anomalies([api_event(0)], policy)
        ip_alert = next(a for a in events if a["rule"] == "ip_policy_violation")
        self.assertEqual(ip_alert["evidence"]["reason"], "blocked_network")

    def test_http_indicators(self):
        events = [api_event(0, path="/.env", status=404), api_event(1, method="TRACE", status=403)]
        self.assertIn("http_sensitive_path_request", rules(events))
        self.assertIn("http_watched_method", rules(events))
        self.assertIn("http_sensitive_path_request", rules([api_event(0)], {"sensitive_paths": ["/"]}))

    def test_normal_traffic(self):
        events = [api_event(i, ip="192.0.2.30") for i in range(3)]
        self.assertEqual(rules(events), [])

    def test_invalid_policy(self):
        for invalid in ({"ssh_failure_threshold": False}, {"window_seconds": 0},
                        {"additional_windows": [{"window_seconds": 60, "thresholds": {"ssh_failure_threshold": 2}}]}):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                load_policy(invalid)

    def test_changed_event_id_rejected(self):
        event = ssh_event(0)
        event["username"] = "changed"
        with self.assertRaises(ValueError):
            detect_anomalies([event])

class SecureIOTests(PrivateTestCase):
    def test_private_output_and_exclusive_creation(self):
        path = self.directory / "evidence.jsonl"
        with private_output(path) as stream:
            stream.write("evidence")
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o400)
        with self.assertRaises(FileExistsError):
            with private_output(path):
                pass
        self.assertEqual(path.read_text(), "evidence")

    def test_symlink_refusal(self):
        target = self.write("target", "untouched")
        link = self.directory / "link"
        link.symlink_to(target)
        with self.assertRaises(OSError):
            with private_output(link):
                pass
        with self.assertRaises(OSError):
            with trusted_policy(link):
                pass
        self.assertEqual(target.read_text(), "untouched")

    def test_policy_rejects_writable_file(self):
        path = self.write("policy.json", "{}")
        path.chmod(0o666)
        with self.assertRaises(PermissionError):
            with trusted_policy(path):
                pass

    def test_strict_json(self):
        for raw in ('{"a":1,"a":2}', '{"a":NaN}', '{"a":1e999}', '[]'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                read_object(raw)

    def test_interrupted_write_is_not_sealed_success(self):
        path = self.directory / "partial"
        with self.assertRaises(RuntimeError):
            with private_output(path) as stream:
                stream.write("partial evidence")
                raise RuntimeError("simulated interruption")
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(path.read_text(), "partial evidence")

class AuditTests(PrivateTestCase):
    def chain(self):
        events = [ssh_event(i) for i in range(3)]
        alerts = detect_anomalies(events)
        log = self.directory / "audit.jsonl"
        checkpoint = self.directory / "checkpoint.json"
        result = create_audit_log([*events, *alerts], log, checkpoint)
        return log, checkpoint, result

    def test_integrity_and_count(self):
        log, checkpoint, result = self.chain()
        self.assertEqual(result["record_count"], 4)
        self.assertEqual(verify_audit_log(log, checkpoint), result)

    def test_modified_payload(self):
        log, checkpoint, _ = self.chain()
        rows = list(read_records(log))
        rows[0]["event"]["username"] = "changed"
        bad = self.write("changed.jsonl", "\n".join(json.dumps(row) for row in rows) + "\n")
        with self.assertRaises(ValueError):
            verify_audit_log(bad, checkpoint)

    def test_deleted_tail_and_reordered(self):
        log, checkpoint, _ = self.chain()
        rows = log.read_text().splitlines(keepends=True)
        for name, contents in (("tail", rows[:-1]), ("reorder", [rows[1], rows[0], *rows[2:]])):
            with self.subTest(name=name):
                bad = self.write(name, "".join(contents))
                with self.assertRaises(ValueError):
                    verify_audit_log(bad, checkpoint)

    def test_recomputed_chain_rejected_by_original_checkpoint(self):
        log, checkpoint, _ = self.chain()
        rows = list(read_records(log))
        records = [row["event"] for row in rows]
        records[0]["username"] = "changed"
        records[0]["event_id"] = record_id(records[0])
        rewritten = self.directory / "rewritten.jsonl"
        new_ref = self.directory / "rewritten-checkpoint.json"
        create_audit_log(records, rewritten, new_ref)
        with self.assertRaises(ValueError):
            verify_audit_log(rewritten, checkpoint)
        self.assertEqual(verify_audit_log(rewritten, new_ref)["record_count"], len(records))

    def test_empty_snapshot_and_missing_reference(self):
        log = self.directory / "empty.jsonl"
        checkpoint = self.directory / "checkpoint.json"
        result = create_audit_log([], log, checkpoint)
        self.assertEqual(result["record_count"], 0)
        self.assertEqual(verify_audit_log(log, checkpoint), result)
        with self.assertRaises(OSError):
            verify_audit_log(log, self.directory / "missing.json")

    def test_existing_output_not_overwritten(self):
        log, checkpoint, _ = self.chain()
        before = log.read_bytes()
        with self.assertRaises(FileExistsError):
            create_audit_log([], log, self.directory / "new-checkpoint")
        self.assertEqual(log.read_bytes(), before)

class DockerTests(PrivateTestCase):
    def fixture(self, name):
        return load_snapshot(ROOT / "samples" / "docker" / name)

    def test_hardened_fixture(self):
        findings = audit_snapshot(self.fixture("hardened.json"))
        status = {x["check_id"]: x["status"] for x in findings}
        for check in ("privileged", "user", "cap_drop", "no_new_privileges", "rootfs", "network_namespace", "ports"):
            self.assertEqual(status["docker." + check], "PASS", check)
        self.assertEqual(status["docker.seccomp"], "UNKNOWN")

    def test_misconfigured_fixture(self):
        findings = audit_snapshot(self.fixture("misconfigured.json"))
        failures = {x["check_id"] for x in findings if x["status"] == "FAIL"}
        for check in ("privileged", "user", "cap_add", "seccomp", "network_namespace", "pid_namespace", "mount_sensitive"):
            self.assertIn("docker." + check, failures)

    def test_missing_metadata_is_unknown(self):
        findings = audit_snapshot([{"Id": "a" * 64, "Name": "/incomplete"}])
        for check in ("docker.privileged", "docker.user", "docker.ports", "docker.mounts"):
            self.assertIn((check, "UNKNOWN"), {(f["check_id"], f["status"]) for f in findings})

    def test_ancestor_sensitive_bind_mount(self):
        snapshot = self.fixture("hardened.json")
        snapshot[0]["Mounts"] = [{"Type": "bind", "Source": "/var", "Destination": "/data", "RW": False}]
        self.assertIn(("docker.mount_sensitive", "FAIL"),
                      {(f["check_id"], f["status"]) for f in audit_snapshot(snapshot)})

    def test_sanitization_and_partial_collection(self):
        data = self.fixture("hardened.json")
        data[0]["Config"]["Env"] = ["SECRET=never-export"]
        data[0]["Args"] = ["secret"]
        snapshot = {"schema_version": 1, "containers": data, "errors": ["One container disappeared"]}
        entries, errors = unpack_snapshot(snapshot)
        self.assertNotIn("SECRET", json.dumps(entries))
        self.assertNotIn("Args", entries[0])
        self.assertEqual(len(errors), 1)
        self.assertIn(("docker.collection", "UNKNOWN"),
                      {(f["check_id"], f["status"]) for f in audit_snapshot(snapshot)})

    def test_bad_entry_does_not_discard_good_inspect(self):
        data = self.fixture("hardened.json") + [{"unrelated": True}]
        entries, errors = unpack_snapshot(data)
        self.assertEqual(len(entries), 1)
        self.assertEqual(len(errors), 1)
        findings = audit_snapshot(data)
        self.assertIn(("docker.collection", "UNKNOWN"), {(f["check_id"], f["status"]) for f in findings})
        self.assertIn(("docker.privileged", "PASS"), {(f["check_id"], f["status"]) for f in findings})

    def test_invalid_snapshot_and_remote_path(self):
        invalid = self.write("invalid.json", '{"containers":[],"containers":[]}')
        with self.assertRaises(ValueError):
            load_snapshot(invalid)
        with patch("docker_audit.subprocess.run") as mocked:
            result = collect_local("tcp://192.0.2.1:2375")
            self.assertTrue(result["errors"])
            mocked.assert_not_called()

    def test_local_collection_uses_read_only_inspect(self):
        raw = self.fixture("hardened.json")
        cid = raw[0]["Id"]
        with patch("docker_audit.docker_command", side_effect=[cid + "\n", json.dumps(raw)]) as runner:
            snapshot = collect_local()
        self.assertEqual(len(snapshot["containers"]), 1)
        self.assertFalse(snapshot["errors"])
        self.assertEqual(runner.call_args_list[0].args[1], ["ps", "-aq", "--no-trunc"])
        self.assertEqual(runner.call_args_list[1].args[1], ["inspect", "--type", "container", cid])

class LinuxTests(PrivateTestCase):
    def test_bash_syntax(self):
        for name in ("linux_audit.sh", "demo.sh"):
            result = subprocess.run(["/bin/bash", "-n", str(ROOT / name)], capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr.decode())

    def test_live_read_only_audit_and_suid_inventory(self):
        directory = self.directory / "scan"
        directory.mkdir(mode=0o700)
        # A non-executable-content dummy file, never run; mode is test evidence only.
        dummy = directory / "dummy"
        dummy.write_text("test metadata only")
        dummy.chmod(0o4750)
        policy = self.write("allowlist", str(dummy) + "\n")
        result = subprocess.run(["/bin/bash", str(ROOT / "linux_audit.sh"),
                                 "--scan-root", str(directory), "--suid-allowlist", str(policy)],
                                capture_output=True, text=True, timeout=120, cwd=ROOT)
        self.assertEqual(result.returncode, 0, result.stderr)
        path = self.write("linux.tsv", result.stdout)
        findings, errors = parse_linux_tsv(path, "test")
        self.assertFalse(errors)
        self.assertTrue(any(f["check_id"] == "suid.file" and f["status"] == "PASS" for f in findings))
        self.assertEqual(stat.S_IMODE(dummy.stat().st_mode), 0o4750)

    def test_suid_policy_symlink_rejected(self):
        policy = self.write("allowlist", "/usr/bin/passwd\n")
        link = self.directory / "link"
        link.symlink_to(policy)
        result = subprocess.run(["/bin/bash", str(ROOT / "linux_audit.sh"),
                                 "--scan-root", str(self.directory), "--suid-allowlist", str(link)],
                                capture_output=True, text=True, timeout=30)
        self.assertNotEqual(result.returncode, 0)

    def test_tsv_partial_lines_visible(self):
        path = self.write("bad.tsv", "status\tcheck_id\tevidence\trecommendation\nPASS\ttest.ok\tvalue\taction\nmalformed\n")
        findings, problems = parse_linux_tsv(path, "test")
        self.assertEqual(len(findings), 1)
        self.assertEqual(len(problems), 1)

class ReportTests(PrivateTestCase):
    def model(self, stage_status="ok"):
        findings = [
            {"domain": "linux", "target": "test", "origin": "local", "status": "PASS", "check_id": "ssh.test",
             "evidence": "configured", "recommendation": "review"},
            {"domain": "docker", "target": "demo", "origin": "fixture", "status": "FAIL", "check_id": "docker.test",
             "evidence": "<script>bad</script>|[click](https://example.invalid)", "recommendation": "fix"},
        ]
        return make_report(run={"id": "test", "started_at": "now", "finished_at": "now", "mode": "demo", "target": "test"},
                           stages=[{"name": "test", "status": stage_status, "detail": "test"}],
                           findings=findings, anomalies=[], inputs=[], audit={"status": "VALID"},
                           artifacts={}, notes=["offline"])

    def test_json_markdown_consistency(self):
        model = self.model()
        write_reports(model, self.directory)
        self.assertEqual(json.loads((self.directory / "security_report.json").read_text()), model)
        markdown = (self.directory / "security_report.md").read_text()
        self.assertIn("All system and container findings", markdown)
        self.assertIn("| **Total** | 1 | 0 | 1 | 0 |", markdown)
        self.assertIn("docker.test", markdown)
        self.assertNotIn("<script>", markdown)
        self.assertIn("&lt;script&gt;", markdown)
        for path in self.directory.iterdir():
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o400)

    def test_failure_is_not_operational_failure(self):
        self.assertEqual(self.model()["status"], "completed")
        self.assertEqual(self.model("error")["status"], "incomplete")

    def test_report_no_overwrite(self):
        write_reports(self.model(), self.directory)
        with self.assertRaises(FileExistsError):
            write_reports(self.model(), self.directory)

class IntegrationTests(PrivateTestCase):
    def run_audit(self, *arguments, expected=0, input_text=None):
        output = self.directory / "output"
        result = self.cli("audit", "--output-root", output, *arguments, input_text=input_text)
        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
        match = re.search(r"^RUN_DIR=(.+)$", result.stdout, re.M)
        self.assertIsNotNone(match, result.stdout + result.stderr)
        run = Path(match.group(1))
        return run, json.loads((run / "security_report.json").read_text())

    def test_full_demo_pipeline(self):
        # Run the actual Bash audit with bounded scan scope and all remaining real code.
        scan = self.directory / "scan"
        scan.mkdir()
        run, report = self.run_audit("--demo", "--scan-root", scan)
        self.assertEqual(report["summary"]["parsed_events"], 14)
        self.assertEqual(report["summary"]["anomaly_count"], 7)
        self.assertEqual(report["audit_integrity"]["status"], "VALID")
        chain = list(read_records(run / "evidence/audit.jsonl"))
        events = list(read_records(run / "evidence/events.jsonl"))
        anomalies = list(read_records(run / "evidence/anomalies.jsonl"))
        self.assertEqual([item["event"] for item in chain], events + anomalies)
        self.assertEqual(report["audit_integrity"]["record_count"], 21)
        self.assertEqual(report["anomalies"], anomalies)
        self.assertTrue(any(f["domain"] == "linux" for f in report["security_findings"]))
        self.assertTrue(any(f["domain"] == "docker" for f in report["security_findings"]))
        result = self.cli("verify", "--log", run / "evidence/audit.jsonl",
                          "--checkpoint", run / "references/checkpoint.json")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_parser_failure_preserves_partial_and_blocks_chain(self):
        good = json.dumps({"timestamp": "2026-12-22T12:00:00Z", "ip": "192.0.2.1",
                           "method": "GET", "path": "/health", "status": 200})
        log = self.write("mixed.jsonl", good + "\n{bad json}\n")
        run, report = self.run_audit("--api", log, "--skip-linux", "--skip-docker", expected=2)
        self.assertEqual(report["status"], "incomplete")
        self.assertEqual(report["audit_integrity"]["status"], "NOT_CREATED")
        self.assertTrue((run / "evidence/events_001_api.jsonl").is_file())
        self.assertEqual(len(list(read_records(run / "evidence/events_001_api.jsonl"))), 1)
        self.assertFalse((run / "evidence/audit.jsonl").exists())
        self.assertFalse((run / "references/checkpoint.json").exists())

    def test_invalid_policy_blocks_chain(self):
        policy = self.write("policy.json", '{"window_seconds":0}')
        run, report = self.run_audit("--demo", "--skip-linux", "--policy", policy, expected=2)
        self.assertEqual(report["audit_integrity"]["status"], "NOT_CREATED")
        self.assertTrue((run / "evidence/events.jsonl").exists())
        self.assertFalse((run / "evidence/audit.jsonl").exists())

    def test_duplicates_retained_but_not_double_counted(self):
        log = ROOT / "samples/ssh.log"
        run, report = self.run_audit("--ssh", log, "--ssh", log, "--skip-linux", "--skip-docker")
        events = list(read_records(run / "evidence/events.jsonl"))
        self.assertEqual(len(events), 20)
        self.assertEqual(len({event["event_id"] for event in events}), 10)
        self.assertEqual(report["summary"]["anomaly_count"], 4)
        self.assertEqual(report["audit_integrity"]["record_count"], 24)

    def test_manifest_preserves_host_and_capture(self):
        log = self.write("api.jsonl", '{"timestamp":"2026-12-22T12:00:00Z","ip":"192.0.2.1","method":"GET","path":"/health","status":200}\n')
        manifest = self.write("manifest.json", json.dumps([
            {"source": "api", "path": log.name, "host": "host-one", "log_id": "capture-one"},
            {"source": "api", "path": log.name, "host": "host-two", "log_id": "capture-two"},
        ]))
        run, report = self.run_audit("--input-manifest", manifest, "--skip-linux", "--skip-docker")
        events = list(read_records(run / "evidence/events.jsonl"))
        self.assertEqual([x["hostname"] for x in events], ["host-one", "host-two"])
        self.assertEqual([x["log_id"] for x in events], ["capture-one", "capture-two"])
        self.assertEqual(report["audit_integrity"]["record_count"], 2)

    def test_stdin_supported(self):
        raw = '{"timestamp":"2026-12-22T12:00:00Z","ip":"192.0.2.1","method":"GET","path":"/health","status":200}\n'
        run, report = self.run_audit("--api", "-", "--log-id", "stdin-test", "--skip-linux", "--skip-docker", input_text=raw)
        events = list(read_records(run / "evidence/events.jsonl"))
        self.assertEqual(events[0]["log_id"], "stdin-test")
        self.assertEqual(report["audit_integrity"]["status"], "VALID")

    def test_docker_invalid_input_does_not_mask_log_audit(self):
        bad = self.write("bad-docker.json", "not json")
        run, report = self.run_audit("--demo", "--skip-linux", "--docker-inspect", bad, expected=2)
        self.assertEqual(report["status"], "incomplete")
        self.assertEqual(report["audit_integrity"]["status"], "VALID")
        self.assertTrue((run / "evidence/audit.jsonl").exists())

    def test_findings_exit_code_is_optional(self):
        _, report = self.run_audit("--demo", "--skip-linux", "--fail-on-findings", expected=1)
        self.assertGreater(report["summary"]["security_findings"]["FAIL"], 0)

class ComposeTests(PrivateTestCase):
    def test_static_compose_policy(self):
        # A simple offline guardrail, not a Compose parser or a runtime test.
        text = (ROOT / "compose.yaml").read_text()
        for required in ("pull_policy: never", "privileged: false", "read_only: true",
                         "network_mode: none", "cap_drop:", "- ALL", "no-new-privileges:true",
                         "pids_limit:", "mem_limit:", "cpus:", "create_host_path: false"):
            self.assertIn(required, text)
        self.assertNotIn("docker.sock", text)
        self.assertNotIn("privileged: true", text)
        self.assertNotRegex(text, r"(?m)^\s+ports:")
        self.assertIn("!main.py", (ROOT / ".dockerignore").read_text())

class DockerRuntimeTests(PrivateTestCase):
    def unavailable(self, message):
        if REQUIRE_DOCKER_RUNTIME:
            self.fail(message)
        self.skipTest(message)

    def test_real_compose_demo(self):
        """Run the real isolated demo only if a local engine and image already exist."""
        if not shutil.which("docker"):
            self.unavailable("Docker CLI unavailable")
        if os.geteuid() == 0 or os.getgid() == 0:
            self.unavailable("Run the demo from an authorized non-root Docker user")
        socket_path = os.environ.get("CWAUDIT_DOCKER_SOCKET", "/var/run/docker.sock")
        try:
            available = Path(socket_path).is_absolute() and stat.S_ISSOCK(Path(socket_path).stat().st_mode)
        except OSError:
            available = False
        if not available:
            self.unavailable("Local Docker Unix socket unavailable")
        env = os.environ.copy()
        for key in ("DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_TLS", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH"):
            env.pop(key, None)
        docker = ["docker", "--host", "unix://" + socket_path]
        for args in (["compose", "version"], ["image", "inspect", "cwaudit:local"]):
            result = subprocess.run(docker + args, capture_output=True, env=env, timeout=30)
            if result.returncode:
                self.unavailable("Local Compose or preloaded cwaudit:local image unavailable")
        env.update(CWAUDIT_DEMO_ROOT=str(self.directory), CWAUDIT_DOCKER_SOCKET=socket_path)
        result = subprocess.run(["/bin/bash", str(ROOT / "demo.sh")], cwd=ROOT, env=env,
                                text=True, capture_output=True, timeout=400)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        match = re.search(r"^DEMO_DIR=(.+)$", result.stdout, re.M)
        self.assertIsNotNone(match)
        demo = Path(match.group(1))
        reports = list((demo / "output").glob("run-*/security_report.json"))
        self.assertEqual(len(reports), 1)
        report = json.loads(reports[0].read_text())
        self.assertEqual(report["audit_integrity"]["record_count"], 21)
        self.assertEqual(report["audit_integrity"]["status"], "VALID")
        actual = load_snapshot(demo / "input/live.json")
        containers, errors = unpack_snapshot(actual)
        self.assertEqual(len(containers), 2)
        self.assertFalse(errors)
        for container in containers:
            host = container["HostConfig"]
            self.assertIs(host["Privileged"], False)
            self.assertIs(host["ReadonlyRootfs"], True)
            self.assertEqual(host["NetworkMode"], "none")
            self.assertIn("ALL", host["CapDrop"])
            self.assertTrue(container["Config"]["User"].split(":")[0].isdigit())
            self.assertNotEqual(int(container["Config"]["User"].split(":")[0]), 0)
            self.assertFalse(any("docker.sock" in str(m) for m in container.get("Mounts", [])))

GROUPS = {
    "parser": ParserTests, "anomaly": AnomalyTests, "secure-io": SecureIOTests,
    "audit": AuditTests, "docker": DockerTests, "linux": LinuxTests,
    "report": ReportTests, "integration": IntegrationTests,
    "compose": ComposeTests, "docker-runtime": DockerRuntimeTests,
}

# Help descriptions follow the actual test groups; the counts are discovered
# from unittest so adding or removing a test does not make the menu stale.
GROUP_HELP = {
    "parser": "SSH/Nginx/API parsing, timestamps, privacy and event identity",
    "anomaly": "Fast/slow attacks, policy, thresholds and event correlation",
    "secure-io": "File permissions, exclusive writes, symlinks and strict JSON",
    "audit": "SHA-256 chain, checkpoint, modification and deletion detection",
    "docker": "Container isolation snapshots and mocked local collection (no daemon)",
    "linux": "Bash syntax, local read-only checks, SUID/SGID and TSV handling",
    "report": "JSON/Markdown consistency, escaping and protected output",
    "integration": "End-to-end CLI, sample logs, failure handling and reports",
    "compose": "Static checks of offline Compose isolation settings",
    "docker-runtime": "Real local Compose demo (requires Docker and a preloaded image)",
}


def build_help(loader):
    rows = []
    total = 0
    for group, cls in GROUPS.items():
        count = len(loader.getTestCaseNames(cls))
        total += count
        rows.append(f"  {group:<15} {count:>2}  {GROUP_HELP.get(group, cls.__name__)}")
    groups = "\n".join(rows)

    return f"""TEST GROUPS ({len(GROUPS)} groups, {total} tests):
  all              {total:>2}  Select every group (default when no selector is given)
{groups}

EXAMPLES:
  python3 test_system.py
  python3 test_system.py all --quiet
  python3 test_system.py parser anomaly audit
  python3 test_system.py linux secure-io report
  python3 test_system.py docker compose
  python3 test_system.py integration
  python3 test_system.py ParserTests.test_api_duplicate_keys
  python3 test_system.py --list
  python3 test_system.py docker-runtime

SELECTION:
  Combine group names or exact ClassName.test_method selectors.
  Repeated/overlapping selections run each test only once.
  --list prints all valid groups and exact test method selectors, then exits.
  By default, each test name and result is printed. --quiet uses compact output.

OFFLINE AND SAFETY:
  Standard library Python and local Linux utilities; no pip or external API.
  Tests use synthetic logs, fixtures and private temporary directories.
  Linux tests read selected settings on the current host without changing them.
  The docker group uses fixtures/mocks; compose checks configuration text only.
  Run from the host project directory, not inside the demo audit container.

REAL DOCKER RUNTIME:
  The docker-runtime group starts and cleans up a separate local Compose demo.
  Requires an authorized non-root user, local Docker Unix socket, Compose,
  and the already available cwaudit:local image. No automatic pull/build.
  CWAUDIT_DOCKER_SOCKET can specify a different absolute local Unix socket path
  (default: /var/run/docker.sock).
  When running all/default, unavailable prerequisites cause this test to SKIP.
  Explicitly selecting docker-runtime or its test method makes missing
  prerequisites a test failure instead of a skip. If available, it runs even
  during the default/all selection.

EXIT CODES:
  0  Selected tests passed (unavailable optional runtime test may be skipped).
  1  At least one test failed or raised an error.
  2  Invalid command-line arguments or unknown test selector.
"""


def main(argv=None):
    global REQUIRE_DOCKER_RUNTIME
    loader = unittest.TestLoader()
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog=build_help(loader),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "selectors", nargs="*", metavar="SELECTOR",
        help="all, one or more group names, or exact ClassName.test_method names",
    )
    parser.add_argument("--list", action="store_true",
                        help="List all groups and test methods without running any tests")
    parser.add_argument("--quiet", action="store_true",
                        help="Compact unittest output; failures, errors and summary remain visible")
    args = parser.parse_args(argv)
    available = {}
    for group, cls in GROUPS.items():
        for name in loader.getTestCaseNames(cls):
            available[f"{cls.__name__}.{name}"] = (group, cls, name)
    if args.list:
        for group in GROUPS:
            print(group)
            for name, (owner, _, _) in available.items():
                if owner == group:
                    print("  " + name)
        return 0
    selected = []
    if not args.selectors or "all" in args.selectors:
        selected.extend(available)
    for selector in args.selectors:
        if selector == "all":
            continue
        if selector in GROUPS:
            selected.extend(name for name, (owner, _, _) in available.items() if owner == selector)
        elif selector in available:
            selected.append(selector)
        else:
            parser.error(f"Unknown test selector {selector!r}; use --list")
    REQUIRE_DOCKER_RUNTIME = any(s == "docker-runtime" or s.startswith("DockerRuntimeTests.")
                                 for s in args.selectors)
    suite = unittest.TestSuite()
    for name in dict.fromkeys(selected):
        _, cls, method = available[name]
        suite.addTest(cls(method))
    result = unittest.TextTestRunner(verbosity=1 if args.quiet else 2).run(suite)
    return 0 if result.wasSuccessful() else 1

if __name__ == "__main__":
    sys.exit(main())
