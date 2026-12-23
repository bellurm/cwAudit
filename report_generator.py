#!/usr/bin/env python3
"""Generate a detailed JSON + Markdown report from one completed/partial run."""

import argparse
from collections import Counter
import html
import json
from pathlib import Path
import re
import sys
import unicodedata

from secure_io import private_output, read_object

STATUSES = ("PASS", "WARN", "FAIL", "UNKNOWN")
SEVERITIES = ("critical", "high", "medium", "low", "info")
SCHEMA_VERSION = 1


def markdown_text(value):
    """Render untrusted evidence as plain text instead of Markdown/HTML syntax."""
    if isinstance(value, (dict, list)):
        value = json.dumps(value, ensure_ascii=True, sort_keys=True)
    text = str(value if value is not None else "-")
    # Keep data exactly in JSON. Make control/bidi characters visible in Markdown.
    text = "".join(f"\\u{ord(c):04x}" if unicodedata.category(c) in ("Cc", "Cf", "Cs")
                   else c for c in text)
    text = html.escape(text, quote=False).replace("|", "&#124;")
    return re.sub(r"([\\\x60*_\[\]{}()#!~])", r"\\\1", text)


def summarize_findings(findings):
    counts = Counter(item["status"] for item in findings)
    return {status: counts[status] for status in STATUSES}


def make_report(*, run, stages, findings, anomalies, inputs, audit, artifacts, notes):
    """One data model for both formats; never silently drop findings or anomalies."""
    for item in findings:
        if item.get("status") not in STATUSES:
            raise ValueError("Invalid finding status")
        if not all(isinstance(item.get(key), str) for key in (
                "domain", "target", "origin", "check_id", "evidence", "recommendation")):
            raise ValueError("Incomplete finding")
    by_domain = {}
    for domain in sorted({item["domain"] for item in findings}):
        by_domain[domain] = summarize_findings([f for f in findings if f["domain"] == domain])
    by_origin = {}
    for origin in sorted({item["origin"] for item in findings}):
        by_origin[origin] = summarize_findings([f for f in findings if f["origin"] == origin])
    levels = Counter(a.get("severity", "unknown") for a in anomalies)
    rules = Counter(a.get("rule", "unknown") for a in anomalies)
    sources = Counter(a.get("source", "unknown") for a in anomalies)
    # An operational failure is different from a misconfiguration/security finding.
    # UNKNOWN findings also mean coverage is limited even if all commands completed.
    incomplete = any(s["status"] in ("error", "blocked") for s in stages)
    coverage_limited = incomplete or any(f["status"] == "UNKNOWN" for f in findings) or any(
        s["status"] in ("limited", "skipped") for s in stages
    )
    return {
        "schema_version": SCHEMA_VERSION,
        "run": run,
        "status": "incomplete" if incomplete else "completed_with_limitations" if coverage_limited else "completed",
        "summary": {
            "security_findings": summarize_findings(findings),
            "findings_by_domain": by_domain,
            "findings_by_origin": by_origin,
            "anomaly_count": len(anomalies),
            "anomalies_by_severity": {key: levels[key] for key in SEVERITIES}
            | {key: count for key, count in sorted(levels.items()) if key not in SEVERITIES},
            "anomalies_by_rule": dict(sorted(rules.items())),
            "anomalies_by_source": dict(sorted(sources.items())),
            "parsed_events": sum(item.get("parsed", 0) for item in inputs),
            "skipped_log_lines": sum(item.get("skipped", 0) for item in inputs),
            "parse_errors_reported": sum(item.get("errors", 0) for item in inputs),
        },
        "stages": stages,
        "inputs": inputs,
        "security_findings": findings,
        "anomalies": anomalies,
        "audit_integrity": audit,
        "artifacts": artifacts,
        "notes": notes,
    }


def render_markdown(report):
    """Render the same complete findings collection as the machine-readable JSON."""
    esc = markdown_text
    lines = ["# Security audit report", "",
             f"**Run:** {esc(report['run']['id'])}",
             f"**Status:** {esc(report['status'])}",
             f"**Mode:** {esc(report['run']['mode'])}",
             f"**Started (UTC):** {esc(report['run']['started_at'])}",
             f"**Report prepared (UTC):** {esc(report['run']['finished_at'])}",
             f"**Audit target:** {esc(report['run']['target'])}", "",
             "> This report describes a read-only, point-in-time assessment. A completed run is not a guarantee of security.",
             "> PASS applies only to the stated criterion. UNKNOWN is not PASS.", "",
             "## 1. Executive summary", "",
             "| Scope | PASS | WARN | FAIL | UNKNOWN |", "| --- | ---: | ---: | ---: | ---: |"]
    if report["run"]["mode"] == "demo":
        # Insert before the first summary table; fixture FAILs are intentional.
        idx = lines.index("## 1. Executive summary")
        lines[idx:idx] = ["> DEMO: this report contains deliberately insecure synthetic fixtures. "
                          "Fixture failures are not live host findings.", ""]
    summary = report["summary"]
    for domain, counts in summary["findings_by_domain"].items():
        lines.append("| " + esc(domain) + " | " + " | ".join(str(counts[s]) for s in STATUSES) + " |")
    counts = summary["security_findings"]
    lines += ["| **Total** | " + " | ".join(str(counts[s]) for s in STATUSES) + " |", "",
              f"- Normalized events retained in per-input evidence: {summary['parsed_events']}",
              f"- Ignored/skipped log lines: {summary['skipped_log_lines']}",
              f"- Reported parser errors: {summary['parse_errors_reported']}",
              f"- Anomaly findings: {summary['anomaly_count']}",
              f"- Audit integrity: **{esc(report['audit_integrity']['status'])}**", "",
              "### Breakdown by evidence origin", "",
              "Synthetic fixtures and actual collected configuration are distinct evidence sources.", "",
              "| Origin | PASS | WARN | FAIL | UNKNOWN |", "| --- | ---: | ---: | ---: | ---: |"]
    for origin, counts in summary["findings_by_origin"].items():
        lines.append("| " + esc(origin) + " | " + " | ".join(str(counts[s]) for s in STATUSES) + " |")
    lines += ["", "| Anomaly severity | Count |", "| --- | ---: |"]
    for level, count in summary["anomalies_by_severity"].items():
        lines.append(f"| {esc(level)} | {count} |")
    lines += ["", "### Priority findings", "",
              "FAIL indicates a failed selected security criterion; WARN indicates a review item. "
              "UNKNOWN indicates missing evidence, permissions or an unverified scope.", ""]
    priority = [item for item in report["security_findings"] if item["status"] in ("FAIL", "WARN")]
    if not priority:
        lines.append("No FAIL/WARN findings in the available evidence. Review UNKNOWN and incomplete stages below.")
    else:
        lines += ["| Result | Scope / check | Origin | Evidence | Recommended action |", "| --- | --- | --- | --- | --- |"]
        for item in sorted(priority, key=lambda f: 0 if f["status"] == "FAIL" else 1):
            lines.append(f"| {esc(item['status'])} | {esc(item['domain'])}: {esc(item['target'])} / {esc(item['check_id'])} | "
                         f"{esc(item['origin'])} | {esc(item['evidence'])} | {esc(item['recommendation'])} |")

    lines += ["", "## 2. Execution and coverage", "",
              "| Stage | Status | Detail | Evidence files |", "| --- | --- | --- | --- |"]
    for stage in report["stages"]:
        lines.append(f"| {esc(stage['name'])} | {esc(stage['status'])} | {esc(stage['detail'])} | "
                     f"{esc(', '.join(stage.get('artifacts', [])))} |")
    lines += ["", "### Log input inventory", "",
              "| Source | Input / capture | Parsed | Skipped | Errors | State |",
              "| --- | --- | ---: | ---: | ---: | --- |"]
    for item in report["inputs"]:
        lines.append(f"| {esc(item['source'])} | {esc(item['path'])} / {esc(item.get('log_id'))} | "
                     f"{esc(item.get('parsed'))} | {esc(item.get('skipped'))} | {esc(item.get('errors'))} | "
                     f"{esc(item['status'])} |")
    if not report["inputs"]:
        lines.append("| - | No log inputs provided | - | - | - | Not assessed |")

    lines += ["", "## 3. All system and container findings", "",
              "Every finding is preserved in the JSON and in the following tables, including PASS and UNKNOWN.", ""]
    for domain in sorted({f["domain"] for f in report["security_findings"]}):
        lines += [f"### {esc(domain)}", ""]
        group_keys = list(dict.fromkeys((f["target"], f["origin"]) for f in report["security_findings"]
                                      if f["domain"] == domain))
        for target, origin in group_keys:
            lines += [f"#### {esc(target)}", f"Evidence origin: {esc(origin)}", "",
                      "| Result | Check | Evidence | Recommendation |", "| --- | --- | --- | --- |"]
            for item in report["security_findings"]:
                if (item["domain"], item["target"], item["origin"]) != (domain, target, origin):
                    continue
                lines.append(f"| {esc(item['status'])} | {esc(item['check_id'])} | {esc(item['evidence'])} | "
                             f"{esc(item['recommendation'])} |")
            lines.append("")

    lines += ["## 4. Access anomalies", "",
              "Anomalies are probabilistic indicators, not proof of compromise. Times are UTC. "
              "IP addresses and usernames are recorded claims, not proof of identity.", "",
              "| Rule | Count |", "| --- | ---: |"]
    for rule, count in summary["anomalies_by_rule"].items():
        lines.append(f"| {esc(rule)} | {count} |")
    if not report["anomalies"]:
        lines += ["", "No anomaly records available. Check the detector stage and input coverage before drawing conclusions."]
    for i, alert in enumerate(report["anomalies"], 1):
        lines += ["", f"### Anomaly {i}: {esc(alert.get('rule'))}", "",
                  f"- Severity: **{esc(alert.get('severity'))}**",
                  f"- Timestamp / source: {esc(alert.get('timestamp'))} / {esc(alert.get('source'))}",
                  f"- Host / capture / line: {esc(alert.get('hostname'))} / {esc(alert.get('log_id'))} / {esc(alert.get('trigger_line'))}",
                  f"- Client IP / username: {esc(alert.get('ip'))} / {esc(alert.get('username'))}",
                  f"- Trigger event ID: {esc(alert.get('trigger_event_id'))}",
                  f"- Finding event ID: {esc(alert.get('event_id'))}",
                  f"- Group: {esc(alert.get('group'))}", "",
                  "| Evidence field | Value |", "| --- | --- |"]
        for key, value in (alert.get("evidence") or {}).items():
            lines.append(f"| {esc(key)} | {esc(value)} |")
        for key, value in (alert.get("trigger_event") or {}).items():
            lines.append(f"| trigger.{esc(key)} | {esc(value)} |")
    lines += ["", "## 5. Audit log integrity", "",
              "| Field | Value |", "| --- | --- |"]
    for key, value in report["audit_integrity"].items():
        lines.append(f"| {esc(key)} | {esc(value)} |")
    lines += ["", "The SHA-256 chain covers normalized access events and anomaly records. It does not prove "
              "that the original logs were authentic, nor does it independently authenticate this report. "
              "Keep a trusted checkpoint in a separate security domain; co-modification of a local chain "
              "and its checkpoint cannot be ruled out by hashing alone.", "",
              "## 6. Evidence files", "", "| File | Purpose |", "| --- | --- |"]
    for name, purpose in report["artifacts"].items():
        lines.append(f"| {esc(name)} | {esc(purpose)} |")
    lines += ["", "## 7. Limitations and handling", ""]
    lines.extend(f"- {esc(note)}" for note in report["notes"])
    return "\n".join(lines) + "\n"


def write_reports(report, output_dir):
    """Render before publishing; use exclusive private writes for both formats."""
    root = Path(output_dir)
    markdown = render_markdown(report)
    encoded = json.dumps(report, indent=2, ensure_ascii=True, allow_nan=False) + "\n"
    with private_output(root / "security_report.json") as stream:
        stream.write(encoded)
    with private_output(root / "security_report.md") as stream:
        stream.write(markdown)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report_model", help="Existing machine-readable security_report.json")
    parser.add_argument("--output-dir", required=True, help="Existing empty private output directory")
    args = parser.parse_args()
    try:
        with open(args.report_model, encoding="utf-8") as stream:
            model = read_object(stream.read())
        if model.get("schema_version") != SCHEMA_VERSION:
            raise ValueError("Unsupported report schema")
        write_reports(model, args.output_dir)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as error:
        print(f"Report error: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
