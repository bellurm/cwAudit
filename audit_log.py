#!/usr/bin/env python3
"""Create and verify offline, SHA-256 chained JSONL audit snapshots."""

import argparse
import hashlib
import json
import os
import re
import sys

from secure_io import canonical_json, private_output, read_object, record_id, trusted_policy

GENESIS_HASH = "0" * 64
FORMAT_VERSION = 1

def canonical_json(value):
    """Use identical serialization during creation and verification."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False)

def unique_keys(pairs):
    # Reject ambiguous JSON rather than accepting the last duplicate key.
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result

def read_object(text):
    record = json.loads(text, object_pairs_hook=unique_keys)
    if not isinstance(record, dict):
        raise ValueError("Expected a JSON object")
    # Reject NaN, Infinity and numbers that overflow to infinity.
    canonical_json(record)
    return record

def is_hash(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None

def read_records(path):
    """Read regular, owner-controlled JSONL without following symlinks."""
    # Reuse the same safe read helper used for local policy files.
    with trusted_policy(path) as stream:
        for number, line in enumerate(stream, 1):
            try:
                yield read_object(line)
            except (ValueError, OverflowError, RecursionError):
                raise ValueError(f"{path}: invalid JSONL at line {number}") from None

def validate_event(event):
    """Accept the current parser/detector format with a valid event ID."""
    if not isinstance(event, dict):
        raise ValueError("Audit payload must be a JSON object")
    for field in ("timestamp", "source", "event_type"):
        if not isinstance(event.get(field), str) or not event[field]:
            raise ValueError(f"Audit payload missing valid {field}")
    event_id = event.get("event_id")
    if not is_hash(event_id) or event_id != record_id(event):
        raise ValueError("Missing or invalid event_id")
    # An event ID is a content identifier, NOT an authenticated signature.

def calculate_hash(sequence, previous_hash, event):
    """Bind the complete event, position and preceding hash together."""
    body = {
        "sequence": sequence,
        "previous_hash": previous_hash,
        "event": event,
    }
    return hashlib.sha256(canonical_json(body).encode("ascii")).hexdigest()

def create_audit_log(records, output_path, checkpoint_path):
    """Write one new snapshot, then its independent verification reference."""
    if output_path is None or checkpoint_path is None:
        raise ValueError("Audit log and checkpoint paths are required")
    if os.path.abspath(output_path) == os.path.abspath(checkpoint_path):
        raise ValueError("Audit log and checkpoint must be different files")
    # Fail early for existing paths; private_output also enforces exclusive
    # creation at open time, even if a path appears after this check.
    for path in (output_path, checkpoint_path):
        if os.path.lexists(path):
            raise FileExistsError(f"Output already exists: {path}")

    previous_hash = GENESIS_HASH
    count = 0
    with private_output(output_path) as output:
        for event in records:
            validate_event(event)
            count += 1
            current_hash = calculate_hash(count, previous_hash, event)
            record = {
                "sequence": count,
                "previous_hash": previous_hash,
                "event": event,
                "hash": current_hash,
            }
            print(canonical_json(record), file=output)
            # The next record depends on this record's content and position.
            previous_hash = current_hash

    # Only publish the checkpoint after the entire log has been written,
    # synced and sealed. Store a trusted copy separately from the audit log.
    checkpoint = {
        "version": FORMAT_VERSION,
        "record_count": count,
        "final_hash": previous_hash,
    }
    with private_output(checkpoint_path) as output:
        print(canonical_json(checkpoint), file=output)
    return checkpoint

def load_checkpoint(path):
    with trusted_policy(path) as stream:
        checkpoint = read_object(stream.read())
    if (set(checkpoint) != {"version", "record_count", "final_hash"}
            or type(checkpoint["version"]) is not int
            or checkpoint["version"] != FORMAT_VERSION
            or type(checkpoint["record_count"]) is not int
            or checkpoint["record_count"] < 0
            or not is_hash(checkpoint["final_hash"])):
        raise ValueError("Invalid checkpoint format")
    return checkpoint

def verify_audit_log(log_path, checkpoint_path):
    """Raise on any invalid record or mismatch with the trusted checkpoint."""
    checkpoint = load_checkpoint(checkpoint_path)
    previous_hash = GENESIS_HASH
    count = 0

    # Recalculate every link. Never trust the stored hash by itself.
    for count, record in enumerate(read_records(log_path), 1):
        if set(record) != {"sequence", "previous_hash", "event", "hash"}:
            raise ValueError(f"Record {count}: invalid audit record fields")
        if type(record["sequence"]) is not int or record["sequence"] != count:
            raise ValueError(f"Record {count}: sequence mismatch")
        if record["previous_hash"] != previous_hash:
            raise ValueError(f"Record {count}: previous hash mismatch")
        try:
            validate_event(record["event"])
            expected_hash = calculate_hash(count, previous_hash, record["event"])
        except (ValueError, OverflowError, RecursionError):
            raise ValueError(f"Record {count}: invalid event payload") from None
        if record["hash"] != expected_hash:
            raise ValueError(f"Record {count}: record hash mismatch")
        previous_hash = expected_hash

    # A valid prefix is still a valid chain. The trusted count and last hash
    # detect deleted tail records, appended records and recomputed chains.
    if count != checkpoint["record_count"]:
        raise ValueError(f"Record count mismatch: expected {checkpoint['record_count']}, found {count}")
    if previous_hash != checkpoint["final_hash"]:
        raise ValueError("Final hash does not match trusted checkpoint")
    return checkpoint

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)

    create = commands.add_parser("create", help="Chain parsed events and anomaly records")
    create.add_argument("inputs", nargs="+", help="Input JSONL files, in chain order")
    create.add_argument("--output", required=True, help="New audit JSONL file")
    create.add_argument("--checkpoint", required=True, help="New verification reference")

    verify = commands.add_parser("verify", help="Check the complete chain against its reference")
    verify.add_argument("--log", required=True, help="Audit JSONL file")
    verify.add_argument("--checkpoint", required=True, help="Trusted original reference")

    args = parser.parse_args()
    try:
        if args.command == "create":
            records = (event for path in args.inputs for event in read_records(path))
            result = create_audit_log(records, args.output, args.checkpoint)
            print(f"CREATED Records={result['record_count']} FinalHash={result['final_hash']}")
        else:
            result = verify_audit_log(args.log, args.checkpoint)
            print(f"VALID Records={result['record_count']} FinalHash={result['final_hash']}")
    except (OSError, ValueError, OverflowError, RecursionError) as error:
        # No successful integrity verdict without an available, valid reference.
        if args.command == "verify":
            print(f"VERIFY FAILED: {error}", file=sys.stderr)
            return 1
        print(f"CREATE FAILED: {error}", file=sys.stderr)
        return 2
    return 0

if __name__ == "__main__":
    sys.exit(main())
