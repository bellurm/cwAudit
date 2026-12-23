"""Small, offline helpers for evidence identity and private output files."""

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
from contextlib import contextmanager

def canonical_json(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"),
        ensure_ascii=True, allow_nan=False
    )

def unique_keys(pairs):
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

    # Reject NaN, Infinity and overflowing non-finite numbers.
    canonical_json(record)
    return record

def record_id(record):
    """Deterministic SHA-256 ID, excluding the ID itself (not a signature)."""
    fields = {key: value for key, value in record.items() if key != "event_id"}
    canonical = canonical_json(fields)
    return hashlib.sha256(canonical.encode("ascii")).hexdigest()

def normalize_hostname(value):
    """A claimed log-source label, never a proof of device identity."""
    if value is None or value == "-":
        return None
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,253}", value):
        raise ValueError("Invalid source hostname")
    return value.lower()

def normalize_log_id(value):
    if value is None:
        return None
    if not isinstance(value, str) or not value or len(value) > 2048:
        raise ValueError("Invalid log ID")
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ValueError("Invalid log ID")
    return value

def open_directory(path, private=True):
    """Open an existing protected directory without following symlinks."""
    path = Path(path).absolute()
    if ".." in path.parts:
        raise ValueError("Output directory must not contain ..")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open("/", flags)
    try:
        for part in path.parts[1:]:
            next_fd = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        info = os.fstat(fd)
        if private:
            if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
                raise PermissionError("Output directory must be owned by the caller and private (0700)")
        elif info.st_uid not in (0, os.geteuid()) or stat.S_IMODE(info.st_mode) & 0o022:
            raise PermissionError("Policy directory must be owner-controlled and not group/world-writable")
        return fd
    except BaseException:
        os.close(fd)
        raise

@contextmanager
def private_output(path=None):
    """Create at 0600, seal normally completed output at 0400, and sync.

    A caller with the same UID or root can still modify/delete evidence.
    Use a separately protected integrity checkpoint and backups for that threat.
    """
    if path is None:
        yield sys.stdout
        return

    target = Path(path)
    if target.name in ("", ".", ".."):
        raise ValueError("Output must name a new file")
    parent_fd = open_directory(target.parent)
    fd = None
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        fd = os.open(target.name, flags, 0o600, dir_fd=parent_fd)
        os.fchmod(fd, 0o600)
        os.fsync(parent_fd)
        with os.fdopen(fd, "w", encoding="utf-8") as output:
            fd = None  # The file object now owns the descriptor.
            finished = False
            try:
                yield output
                finished = True
            finally:
                output.flush()
                # Read-only after a normally completed write, to discourage
                # accidental editing. Not immutable against the owner/root.
                if finished:
                    os.fchmod(output.fileno(), 0o400)
                os.fsync(output.fileno())
    finally:
        if fd is not None:
            os.close(fd)
        os.close(parent_fd)

@contextmanager
def trusted_policy(path):
    """Read only a regular, non-symlink policy controlled by root or the caller."""
    target = Path(path)
    parent_fd = open_directory(target.parent, private=False)
    fd = None
    try:
        fd = os.open(target.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                     dir_fd=parent_fd)
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.geteuid())
                or stat.S_IMODE(info.st_mode) & 0o022):
            raise PermissionError("Policy must be a regular, owner-controlled file")
        with os.fdopen(fd, "r", encoding="utf-8") as policy:
            fd = None
            yield policy
    finally:
        if fd is not None:
            os.close(fd)
        os.close(parent_fd)
