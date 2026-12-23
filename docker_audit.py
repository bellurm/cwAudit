#!/usr/bin/env python3
"""Read-only Docker configuration audit; no Docker SDK, registry, or remote daemon."""

import argparse
import ipaddress
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
from datetime import datetime, timezone

from secure_io import canonical_json, private_output, unique_keys

MAX_SNAPSHOT = 32 * 1024 * 1024
HOST_FIELDS = (
    "Privileged", "CapAdd", "CapDrop", "SecurityOpt", "ReadonlyRootfs",
    "NetworkMode", "PidMode", "IpcMode", "UTSMode", "UsernsMode", "CgroupnsMode",
    "Binds", "Mounts", "PortBindings", "PublishAllPorts", "Devices",
    "DeviceRequests", "DeviceCgroupRules", "Memory", "NanoCpus", "CpuQuota",
    "CpuPeriod", "CpusetCpus", "PidsLimit", "OomKillDisable",
)
DANGEROUS_CAPS = {
    "ALL", "SYS_ADMIN", "SYS_MODULE", "SYS_RAWIO", "SYS_PTRACE", "NET_ADMIN",
    "DAC_READ_SEARCH", "DAC_OVERRIDE", "BPF", "PERFMON", "CHECKPOINT_RESTORE",
    "SYS_BOOT", "MKNOD",
}
# Paths whose exposure (even read-only) can undermine host isolation.
SENSITIVE_TREES = ("/etc", "/proc", "/sys", "/dev", "/run", "/var/run",
                   "/var/lib/docker", "/var/lib/containerd", "/root")
SOCKET_NAMES = {"docker.sock", "containerd.sock", "crio.sock", "podman.sock"}

def utc_now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

def strict_json(text):
    """Docker and fixtures may contain arrays; reject duplicate keys/nonfinite numbers."""
    value = json.loads(text, object_pairs_hook=unique_keys)
    canonical_json(value)
    return value

def sanitize_inspect(item):
    """Retain only audit-relevant fields, never Env, Args, labels or log driver config."""
    if not isinstance(item, dict):
        raise ValueError("Inspect entry must be an object")
    if not any(isinstance(item.get(k), str) and item[k] for k in ("Id", "Name")):
        raise ValueError("Inspect entry has no container identity")
    result = {k: item[k] for k in ("Id", "Name", "AppArmorProfile", "ProcessLabel")
              if k in item}
    for section, fields in (
        ("Config", ("User",)), ("HostConfig", HOST_FIELDS),
        ("State", ("Running", "Status")), ("NetworkSettings", ("Ports",)),
    ):
        value = item.get(section)
        if isinstance(value, dict):
            result[section] = {k: value[k] for k in fields if k in value}
    # Top-level Mounts contains resolved mount metadata after container creation.
    if "Mounts" in item:
        mounts = item["Mounts"]
        result["Mounts"] = [
            {k: m[k] for k in ("Type", "Source", "Destination", "RW", "Propagation")
             if k in m} if isinstance(m, dict) else None
            for m in mounts
        ] if isinstance(mounts, list) else mounts
    # HostConfig.Mounts and Devices are filtered too: don't export opaque options.
    host = result.get("HostConfig", {})
    if isinstance(host.get("Mounts"), list):
        host["Mounts"] = [
            {k: m[k] for k in ("Type", "Source", "Target", "ReadOnly") if k in m}
            if isinstance(m, dict) else None for m in host["Mounts"]
        ]
    if isinstance(host.get("DeviceRequests"), list):
        host["DeviceRequests"] = [
            {k: d[k] for k in ("Driver", "Count", "DeviceIDs", "Capabilities") if k in d}
            if isinstance(d, dict) else None for d in host["DeviceRequests"]
        ]
    return result

def load_snapshot(path):
    """Read an explicit local evidence file, not a remote URL or a symlink."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("Docker snapshot must be a regular file")
        with os.fdopen(fd, "rb") as stream:
            fd = None
            data = stream.read(MAX_SNAPSHOT + 1)
    finally:
        if fd is not None:
            os.close(fd)
    if len(data) > MAX_SNAPSHOT:
        raise ValueError("Docker snapshot exceeds 32 MiB limit")
    return strict_json(data.decode("utf-8"))

def unpack_snapshot(data):
    """Accept original docker inspect arrays or our versioned sanitized snapshots."""
    errors = []
    if isinstance(data, dict) and "containers" in data:
        if type(data.get("schema_version")) is not int or data["schema_version"] != 1:
            raise ValueError("Unsupported Docker snapshot schema")
        entries = data["containers"]
        errors = data.get("errors", [])
        if not isinstance(errors, list) or any(not isinstance(e, str) for e in errors):
            raise ValueError("Invalid Docker collection errors")
    elif isinstance(data, dict):
        entries = [data]
    else:
        entries = data
    if not isinstance(entries, list):
        raise ValueError("Expected a Docker inspect object or list")
    # A damaged entry must not erase other inspect records in the same snapshot.
    sanitized = []
    errors = list(errors)
    for index, item in enumerate(entries, 1):
        try:
            sanitized.append(sanitize_inspect(item))
        except ValueError as error:
            errors.append(f"Inspect entry {index}: {error}")
    return sanitized, errors

def docker_command(socket_path, args, timeout=30):
    """Use an explicit local Unix socket; ignore remote Docker contexts/hosts."""
    path = Path(socket_path)
    if not path.is_absolute() or not stat.S_ISSOCK(path.stat().st_mode):
        raise ValueError("Docker socket must be an existing local Unix socket")
    env = os.environ.copy()
    for key in ("DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_TLS_VERIFY",
                "DOCKER_CERT_PATH", "DOCKER_TLS"):
        env.pop(key, None)
    try:
        result = subprocess.run(
            ["docker", "--host", "unix://" + str(path), *args],
            env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, timeout=timeout, check=False,
        )
    except subprocess.TimeoutExpired:
        raise RuntimeError("Docker command timed out") from None
    if result.returncode:
        # Daemon diagnostic output can contain sensitive paths/configuration.
        raise RuntimeError(f"Docker {args[0]} failed (exit {result.returncode})")
    if len(result.stdout) > MAX_SNAPSHOT:
        raise ValueError("Docker command output exceeds 32 MiB limit")
    return result.stdout.decode("utf-8")

def collect_local(socket_path="/var/run/docker.sock", containers=()):
    """Read local Docker metadata only. Keep partial inventory and mark its errors."""
    snapshot = {"schema_version": 1, "collected_at": utc_now(),
                "containers": [], "errors": []}
    try:
        ids = list(containers) or docker_command(
            socket_path, ["ps", "-aq", "--no-trunc"]
        ).splitlines()
        # Accept IDs only: no option injection, container name ambiguity or remote URIs.
        if any(not re.fullmatch(r"[0-9a-f]{12,64}", item) for item in ids):
            raise ValueError("Expected Docker container IDs (12–64 lowercase hex digits)")
        for item in dict.fromkeys(ids):
            try:
                raw = strict_json(docker_command(
                    socket_path, ["inspect", "--type", "container", item]
                ))
                if not isinstance(raw, list) or len(raw) != 1:
                    raise ValueError("Unexpected Docker inspect result")
                entry = sanitize_inspect(raw[0])
                if not isinstance(entry.get("Id"), str) or not entry["Id"].startswith(item):
                    raise ValueError("Docker inspect returned a different container")
                snapshot["containers"].append(entry)
            except (OSError, ValueError, RuntimeError, RecursionError) as error:
                snapshot["errors"].append(f"Container {item}: {error}")
    except (OSError, ValueError, RuntimeError, RecursionError) as error:
        snapshot["errors"].append(f"Local Docker inventory: {error}")
    return snapshot

def audit_snapshot(data, provenance="imported Docker inspect"):
    """Return PASS/WARN/FAIL/UNKNOWN configuration findings; no runtime proof."""
    entries, errors = unpack_snapshot(data)
    findings = []

    def emit(status, check, evidence, recommendation, target="inventory"):
        findings.append({"domain": "docker", "target": target, "origin": provenance,
                         "status": status, "check_id": "docker." + check,
                         "evidence": evidence, "recommendation": recommendation})

    for error in errors:
        emit("UNKNOWN", "collection", error, "Review local collection permissions and completeness.")
    if not entries:
        emit("UNKNOWN", "inventory", "No container metadata available" if errors else
             "No containers in this snapshot",
             "No isolation conclusion can be drawn from an empty inventory.")
        return findings

    seen = set()
    for index, item in enumerate(entries, 1):
        cid = item.get("Id")
        name = item.get("Name")
        label = (name.lstrip("/") if isinstance(name, str) and name else f"entry-{index}")
        if isinstance(cid, str) and cid:
            label += f" [{cid[:12]}]"
            if cid in seen:
                emit("UNKNOWN", "duplicate", "Duplicate container ID in input",
                     "Review snapshot provenance; this entry is still evaluated.", label)
            seen.add(cid)
        target = label
        host = item.get("HostConfig", {})
        config = item.get("Config", {})
        state = item.get("State", {})
        network = item.get("NetworkSettings", {})

        def row(status, check, evidence, recommendation):
            emit(status, check, evidence, recommendation, target)

        def bool_check(key, expected, check, recommendation, bad="WARN"):
            value = host.get(key)
            if type(value) is not bool:
                row("UNKNOWN", check, f"{key} unavailable or invalid", recommendation)
            else:
                row("PASS" if value == expected else bad, check,
                    f"{key}={str(value).lower()}", recommendation)

        def string_list(key):
            if key not in host:
                return None
            value = host[key]
            if value is None:
                return []
            if isinstance(value, list) and all(isinstance(x, str) for x in value):
                return value
            return None

        def object_list(key):
            if key not in host:
                return None
            value = host[key]
            if value is None:
                return []
            if isinstance(value, list) and all(isinstance(x, dict) for x in value):
                return value
            return None

        row("UNKNOWN", "scope",
            f"Inspect configuration snapshot; State.Running={state.get('Running', 'unavailable')}",
            "Configuration only; effective process identity, kernel enforcement and reachability are not proven.")
        bool_check("Privileged", False, "privileged", "Avoid privileged containers.", "FAIL")
        bool_check("ReadonlyRootfs", True, "rootfs", "Prefer a read-only root filesystem.")

        user = config.get("User")
        if not isinstance(user, str):
            row("UNKNOWN", "user", "Config.User unavailable", "Set and verify an explicit numeric non-root UID.")
        else:
            uid, _, group = user.partition(":")
            if uid in ("", "root") or (uid.isascii() and uid.isdecimal() and not uid.strip("0")):
                row("FAIL", "user", "Configured default/root UID", "Run under an explicit non-root UID.")
            elif uid.isascii() and uid.isdecimal():
                row("PASS", "user", f"Configured numeric UID {uid}", "Verify the effective process UID separately.")
            else:
                row("UNKNOWN", "user", "Named user; numeric UID not resolved",
                    "Resolve the name inside the image and verify effective UID.")
            if group == "root" or (group and group.isascii() and group.isdecimal() and not group.strip("0")):
                row("WARN", "group", "Configured root group", "Use a dedicated non-root GID.")

        add, drop = string_list("CapAdd"), string_list("CapDrop")
        if add is None:
            row("UNKNOWN", "cap_add", "CapAdd unavailable", "Review explicitly granted Linux capabilities.")
        else:
            caps = {c.upper().removeprefix("CAP_") for c in add}
            row("FAIL" if caps & DANGEROUS_CAPS else "WARN" if caps else "PASS", "cap_add",
                f"Explicit additions: {', '.join(sorted(caps)) or 'none'}",
                "Grant only capabilities required by the workload.")
        if drop is None:
            row("UNKNOWN", "cap_drop", "CapDrop unavailable", "Review capability removal.")
        else:
            all_dropped = "ALL" in {c.upper() for c in drop}
            row("PASS" if all_dropped else "WARN", "cap_drop",
                "ALL explicitly dropped" if all_dropped else "Default capability set not fully dropped",
                "Prefer cap_drop: [ALL]; review explicit additions independently.")

        opts = string_list("SecurityOpt")
        if opts is None:
            for check in ("no_new_privileges", "seccomp", "selinux"):
                row("UNKNOWN", check, "SecurityOpt unavailable", "Review configured security options.")
        else:
            # Docker accepts colon or equals for many security options.
            normalized = [o.lower().replace(":", "=", 1) if "=" not in o else o.lower()
                          for o in opts]
            nnp = any(o in ("no-new-privileges", "no-new-privileges=true",
                            "no-new-privileges=1") for o in normalized)
            nnp_conflict = any(o.startswith("no-new-privileges=") and
                               o not in ("no-new-privileges=true", "no-new-privileges=1")
                               for o in normalized)
            row("PASS" if nnp and not nnp_conflict else "WARN", "no_new_privileges",
                "Explicitly enabled in configuration" if nnp and not nnp_conflict else
                "Not explicitly enabled or conflicting options",
                "Enable no-new-privileges unless the workload has a justified exception.")
            seccomp = [o for o in normalized if o.startswith("seccomp=")]
            if "seccomp=unconfined" in seccomp:
                row("FAIL", "seccomp", "Seccomp explicitly unconfined", "Use Docker's default or a reviewed profile.")
            else:
                row("UNKNOWN", "seccomp",
                    "Custom profile configured; content not evaluated" if seccomp else
                    "No unconfined override observed; engine default/enforcement not verified",
                    "Verify the effective seccomp profile on the host.")
            label_disabled = any(o == "label=disable" or o == "label=disable=true" for o in normalized)
            process_label = item.get("ProcessLabel")
            row("WARN" if label_disabled else "PASS" if isinstance(process_label, str) and process_label else "UNKNOWN",
                "selinux", "Label confinement disabled" if label_disabled else
                "Process label present in inspect" if isinstance(process_label, str) and process_label else
                "SELinux label not reported", "Verify the applicable host LSM and enforcement.")
        apparmor = item.get("AppArmorProfile")
        explicit_unconfined = opts is not None and any(
            option.lower() in ("apparmor=unconfined", "apparmor:unconfined") for option in opts
        )
        if explicit_unconfined:
            row("FAIL", "apparmor", "AppArmor explicitly unconfined", "Use a reviewed confinement profile.")
        elif not isinstance(apparmor, str) or not apparmor:
            row("UNKNOWN", "apparmor", "AppArmor profile not reported", "Verify the applicable host LSM.")
        elif apparmor.lower() == "unconfined":
            row("FAIL", "apparmor", "AppArmor unconfined", "Use a reviewed confinement profile.")
        else:
            row("PASS", "apparmor", f"Profile reported: {apparmor}", "Verify host profile enforcement separately.")

        for key, check, good in (
            ("NetworkMode", "network_namespace", {"none"}),
            ("PidMode", "pid_namespace", {"", "private"}),
            ("IpcMode", "ipc_namespace", {"", "private", "none"}),
            ("UTSMode", "uts_namespace", {"", "private"}),
            ("CgroupnsMode", "cgroup_namespace", {"private"}),
        ):
            mode = host.get(key)
            if not isinstance(mode, str):
                row("UNKNOWN", check, f"{key} unavailable", "Review namespace isolation.")
            else:
                status = "FAIL" if mode == "host" else "PASS" if mode in good else "WARN"
                row(status, check, f"{key}={mode or 'default'}",
                    "Use an isolated namespace; offline demo requires network_mode: none.")
        userns = host.get("UsernsMode")
        row("WARN" if userns == "host" else "UNKNOWN", "user_namespace",
            "Host user namespace requested" if userns == "host" else
            "Default or configured user namespace; UID mappings not verified",
            "Review daemon rootless/userns-remap configuration and actual UID mapping.")

        mounts = item.get("Mounts")
        if not isinstance(mounts, list):
            row("UNKNOWN", "mounts", "Resolved Mounts unavailable", "Inspect mount sources, destinations and access modes.")
        elif not mounts:
            row("WARN" if host.get("Binds") or host.get("Mounts") else "PASS", "mounts",
                "No resolved mounts; configured mounts require review" if host.get("Binds") or host.get("Mounts")
                else "No resolved mounts reported", "Verify configuration at container creation/runtime.")
        else:
            for mount in mounts:
                if not isinstance(mount, dict):
                    row("UNKNOWN", "mount", "Malformed mount entry", "Review the original inspect data.")
                    continue
                src, dst, kind, rw = (mount.get(k) for k in ("Source", "Destination", "Type", "RW"))
                if not isinstance(kind, str) or not isinstance(dst, str) or type(rw) is not bool:
                    row("UNKNOWN", "mount", "Incomplete mount metadata", "Review resolved mount access.")
                    continue
                src = src if isinstance(src, str) else ""
                normalized_src = os.path.normpath("/" + src.lstrip("/")) if src.startswith("/") else src
                dest = PurePosixPath(dst)
                socket = (dest.name in SOCKET_NAMES or PurePosixPath(src).name in SOCKET_NAMES)
                critical = kind == "bind" and (
                    normalized_src in ("/", "/home") or any(normalized_src == p or
                    normalized_src.startswith(p + "/") or p.startswith(normalized_src + "/")
                    for p in SENSITIVE_TREES))
                evidence = f"{kind}: {src or '(no host source)'} -> {dst} ({'rw' if rw else 'ro'})"
                if socket or critical:
                    row("FAIL", "mount_sensitive", evidence, "Remove or isolate sensitive host mounts; read-only does not neutralize a control socket.")
                elif kind == "bind" and not src.startswith("/"):
                    row("UNKNOWN", "mount", evidence, "Resolve the host bind source.")
                elif kind == "bind" and rw:
                    row("WARN", "mount", evidence, "Confirm writable host path is narrowly scoped and necessary.")
                elif kind == "volume":
                    row("UNKNOWN", "mount", evidence, "Volume driver backing options and actual contents were not inspected.")
                elif kind in ("bind", "tmpfs"):
                    row("PASS", "mount", evidence, "No sensitive source detected by path heuristic; review contents and propagation.")
                else:
                    row("UNKNOWN", "mount", evidence, "Review unfamiliar mount type.")
                if mount.get("Propagation") in ("shared", "rshared"):
                    row("WARN", "mount_propagation", evidence, "Avoid shared mount propagation unless required.")

        if isinstance(mounts, list):
            resolved = {m.get("Destination") for m in mounts
                        if isinstance(m, dict) and isinstance(m.get("Destination"), str)}
            configured = set()
            binds = host.get("Binds")
            if isinstance(binds, list):
                for bind in binds:
                    if isinstance(bind, str):
                        parts = bind.split(":")
                        configured.add(parts[1] if len(parts) > 1 else parts[0])
            requested = host.get("Mounts")
            if isinstance(requested, list):
                configured.update(m["Target"] for m in requested
                                  if isinstance(m, dict) and isinstance(m.get("Target"), str))
            for missing in sorted(configured - resolved):
                row("UNKNOWN", "mount_unresolved", f"Configured mount target not resolved: {missing}",
                    "Inspect the created container and reconcile configured/resolved mounts.")

        # Configured and observed publications are both relevant. Null values
        # in NetworkSettings.Ports mean exposed but not published.
        publications = set()
        port_fields_valid = True
        for container, key, required in ((host, "PortBindings", True), (network, "Ports", False)):
            if key not in container:
                if required:
                    port_fields_valid = False
                continue
            bindings = container[key]
            if bindings is None:
                continue
            if not isinstance(bindings, dict):
                port_fields_valid = False
                continue
            for port, values in bindings.items():
                if values is None:
                    continue
                if not isinstance(values, list):
                    port_fields_valid = False
                    continue
                for mapping in values:
                    if not isinstance(mapping, dict) or not isinstance(mapping.get("HostIp", ""), str) or not isinstance(mapping.get("HostPort", ""), str):
                        port_fields_valid = False
                        continue
                    publications.add((port, mapping.get("HostIp", ""), mapping.get("HostPort", "")))
        publish_all = host.get("PublishAllPorts")
        if publish_all is True:
            row("WARN", "publish_all", "PublishAllPorts=true", "Publish only explicitly required ports.")
        for port, ip, host_port in sorted(publications):
            try:
                loopback = bool(ip) and ipaddress.ip_address(ip).is_loopback
            except ValueError:
                loopback = False
            row("WARN", "published_port", f"{ip or '*'}:{host_port or '(dynamic)'} -> {port}"
                + (" (loopback)" if loopback else ""),
                "Offline baseline publishes no ports; review host binding and firewall.")
        if not port_fields_valid or type(publish_all) is not bool:
            row("UNKNOWN", "ports", "Port publication metadata incomplete", "Review original inspect data.")
        elif not publications and not publish_all:
            row("PASS", "ports", "No configured/observed published ports in inspected fields",
                "Does not prove lack of reachability via other network modes.")

        for key in ("Devices", "DeviceRequests"):
            values = object_list(key)
            row("UNKNOWN" if values is None else "WARN" if values else "PASS", key.lower(),
                f"{key} unavailable" if values is None else f"{key}: {len(values)} configured",
                "Review host-device access and workload requirements.")
        rules = string_list("DeviceCgroupRules")
        row("UNKNOWN" if rules is None else "WARN" if rules else "PASS", "device_cgroup_rules",
            "DeviceCgroupRules unavailable" if rules is None else f"{len(rules)} explicit device rules",
            "Avoid broad device permissions.")
        for key, check in (("Memory", "memory_limit"), ("PidsLimit", "pids_limit")):
            value = host.get(key)
            row("UNKNOWN" if type(value) is not int else "PASS" if value > 0 else "WARN", check,
                f"{key}={value}" if type(value) is int else f"{key} unavailable",
                "Set a workload-appropriate finite resource limit.")
        nano, quota = host.get("NanoCpus"), host.get("CpuQuota")
        if (type(nano) is int and nano > 0) or (type(quota) is int and quota > 0):
            row("PASS", "cpu_limit", f"NanoCpus={nano}, CpuQuota={quota}", "Review effective CPU quota.")
        elif type(nano) is int and type(quota) is int:
            row("WARN", "cpu_limit", "No finite CPU quota in inspected fields", "Set an appropriate CPU limit.")
        else:
            row("UNKNOWN", "cpu_limit", "CPU quota metadata incomplete", "Review NanoCpus/CpuQuota.")
        bool_check("OomKillDisable", False, "oom_kill", "Avoid disabling OOM protection.")
    return findings

def write_json(path, value):
    with private_output(path) as stream:
        json.dump(value, stream, indent=2, ensure_ascii=True, allow_nan=False)
        stream.write("\n")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    collect = sub.add_parser("collect", help="Collect sanitized metadata from a local Unix socket")
    collect.add_argument("--socket", default="/var/run/docker.sock")
    collect.add_argument("--container", action="append", default=[], help="Container ID; repeatable")
    collect.add_argument("--output", required=True)
    audit = sub.add_parser("audit", help="Audit a local inspect snapshot")
    audit.add_argument("snapshot")
    audit.add_argument("--output", required=True)
    args = parser.parse_args()
    try:
        if args.command == "collect":
            snapshot = collect_local(args.socket, args.container)
            write_json(args.output, snapshot)
            print(f"Containers={len(snapshot['containers'])} CollectionErrors={len(snapshot['errors'])}")
            return 2 if snapshot["errors"] else 0
        data = load_snapshot(args.snapshot)
        findings = audit_snapshot(data)
        write_json(args.output, findings)
        return 2 if unpack_snapshot(data)[1] else 0
    except (OSError, ValueError, RuntimeError, RecursionError) as error:
        print(f"Docker audit error: {error}", file=sys.stderr)
        return 2

if __name__ == "__main__":
    sys.exit(main())
