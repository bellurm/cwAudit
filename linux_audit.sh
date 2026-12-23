#!/bin/bash
# Offline, read-only Linux security audit (Ubuntu/Debian).
set -u
set -o pipefail
export LC_ALL=C
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077

# Local security policy. Extend these only after reviewing the host.
APPROVED_UID0=(root)
APPROVED_SUID=()
SUID_POLICY_CONFIGURED=0
SCAN_ROOT=/
OUTPUT=""
TMP_INVENTORY=""
TMP_CAPTURE=""

# Output contract for our future Python report/CLI: four tab-separated fields.
emit() {
    local evidence recommendation
    evidence=$(printf '%s' "$3" | tr '\000-\037\177' ' ')
    recommendation=$(printf '%s' "$4" | tr '\000-\037\177' ' ')
    printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$evidence" "$recommendation"
}

# Keep diagnostic text separate from machine-readable command output.
capture() {
    local check=$1 rc=0 diagnostic=""
    shift
    OUTPUT=""
    if ! command -v "$1" >/dev/null 2>&1; then
        emit UNKNOWN "$check" "$1 is not available" "Check the installed tools."
        return 1
    fi

    TMP_CAPTURE=$(mktemp) || {
        emit UNKNOWN "$check" "Temporary diagnostic file unavailable" "Review local storage."
        return 1
    }

    # Keep the command in the CLI subprocess group for reliable cancellation.
    OUTPUT=$(timeout --foreground -k 2s 15s "$@" 2>"$TMP_CAPTURE") || rc=$?
    diagnostic=$(<"$TMP_CAPTURE")
    rm -f -- "$TMP_CAPTURE"
    TMP_CAPTURE=""

    if (( rc != 0 )); then
        [[ -n "$diagnostic" ]] || diagnostic=$OUTPUT
        emit UNKNOWN "$check" "Exit $rc: ${diagnostic:0:300}" "Check permissions and command availability."
        return 1
    fi

    if [[ -n "${diagnostic//[[:space:]]/}" ]]; then
        emit UNKNOWN "${check}.diagnostic" "${diagnostic:0:300}" "Command reported diagnostics; results may be incomplete."
        # In particular, do not report an empty inventory as PASS when
        # the command produced only a diagnostic, even with exit status 0.
        if [[ -z "${OUTPUT//[[:space:]]/}" ]]; then
            return 1
        fi
    fi
    return 0
}

# Read literal approved paths, not shell code. An explicit empty list
# approves nothing; no supplied list means authorization is unknown.
load_suid_allowlist() {
    local file=$1 line number=0 policy_text script_dir
    local -a entries=()

    script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P) || return 2

    if ! policy_text=$(python3 -I -c '
import sys

sys.path.insert(0, sys.argv[1])
from secure_io import trusted_policy

try:
    with trusted_policy(sys.argv[2]) as policy:
        content = policy.read()

    if "\x00" in content:
        raise ValueError("NUL byte in allowlist")

    sys.stdout.write(content)

except (OSError, ValueError) as error:
    print(f"Cannot read trusted SUID/SGID allowlist: {error}", file=sys.stderr)
    sys.exit(2)
' "$script_dir" "$file"); then
        return 2
    fi

    mapfile -t entries <<< "$policy_text"
    APPROVED_SUID=()
    for line in "${entries[@]}"; do
        ((number+=1))
        line=${line%$'\r'}
        [[ -z "${line//[[:space:]]/}" || "$line" == \#* ]] && continue
        if [[ "$line" != /* || "$line" =~ [[:cntrl:]] ]]; then
            printf 'Invalid allowlist entry at line %s: use an absolute path.\n' "$number" >&2
            return 2
        fi
        APPROVED_SUID+=("$line")
    done
    SUID_POLICY_CONFIGURED=1
}

is_approved() {
    local target=$1 item
    shift
    for item in "$@"; do
        [[ "$target" == "$item" ]] && return 0
    done
    return 1
}

# 1. SSH configuration
audit_ssh() {
    local key expected actual
    capture ssh.config sshd -T || return
    while read -r key expected; do
        actual=$(awk -v k="$key" 'tolower($1) == tolower(k) {print tolower($2); exit}' <<< "$OUTPUT")
        if [[ -z "$actual" ]]; then
            emit UNKNOWN "ssh.$key" "Setting unavailable" "Review SSH configuration."
        elif [[ "$actual" == "$expected" ]]; then
            emit PASS "ssh.$key" "$key=$actual" "Matches the selected baseline."
        else
            emit WARN "ssh.$key" "$key=$actual; expected=$expected" "Review the SSH access policy before changing it."
        fi
    done <<'POLICY'
permitrootlogin no
passwordauthentication no
kbdinteractiveauthentication no
permitemptypasswords no
pubkeyauthentication yes
x11forwarding no
POLICY
    emit UNKNOWN ssh.context "Global effective configuration only" "Review per-connection Match rules and running daemon overrides."
}

# 2. Listening TCP/UDP ports (no external port scan)
audit_ports() {
    local proto state rx tx endpoint peer process address count=0
    capture network.listeners ss -H -lntu -p || return
    while read -r proto state rx tx endpoint peer process; do
        [[ -n "$proto" ]] || continue
        if [[ "$proto" != tcp && "$proto" != udp ]] || [[ "$endpoint" != *:* ]]; then
            emit UNKNOWN network.listener "Unrecognized socket output" "Review ss output."
            continue
        fi
        ((count+=1))
        address=${endpoint%:*}
        address=${address#[}
        address=${address%]}
        if [[ "$address" == 127.* || "$address" == ::1 ]]; then
            emit PASS network.listener "$proto $endpoint $process (loopback)" "Confirm the service is expected."
        else
            emit WARN network.listener "$proto $endpoint $process" "Review bind address, intended access and firewall."
        fi
    done <<< "$OUTPUT"
    if (( count == 0 )); then
        if [[ -z "${OUTPUT//[[:space:]]/}" ]]; then
            emit PASS network.listeners "No listening TCP/UDP sockets found" "Only the inspected network namespace was checked."
        else
            emit UNKNOWN network.listeners "No parseable listening sockets" "Verify the network namespace and visibility."
        fi
    fi
    emit UNKNOWN network.scope "Only local socket inventory inspected" "External reachability and other namespaces are not verified."
}

# 3. Firewall and access rules
audit_firewall() {
    local line tool found
    if capture firewall.ufw ufw status verbose; then
        found=0
        while IFS= read -r line; do
            case "$line" in
                "Status: active") found=1; emit PASS firewall.ufw "$line" "Verify actual rule coverage." ;;
                "Status: inactive") found=1; emit WARN firewall.ufw "$line" "Another firewall may still be active." ;;
                Default:*"deny (incoming)"*|Default:*"reject (incoming)"*)
                    emit PASS firewall.ufw.default "$line" "Review explicit exceptions." ;;
                Default:*) emit WARN firewall.ufw.default "$line" "Review inbound defaults." ;;
                *"ALLOW"*) emit WARN firewall.ufw.allow "$line" "Review permitted origins and services." ;;
            esac
        done <<< "$OUTPUT"
        (( found )) || emit UNKNOWN firewall.ufw "UFW status not identified" "Review status output."
    fi

    if capture firewall.nft nft -n list ruleset; then
        found=0
        while IFS= read -r line; do
            if [[ "$line" =~ ^[[:space:]]*type[[:space:]]+filter[[:space:]]+hook[[:space:]]+input ]]; then
                found=1
                if [[ "$line" =~ policy[[:space:]]+drop ]]; then
                    emit PASS firewall.nft.policy "$line" "Review explicit exceptions."
                elif [[ "$line" =~ policy[[:space:]]+accept ]]; then
                    emit WARN firewall.nft.policy "$line" "Review preceding rules and other chains."
                else
                    emit UNKNOWN firewall.nft.policy "$line" "Review this input chain."
                fi
            elif [[ "$line" =~ (^|[[:space:]])accept([[:space:]]|\;|$) ]]; then
                emit WARN firewall.nft.allow "$line" "Review this accept rule in its chain context."
            fi
        done <<< "$OUTPUT"
        if (( ! found )); then
            if [[ -z "${OUTPUT//[[:space:]]/}" ]]; then
                emit WARN firewall.nft.policy "Empty nftables ruleset" "No nftables rules found; review other firewall backends."
            else
                emit UNKNOWN firewall.nft.policy "No input base chain identified" "Review the full ruleset."
            fi
        fi
    fi

    for tool in iptables ip6tables; do
        if capture "firewall.$tool" "$tool" -w 2 -S INPUT; then
            found=0
            while IFS= read -r line; do
                case "$line" in
                    '-P INPUT DROP')
                        found=1; emit PASS "firewall.$tool.policy" "$line" "Review explicit exceptions." ;;
                    '-P INPUT ACCEPT')
                        found=1; emit WARN "firewall.$tool.policy" "$line" "Review preceding rules." ;;
                    '-A INPUT '*'-j ACCEPT'*)
                        emit WARN "firewall.$tool.allow" "$line" "Review source and permitted services." ;;
                esac
            done <<< "$OUTPUT"
            (( found )) || emit UNKNOWN "firewall.$tool.policy" "Input policy not identified" "Review the full ruleset."
        fi
    done
    emit UNKNOWN firewall.scope "Policy and candidate allow rules inspected" "Rule ordering, custom chains, forwarding and complete effective reachability need review."
}

# 4. Local UID 0 accounts and critical account/configuration file permissions
audit_root() {
    local user password uid rest count=0 path owner gid mode mask shadow_gid

    shadow_gid=$(awk -F: '$1 == "shadow" { print $3; exit }' /etc/group)
    if [[ -r /etc/passwd ]]; then
        while IFS=: read -r user password uid rest; do
            [[ "$uid" =~ ^0+$ ]] || continue
            ((count+=1))
            if is_approved "$user" "${APPROVED_UID0[@]}"; then
                emit PASS root.uid0 "$user (UID 0)" "Matches the configured account policy."
            else
                emit WARN root.uid0 "$user (UID 0) not in approved list" "Verify authorization before remediation."
            fi
        done < /etc/passwd
        (( count )) || emit UNKNOWN root.uid0 "No local UID 0 account found" "Verify the account database."
    else
        emit UNKNOWN root.uid0 "/etc/passwd unreadable" "Check local account access."
    fi
    emit UNKNOWN root.scope "Local UID 0 accounts only" "Review sudo privileges and external identities separately."

    for path in /etc/passwd /etc/group /etc/shadow /etc/gshadow /etc/sudoers /etc/ssh/sshd_config; do
        if [[ ! -f "$path" || -L "$path" ]]; then
            emit UNKNOWN root.file "$path absent or symlinked" "Verify this path and applicability."
            continue
        fi
        capture root.file stat -c '%u %g %a' -- "$path" || continue
        read -r owner gid mode <<< "$OUTPUT"

        if [[ ! "$owner" =~ ^[0-9]+$ || ! "$gid" =~ ^[0-9]+$ || ! "$mode" =~ ^[0-7]{3,4}$ ]]; then
            emit UNKNOWN root.file "$path metadata unreadable" "Review file metadata."
            continue
        fi
        mask=0022
        [[ "$path" == /etc/shadow || "$path" == /etc/gshadow ]] && mask=0037
        if [[ "$owner" != 0 ]] || (( (8#$mode & mask) != 0 )); then
            emit FAIL root.file "$path uid=$owner gid=$gid mode=$mode" \
                "Verify root ownership and access permissions."

        elif [[ "$path" == /etc/shadow || "$path" == /etc/gshadow ]] \
            && (( (8#$mode & 0040) != 0 )) \
            && [[ "$gid" != 0 && "$gid" != "$shadow_gid" ]]; then

            emit FAIL root.file "$path uid=$owner gid=$gid mode=$mode" \
                "Group-readable credential file has an unexpected group."

        else
            emit PASS root.file "$path uid=$owner gid=$gid mode=$mode" \
                "Selected owner, group and mode checks pass; ACLs not evaluated."
        fi
    done
}

# 5. SUID/SGID inventory and local approval policy
audit_suid() {
    local owner mode path inventory rc=0 count=0
    if (( SUID_POLICY_CONFIGURED )); then
        emit PASS suid.policy "${#APPROVED_SUID[@]} approved path(s) loaded" "Approval is path-based; content and owner policies are not verified."
    else
        emit UNKNOWN suid.policy "No approved-path list supplied" "Provide --suid-allowlist to assess authorization."
    fi
    inventory=$(mktemp) || { emit UNKNOWN suid.scope "Temporary file unavailable" "Review local storage."; return; }
    TMP_INVENTORY=$inventory
    timeout --foreground -k 2s 60s find "$SCAN_ROOT" -xdev -type f -perm /6000 -print0 > "$inventory" 2>/dev/null || rc=$?
    while IFS= read -r -d '' path; do
        ((count+=1))
        if [[ ! -f "$path" || -L "$path" ]]; then
            emit UNKNOWN suid.file "$path changed during inventory" "Recheck file metadata."
            continue
        fi
        if ! capture suid.file stat -c '%u %a' -- "$path"; then
            continue
        fi
        read -r owner mode <<< "$OUTPUT"
        if [[ ! "$owner" =~ ^[0-9]+$ || ! "$mode" =~ ^[0-7]{4}$ ]]; then
            emit UNKNOWN suid.file "$path metadata changed or invalid" "Review file metadata."
        elif (( (8#$mode & 06000) == 0 )); then
            emit UNKNOWN suid.file "$path no longer has SUID/SGID" "Recheck the inventory."
        elif (( (8#$mode & 0022) != 0 )); then
            emit FAIL suid.file "$path uid=$owner mode=$mode" "Review privileged files writable by group/others."
        elif (( ! SUID_POLICY_CONFIGURED )); then
            emit UNKNOWN suid.file "$path uid=$owner mode=$mode (authorization unverified)" "Review inventory and provide an approved-path list."
        elif is_approved "$path" "${APPROVED_SUID[@]}"; then
            emit PASS suid.file "$path uid=$owner mode=$mode" "Path approved; file content integrity not verified."
        else
            emit WARN suid.file "$path uid=$owner mode=$mode (not approved)" "Verify against the local security policy."
        fi
    done < "$inventory"
    rm -f -- "$inventory"
    TMP_INVENTORY=""
    if (( rc != 0 )); then
        emit UNKNOWN suid.scope "Incomplete scan; exit=$rc; files=$count" "Review privileges and scan timeout."
    else
        emit PASS suid.scope "$count file(s) inventoried under $SCAN_ROOT" "Only this filesystem scanned; inspect other mounts separately."
    fi
}

main() {
    local allowlist=""
    while (( $# > 0 )); do
        case "$1" in
            --scan-root)
                if [[ $# -lt 2 || "$2" != /* || ! -d "$2" || -L "$2" ]]; then
                    printf 'Invalid --scan-root: use an existing absolute directory path.\n' >&2
                    return 2
                fi
                SCAN_ROOT=$2
                shift 2
                ;;
            --suid-allowlist)
                if [[ $# -lt 2 || -z "$2" ]]; then
                    printf 'Missing path for --suid-allowlist.\n' >&2
                    return 2
                fi
                allowlist=$2
                shift 2
                ;;
            *)
                printf 'Usage: bash linux_audit.sh [--scan-root /path] [--suid-allowlist /path/to/list]\n' >&2
                return 2
                ;;
        esac
    done

    if [[ -n "$allowlist" ]]; then
        load_suid_allowlist "$allowlist" || return 2
    fi

    trap 'if [[ -n "$TMP_INVENTORY" ]]; then rm -f -- "$TMP_INVENTORY"; fi; if [[ -n "$TMP_CAPTURE" ]]; then rm -f -- "$TMP_CAPTURE"; fi' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    printf 'status\tcheck_id\tevidence\trecommendation\n'
    if (( EUID != 0 )); then
        emit UNKNOWN audit.privileges "Running without root" "Some checks may be incomplete."
    fi
    audit_ssh
    audit_ports
    audit_firewall
    audit_root
    audit_suid
    return 0
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
