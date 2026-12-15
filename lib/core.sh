#!/usr/bin/env sh
# lib/core.sh - runtime primitives for vps-hardening-audit.
#
# Provides: result recording, fixture-aware filesystem/command access,
# OS/tool detection and small POSIX helpers. Nothing in this file performs
# writes to the host: every read goes through vha_path/vha_cmd so that the
# same checks can run against mock fixtures in the test suite.

# ---------------------------------------------------------------------------
# Globals
# ---------------------------------------------------------------------------

VHA_VERSION=${VHA_VERSION:-"0.3.0"}

# When set, all host reads are redirected to this fixture directory.
VHA_FIXTURES=${VHA_FIXTURES:-}

# Root of the mocked filesystem ($VHA_FIXTURES/root). Empty => real host.
VHA_ROOTFS=${VHA_ROOTFS:-}

# Newline / field / record markers used to keep the result set in a single
# shell variable (POSIX sh has no arrays and this tool must stay read-only,
# so no temporary files are used).
VHA_US='@@US@@'
VHA_RS='@@RS@@'
VHA_NL='@@NL@@'

VHA_RESULTS=${VHA_RESULTS:-}

# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

vha_have() {
  command -v "$1" >/dev/null 2>&1
}

vha_is_root() {
  [ "$(id -u 2>/dev/null || echo 1)" = "0" ]
}

vha_now() {
  date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || echo "unknown"
}

vha_user() {
  id -un 2>/dev/null || echo "unknown"
}

# Print a logical path (the path as it would appear on a real host) for a
# possibly fixture-prefixed path.
vha_logical() {
  if [ -n "$VHA_ROOTFS" ]; then
    case "$1" in
      "$VHA_ROOTFS"/*) printf '%s' "${1#"$VHA_ROOTFS"}" ;;
      *) printf '%s' "$1" ;;
    esac
  else
    printf '%s' "$1"
  fi
}

# Resolve a filesystem path. In fixture mode only the fixture tree is
# consulted; a missing fixture behaves exactly like a missing system file.
vha_path() {
  _vp="$1"
  if [ -n "$VHA_ROOTFS" ]; then
    _vp="$VHA_ROOTFS$1"
  fi
  if [ -r "$_vp" ]; then
    printf '%s\n' "$_vp"
    return 0
  fi
  return 1
}

vha_cat() {
  _vpath=$(vha_path "$1") || return 1
  cat "$_vpath" 2>/dev/null
}

# Execute a command, or return its recorded fixture output.
#   vha_cmd <fixture-key> <command> [args...]
# Fixture mode never executes the real command: a missing fixture means the
# command is considered unavailable (127), which callers turn into SKIP.
vha_cmd() {
  _vkey=$1
  shift
  if [ -n "$VHA_FIXTURES" ]; then
    _vfile="$VHA_FIXTURES/cmd/$_vkey.out"
    if [ -f "$_vfile" ]; then
      cat "$_vfile" 2>/dev/null
      return 0
    fi
    return 127
  fi
  vha_have "$1" || return 127
  "$@" 2>/dev/null
}

# "mode owner" for a path. Fixture mode reads fs/permissions.txt, live mode
# uses stat (GNU first, then BSD/macOS).
vha_file_meta() {
  if [ -n "$VHA_FIXTURES" ]; then
    _vmanifest="$VHA_FIXTURES/fs/permissions.txt"
    [ -f "$_vmanifest" ] || return 1
    awk -v p="$1" '
      $1 == p { print $2, $3; found = 1; exit }
      END { if (!found) exit 1 }
    ' "$_vmanifest"
    return $?
  fi
  [ -e "$1" ] || return 1
  if stat -c '%a %U' / >/dev/null 2>&1; then
    stat -c '%a %U' "$1" 2>/dev/null
  elif stat -f '%Lp %Su' / >/dev/null 2>&1; then
    stat -f '%Lp %Su' "$1" 2>/dev/null
  else
    return 1
  fi
}

# Read a sysctl value. Fixture mode reads sysctl.txt, live mode reads the
# kernel interface directly (faster than spawning sysctl(8)).
vha_sysctl_get() {
  if [ -n "$VHA_FIXTURES" ]; then
    _vsysfile="$VHA_FIXTURES/sysctl.txt"
    [ -f "$_vsysfile" ] || return 1
    awk -v k="$1" '
      /^[ \t]*#/ { next }
      {
        line = $0
        idx = index(line, "=")
        if (idx == 0) next
        key = substr(line, 1, idx - 1)
        val = substr(line, idx + 1)
        gsub(/^[ \t]+|[ \t]+$/, "", key)
        gsub(/^[ \t]+|[ \t]+$/, "", val)
        if (key == k) { print val; found = 1; exit }
      }
      END { if (!found) exit 1 }
    ' "$_vsysfile"
    return $?
  fi
  _vkeypath=$(printf '%s' "$1" | tr '.' '/')
  [ -r "/proc/sys/$_vkeypath" ] || return 1
  cat "/proc/sys/$_vkeypath" 2>/dev/null
}

# Parse `docker ps --format '{{.Names}} {{.Ports}}'` output and print
# "port proto host name" for every container port published on all interfaces
# (0.0.0.0, ::, *). Loopback-only publishes are omitted: they are not
# reachable from the network. Container ports are published with Docker's own
# DNAT rules, so this is the only reliable source when the userland proxy is
# disabled and ss(8) sees nothing.
vha_docker_public_ports() {
  printf '%s\n' "${1:-}" | awk '
    {
      line = $0
      gsub(/^[ \t]+|[ \t]+$/, "", line)
      if (line == "") next
      if (tolower(line) ~ /^names[ \t]/) next
      name = line
      sub(/[ \t].*$/, "", name)
      ports = line
      sub(/^[^ \t]+[ \t]*/, "", ports)
      if (ports == "" || ports == line) next
      gsub(/[ \t]+/, "", ports)
      n = split(ports, item, ",")
      for (i = 1; i <= n; i++) {
        if (item[i] !~ /->/) continue
        split(item[i], pair, "->")
        src = pair[1]
        dst = pair[2]
        if (src !~ /:[0-9]+$/) continue
        port = src
        sub(/.*:/, "", port)
        host = src
        sub(/:[0-9]+$/, "", host)
        gsub(/[\[\]]/, "", host)
        if (host != "0.0.0.0" && host != "::" && host != "*" && host != "") continue
        proto = dst
        sub(/.*\//, "", proto)
        key = port "/" proto
        if (key in seen) continue
        seen[key] = 1
        printf "%s %s %s %s\n", port, proto, host, name
      }
    }'
}

vha_os_pretty() {
  _vos=""
  if vha_path /etc/os-release >/dev/null 2>&1; then
    _vos=$(vha_cat /etc/os-release | sed -n 's/^PRETTY_NAME="\{0,1\}\([^"]*\)"\{0,1\}$/\1/p' | head -n 1)
  fi
  if [ -z "$_vos" ] && vha_path /etc/issue >/dev/null 2>&1; then
    _vos=$(vha_cat /etc/issue | head -n 1)
  fi
  [ -n "$_vos" ] || _vos=$(uname -s 2>/dev/null || echo "unknown")
  printf '%s' "$_vos"
}

# Lowercase distribution ID from /etc/os-release (e.g. ubuntu, debian,
# rocky, almalinux, alpine). Falls back to uname on minimal hosts.
vha_os_id() {
  _void=""
  if vha_path /etc/os-release >/dev/null 2>&1; then
    _void=$(vha_cat /etc/os-release | sed -n 's/^ID="\{0,1\}\([^"]*\)"\{0,1\}$/\1/p' | head -n 1)
  fi
  if [ -z "$_void" ] && vha_path /etc/redhat-release >/dev/null 2>&1; then
    case "$(vha_cat /etc/redhat-release)" in
      *AlmaLinux*)   _void="almalinux" ;;
      *Rocky*)       _void="rocky" ;;
      *CentOS*)      _void="centos" ;;
      *Fedora*)      _void="fedora" ;;
      *)             _void="rhel" ;;
    esac
  fi
  if [ -z "$_void" ]; then
    case "$(uname -s 2>/dev/null)" in
      Linux)  _void="linux" ;;
      Darwin) _void="macos" ;;
      *)      _void="unknown" ;;
    esac
  fi
  printf '%s' "$_void" | tr '[:upper:]' '[:lower:]'
}

vha_hostname() {
  if [ -n "$VHA_FIXTURES" ] && [ -f "$VHA_FIXTURES/meta/hostname" ]; then
    head -n 1 "$VHA_FIXTURES/meta/hostname"
    return 0
  fi
  if vha_have hostname; then
    hostname 2>/dev/null
  elif [ -r /etc/hostname ]; then
    head -n 1 /etc/hostname
  else
    echo "unknown"
  fi
}

vha_kernel() {
  if [ -n "$VHA_FIXTURES" ] && [ -f "$VHA_FIXTURES/meta/kernel" ]; then
    head -n 1 "$VHA_FIXTURES/meta/kernel"
    return 0
  fi
  uname -r 2>/dev/null || echo "unknown"
}

# Integer comparison: vha_int_le A B  => true when A <= B.
vha_int_le() {
  [ "$(awk -v a="$1" -v b="$2" 'BEGIN { printf "%d", (a + 0 <= b + 0) }')" = "1" ]
}

# Lowercase and trim a config value.
vha_lower_trim() {
  printf '%s' "$1" | tr '[:upper:]' '[:lower:]' | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//'
}

# ---------------------------------------------------------------------------
# Result recording
# ---------------------------------------------------------------------------

# Collapse a (possibly multi-line) value into one storable field.
vha_flat() {
  printf '%s' "${1:-}" | awk -v nl="$VHA_NL" -v us="$VHA_US" -v rs="$VHA_RS" '
    BEGIN { ORS = "" }
    {
      sub(/\r$/, "")
      if (NR > 1) printf "%s", nl
      gsub(/@@US@@/, "/", $0)
      gsub(/@@RS@@/, "/", $0)
      printf "%s", $0
    }'
}

# vha_record ID CATEGORY SEVERITY STATUS TITLE EVIDENCE REMEDIATION
vha_record() {
  _v_id=$1
  _v_cat=$2
  _v_sev=$3
  _v_status=$4
  _v_title=$(vha_flat "$5")
  _v_ev=$(vha_flat "${6:-}")
  _v_fix=$(vha_flat "${7:-}")
  VHA_RESULTS="${VHA_RESULTS}${_v_id}${VHA_US}${_v_cat}${VHA_US}${_v_sev}${VHA_US}${_v_status}${VHA_US}${_v_title}${VHA_US}${_v_ev}${VHA_US}${_v_fix}${VHA_RS}"
}

vha_pass() { vha_record "$1" "$2" "$3" PASS "$4" "${5:-}" ""; }
vha_warn() { vha_record "$1" "$2" "$3" WARN "$4" "${5:-}" "${6:-}"; }
vha_fail() { vha_record "$1" "$2" "$3" FAIL "$4" "${5:-}" "${6:-}"; }
vha_skip() { vha_record "$1" "$2" "$3" SKIP "$4" "${5:-Not applicable}" "${6:-}"; }

# ---------------------------------------------------------------------------
# Check catalog (kept in sync with the emitted IDs by tests/run_tests.sh)
# ---------------------------------------------------------------------------

vha_catalog() {
  cat <<'EOF'
SSH-001|MEDIUM|SSH daemon configuration file present
SSH-002|HIGH|Root login over SSH is restricted
SSH-003|HIGH|SSH password authentication is disabled
SSH-004|CRITICAL|SSH empty passwords are rejected
SSH-005|MEDIUM|SSH public key authentication is enabled
SSH-006|LOW|SSH X11 forwarding is disabled
SSH-007|MEDIUM|SSH MaxAuthTries is limited
SSH-008|LOW|SSH LoginGraceTime is bounded
SSH-009|HIGH|SSH host private keys are 0600 root-owned
SSH-010|LOW|SSH idle sessions are timed out
SSH-011|LOW|SSH access is restricted to explicit users/groups
SSH-012|MEDIUM|SSH keyboard-interactive password fallback is disabled
FW-001|HIGH|An active host firewall is present
FW-002|HIGH|Firewall default inbound policy is deny
FW-003|MEDIUM|SSH is explicitly allowed through the firewall
FW-004|MEDIUM|Brute-force protection (fail2ban/sshguard) is active
FW-005|HIGH|Container-published ports are subject to the host firewall
NET-001|LOW|Public listening socket inventory
NET-002|CRITICAL|No legacy plaintext admin services exposed
NET-003|HIGH|No databases or caches publicly exposed
NET-004|LOW|No development/app ports publicly exposed
NET-005|LOW|Container ports are not published on all interfaces
UPD-001|MEDIUM|Unattended security upgrades are configured
UPD-002|MEDIUM|Security repository is enabled for auto-updates
UPD-003|HIGH|No pending security updates
UPD-004|LOW|No pending reboot for kernel/library updates
FS-001|CRITICAL|/etc/shadow permissions are restrictive
FS-002|HIGH|/etc/passwd is not writable by non-root
FS-003|MEDIUM|/etc/group and /etc/gshadow are protected
FS-004|HIGH|sudoers configuration is locked down
FS-005|MEDIUM|/root is not accessible to other users
FS-006|MEDIUM|/tmp is sticky and not freely writable
FS-007|HIGH|No world-writable files under /etc
FS-008|MEDIUM|Cron configuration is not writable by non-root
FS-009|CRITICAL|No non-root accounts have UID 0
FS-010|CRITICAL|No accounts have empty passwords
FS-011|MEDIUM|Password aging policy is enforced
FS-012|HIGH|sudoers does not grant blanket NOPASSWD
FS-013|HIGH|Docker socket and docker group are restricted
SYS-001|MEDIUM|ASLR is enabled (randomize_va_space=2)
SYS-002|HIGH|TCP SYN cookies are enabled
SYS-003|MEDIUM|Reverse path filtering is enabled
SYS-004|MEDIUM|ICMP redirects are not accepted
SYS-005|LOW|ICMP redirects are not sent
SYS-006|MEDIUM|Source-routed packets are rejected
SYS-007|LOW|Broadcast ICMP echo requests are ignored
SYS-008|LOW|IP forwarding is disabled (non-router hosts)
SYS-009|LOW|Martian packet logging is enabled
SYS-010|MEDIUM|Core dumps for setuid programs are disabled
SYS-011|LOW|Hardlinks to protected files are restricted
SYS-012|MEDIUM|IPv6 redirects are not accepted
SYS-013|MEDIUM|IPv6 source-routed packets are rejected
SYS-014|LOW|Symlinks in world-writable directories are protected
SYS-015|LOW|Regular files in world-writable directories are protected
SYS-016|LOW|Kernel ring buffer is restricted to root
SYS-017|LOW|Kernel pointers are hidden from unprivileged users
SYS-018|MEDIUM|ptrace is restricted to descendants
SYS-019|MEDIUM|auditd is installed with audit rules
SYS-020|HIGH|A mandatory access control framework is enforcing
WEB-001|HIGH|TLS certificate is valid for at least 14 days
DNS-001|MEDIUM|SPF record is published and enforcing
DNS-002|MEDIUM|DMARC record is published and enforcing
EOF
}
