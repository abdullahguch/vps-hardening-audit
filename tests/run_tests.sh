#!/usr/bin/env sh
# tests/run_tests.sh - zero-dependency test suite for vps-hardening-audit.
#
# Runs the CLI against the hardened/vulnerable fixture hosts, validates the
# JSON contract, verifies the read-only guarantee and checks that the
# single-file build is up to date. No Python/jq required (python3 is used for
# strict JSON validation when available, with an awk fallback).

set -u

ROOT=$(dirname -- "$0")/..
ROOT=$(unset CDPATH; cd -- "$ROOT" && pwd)
BIN="$ROOT/bin/vps-hardening-audit"
DIST="$ROOT/dist/vps-hardening-audit.sh"
HARDENED="$ROOT/tests/fixtures/hardened_host"
VULNERABLE="$ROOT/tests/fixtures/vulnerable_host"
BUILD="$ROOT/scripts/build-single-file.sh"

WORK="${TMPDIR:-/tmp}/vps-hardening-audit-tests.$$"
rm -rf "$WORK"
mkdir -p "$WORK"
# shellcheck disable=SC2317,SC2329  # invoked indirectly by trap
cleanup() { rm -rf "$WORK"; }
trap cleanup EXIT HUP INT TERM

TOTAL=0
FAILED=0
FAILED_NAMES=""

pass_test() {
  TOTAL=$((TOTAL + 1))
  printf 'ok %d - %s\n' "$TOTAL" "$1"
}

fail_test() {
  TOTAL=$((TOTAL + 1))
  FAILED=$((FAILED + 1))
  FAILED_NAMES="$FAILED_NAMES
  - $1: $2"
  printf 'not ok %d - %s\n' "$TOTAL" "$1"
  printf '       %s\n' "$2"
}

assert_eq() {
  if [ "$1" = "$2" ]; then
    pass_test "$3"
  else
    fail_test "$3" "expected [$2], got [$1]"
  fi
}

assert_contains() {
  case "$1" in
    *"$2"*) pass_test "$3" ;;
    *) fail_test "$3" "output does not contain [$2]" ;;
  esac
}

assert_not_contains() {
  case "$1" in
    *"$2"*) fail_test "$3" "output unexpectedly contains [$2]" ;;
    *) pass_test "$3" ;;
  esac
}

assert_file() {
  if [ -f "$1" ]; then
    pass_test "$2"
  else
    fail_test "$2" "missing file: $1"
  fi
}

assert_json_valid() {
  if command -v python3 >/dev/null 2>&1; then
    if python3 -c 'import json,sys; json.load(open(sys.argv[1]))' "$1" 2>/dev/null; then
      pass_test "$2"
    else
      fail_test "$2" "python3 could not parse $1"
    fi
  elif awk '
      BEGIN { depth = 0; instr = 0; esc = 0; seen = 0 }
      {
        for (i = 1; i <= length($0); i++) {
          c = substr($0, i, 1)
          if (instr) {
            if (esc) esc = 0
            else if (c == "\\") esc = 1
            else if (c == "\"") instr = 0
            continue
          }
          if (c == "\"") instr = 1
          else if (c == "{" || c == "[") { depth++; seen = 1 }
          else if (c == "}" || c == "]") depth--
        }
      }
      END { exit (seen && depth == 0 && !instr) ? 0 : 1 }' "$1" 2>/dev/null; then
    pass_test "$2"
  else
    fail_test "$2" "structural JSON validation failed for $1"
  fi
}

json_field() {
  # $1 = file, $2 = summary field name
  sed -n "s/.*\"$2\": \([0-9][0-9]*\).*/\1/p" "$1" | head -n 1
}

json_ids() {
  grep -o '"id": "[A-Z0-9-]*"' "$1" | sed 's/.*"\([A-Z0-9-]*\)"$/\1/' | sort
}

fixture_hash() {
  find "$1" -type f -print | LC_ALL=C sort | while IFS= read -r f; do
    cksum "$f"
  done | cksum
}

printf '==> vps-hardening-audit test suite\n'
printf '    bin:    %s\n' "$BIN"
printf '    dist:   %s\n' "$DIST"
printf '\n'

# ---------------------------------------------------------------------------
# CLI basics
# ---------------------------------------------------------------------------

_out=$("$BIN" --help 2>&1); _rc=$?
assert_eq "$_rc" "0" "--help exits 0"
assert_contains "$_out" "USAGE" "--help prints usage"
assert_contains "$_out" "EXIT CODES" "--help documents exit codes"

_out=$("$BIN" --version 2>&1); _rc=$?
assert_eq "$_rc" "0" "--version exits 0"
assert_contains "$_out" "vps-hardening-audit 0.3.0" "--version prints the version"

_out=$("$BIN" --list-checks 2>&1); _rc=$?
assert_eq "$_rc" "0" "--list-checks exits 0"
assert_contains "$_out" "SSH-001" "--list-checks lists SSH checks"
assert_contains "$_out" "DNS-002" "--list-checks lists network checks"
_catalog_count=$(printf '%s\n' "$_out" | awk 'NR>1 && NF>0' | wc -l | tr -d ' ')
assert_eq "$_catalog_count" "62" "--list-checks catalog has 62 checks"

_out=$("$BIN" --definitely-not-an-option 2>&1); _rc=$?
assert_eq "$_rc" "64" "unknown option exits 64"
assert_contains "$_out" "unknown option" "unknown option explains itself"

_out=$("$BIN" --fixtures "$WORK/does-not-exist" 2>&1); _rc=$?
assert_eq "$_rc" "64" "missing fixture directory exits 64"

_out=$("$BIN" --min-score 101 2>&1); _rc=$?
assert_eq "$_rc" "64" "out-of-range --min-score exits 64"

_out=$("$BIN" --only BOGUS 2>&1); _rc=$?
assert_eq "$_rc" "64" "unknown module in --only exits 64"

# ---------------------------------------------------------------------------
# Hardened host
# ---------------------------------------------------------------------------

_out=$("$BIN" --fixtures "$HARDENED" --no-color 2>&1); _rc=$?
assert_eq "$_rc" "0" "hardened host exits 0"
assert_contains "$_out" "FAIL 0" "hardened host reports zero failures"
assert_contains "$_out" "Score   100/100 (grade A)" "hardened host scores 100 (A)"

"$BIN" --fixtures "$HARDENED" --json > "$WORK/hardened.json" 2>"$WORK/hardened.err"; _rc=$?
assert_eq "$_rc" "0" "hardened host JSON exits 0"
assert_json_valid "$WORK/hardened.json" "hardened JSON is valid"
assert_eq "$(json_field "$WORK/hardened.json" fail)" "0" "hardened JSON fail count is 0"
assert_eq "$(json_field "$WORK/hardened.json" score)" "100" "hardened JSON score is 100"
assert_eq "$(json_field "$WORK/hardened.json" total)" "62" "hardened JSON has 62 checks"

# ---------------------------------------------------------------------------
# Vulnerable host
# ---------------------------------------------------------------------------

_out=$("$BIN" --fixtures "$VULNERABLE" --no-color 2>&1); _rc=$?
assert_eq "$_rc" "2" "vulnerable host exits 2"
assert_contains "$_out" "FAIL  SSH-002" "vulnerable host flags root SSH login"
assert_contains "$_out" "FAIL  SSH-003" "vulnerable host flags password SSH auth"
assert_contains "$_out" "FAIL  FS-001" "vulnerable host flags /etc/shadow permissions"
assert_contains "$_out" "FAIL  UPD-003" "vulnerable host flags pending security updates"
assert_contains "$_out" "FAIL  FS-009" "vulnerable host flags duplicate UID 0 accounts"
assert_contains "$_out" "FAIL  FS-010" "vulnerable host flags empty password accounts"
assert_contains "$_out" "FAIL  FS-011" "vulnerable host flags weak password aging"
assert_contains "$_out" "FAIL  FS-012" "vulnerable host flags NOPASSWD:ALL"
assert_contains "$_out" "FAIL  FS-013" "vulnerable host flags docker socket exposure"
assert_contains "$_out" "WARN  SYS-008" "vulnerable host warns (not fails) on ip_forward"
assert_contains "$_out" "FAIL  SYS-002" "vulnerable host flags SYN cookies"
assert_contains "$_out" "WARN  SYS-020" "vulnerable host warns about disabled MAC"
assert_contains "$_out" "WARN  NET-004" "vulnerable host flags a public-IP dev listener"
assert_contains "$_out" "WARN  FW-004" "vulnerable host warns about missing brute-force protection"
assert_contains "$_out" "FAIL  FW-005" "vulnerable host flags docker ports bypassing the firewall"
assert_contains "$_out" "WARN  NET-005" "vulnerable host warns about container ports on all interfaces"

"$BIN" --fixtures "$VULNERABLE" --json > "$WORK/vulnerable.json" 2>/dev/null
assert_json_valid "$WORK/vulnerable.json" "vulnerable JSON is valid"
_vfail=$(json_field "$WORK/vulnerable.json" fail)
if [ "${_vfail:-0}" -ge 10 ]; then
  pass_test "vulnerable host reports many failures ($_vfail)"
else
  fail_test "vulnerable host reports many failures" "expected >= 10, got [${_vfail:-none}]"
fi
_vscore=$(json_field "$WORK/vulnerable.json" score)
if [ "${_vscore:-100}" -lt 60 ]; then
  pass_test "vulnerable host scores below 60 ($_vscore)"
else
  fail_test "vulnerable host scores below 60" "got [$_vscore]"
fi

# ---------------------------------------------------------------------------
# Report contract & formatting
# ---------------------------------------------------------------------------

"$BIN" --fixtures "$HARDENED" --json --output "$WORK/report.json" > "$WORK/stdout.txt" 2> "$WORK/stderr.txt"; _rc=$?
assert_eq "$_rc" "0" "--output exits 0"
assert_file "$WORK/report.json" "--output creates the report file"
assert_json_valid "$WORK/report.json" "--output JSON is valid"
assert_eq "$(cat "$WORK/stdout.txt")" "" "--output keeps stdout clean"
assert_contains "$(cat "$WORK/stderr.txt")" "Report written to" "--output confirms on stderr"

_out=$("$BIN" --fixtures "$HARDENED" --no-color 2>&1)
if printf '%s' "$_out" | grep -q "$(printf '\033')"; then
  fail_test "--no-color disables ANSI escapes" "found ESC byte in output"
else
  pass_test "--no-color disables ANSI escapes"
fi

_out=$("$BIN" --fixtures "$HARDENED" --quiet --no-color 2>&1)
assert_not_contains "$_out" "SSH-001" "--quiet hides per-check lines"
assert_contains "$_out" "Summary" "--quiet keeps the summary"

_out=$("$BIN" --fixtures "$HARDENED" --verbose --no-color 2>&1)
assert_contains "$_out" "evidence: /etc/ssh/sshd_config" "--verbose shows PASS evidence"

# ---------------------------------------------------------------------------
# Module selection
# ---------------------------------------------------------------------------

_out=$("$BIN" --fixtures "$HARDENED" --only SSH --no-color 2>&1); _rc=$?
assert_eq "$_rc" "0" "--only SSH exits 0"
assert_contains "$_out" "SSH-001" "--only SSH includes SSH checks"
assert_not_contains "$_out" "NET-001" "--only SSH excludes network checks"
assert_not_contains "$_out" "FS-001" "--only SSH excludes filesystem checks"

_out=$("$BIN" --fixtures "$VULNERABLE" --only SSH --json 2>/dev/null)
assert_contains "$_out" '"id": "SSH-002"' "--only SSH JSON contains SSH findings"

_out=$("$BIN" --fixtures "$HARDENED" --exclude SYS --no-color 2>&1); _rc=$?
assert_eq "$_rc" "0" "--exclude SYS exits 0 on hardened host"
assert_not_contains "$_out" "SYS-001" "--exclude SYS omits sysctl checks"
assert_contains "$_out" "SSH-001" "--exclude SYS keeps other modules"

# Catalog and emitted IDs must stay in sync.
"$BIN" --fixtures "$HARDENED" --with-network --domain example.com --json > "$WORK/all.json" 2>/dev/null
json_ids "$WORK/all.json" > "$WORK/emitted.ids"
"$BIN" --list-checks | awk 'NR>1 && NF>0 { print $1 }' | LC_ALL=C sort > "$WORK/catalog.ids"
if cmp -s "$WORK/emitted.ids" "$WORK/catalog.ids"; then
  pass_test "emitted check IDs match the catalog"
else
  fail_test "emitted check IDs match the catalog" "$(diff "$WORK/catalog.ids" "$WORK/emitted.ids" 2>&1 | head -n 5)"
fi

# ---------------------------------------------------------------------------
# SSH effective-configuration parsing
# ---------------------------------------------------------------------------

cp -R "$HARDENED" "$WORK/ssh_quote"
sed 's/^PermitRootLogin no$/PermitRootLogin "no"/' \
  "$WORK/ssh_quote/root/etc/ssh/sshd_config" > "$WORK/ssh_quote.conf"
mv "$WORK/ssh_quote.conf" "$WORK/ssh_quote/root/etc/ssh/sshd_config"
_out=$("$BIN" --fixtures "$WORK/ssh_quote" --only SSH --no-color 2>&1)
assert_contains "$_out" "PASS  SSH-002" "quoted SSH values are parsed"

cp -R "$HARDENED" "$WORK/ssh_noinc"
grep -v '^Include ' "$WORK/ssh_noinc/root/etc/ssh/sshd_config" > "$WORK/ssh_noinc.conf"
mv "$WORK/ssh_noinc.conf" "$WORK/ssh_noinc/root/etc/ssh/sshd_config"
_out=$("$BIN" --fixtures "$WORK/ssh_noinc" --only SSH --no-color 2>&1)
assert_contains "$_out" "WARN  SSH-012" "drop-ins are ignored when Include is absent"

cp -R "$HARDENED" "$WORK/ssh_alias"
printf 'ChallengeResponseAuthentication no\n' > "$WORK/ssh_alias/root/etc/ssh/sshd_config.d/10-hardening.conf"
_out=$("$BIN" --fixtures "$WORK/ssh_alias" --only SSH --no-color 2>&1)
assert_contains "$_out" "PASS  SSH-012" "ChallengeResponseAuthentication is treated as an alias"

_out=$("$BIN" --fixtures "$VULNERABLE" --only SSH --no-color 2>&1)
assert_contains "$_out" "/etc/ssh/sshd_config.d/00-hardening-root-login.conf" "SSH remediation writes a drop-in"
assert_contains "$_out" "systemctl reload ssh 2>/dev/null || systemctl reload sshd" "SSH remediation reloads ssh or sshd"

# ---------------------------------------------------------------------------
# Firewall backends
# ---------------------------------------------------------------------------

cp -R "$HARDENED" "$WORK/fw_ipt"
rm -f "$WORK/fw_ipt/cmd/ufw_status.out"
cat > "$WORK/fw_ipt/cmd/iptables_s.out" <<'EOF'
-P INPUT ACCEPT
-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT
-A INPUT -j DROP
EOF
_out=$("$BIN" --fixtures "$WORK/fw_ipt" --only FW --no-color 2>&1)
assert_contains "$_out" "PASS  FW-001" "iptables with a trailing DROP counts as active"
assert_contains "$_out" "PASS  FW-002" "iptables trailing DROP counts as default deny"

cp -R "$HARDENED" "$WORK/fw_nft_forward"
rm -f "$WORK/fw_nft_forward/cmd/ufw_status.out"
cat > "$WORK/fw_nft_forward/cmd/nft_ruleset.out" <<'EOF'
table inet filter {
	chain input {
		type filter hook input priority filter; policy accept;
	}
	chain forward {
		type filter hook forward priority filter; policy drop;
	}
}
EOF
_out=$("$BIN" --fixtures "$WORK/fw_nft_forward" --only FW --no-color 2>&1)
assert_contains "$_out" "FAIL  FW-001" "nft accept on input is not an active firewall"
assert_contains "$_out" "FAIL  FW-002" "nft policy drop on another chain is not inbound deny"

cp -R "$HARDENED" "$WORK/fw_nft_input"
rm -f "$WORK/fw_nft_input/cmd/ufw_status.out"
cat > "$WORK/fw_nft_input/cmd/nft_ruleset.out" <<'EOF'
table inet filter {
	chain input {
		type filter hook input priority filter; policy drop;
		tcp dport 22 accept
	}
}
EOF
_out=$("$BIN" --fixtures "$WORK/fw_nft_input" --only FW --no-color 2>&1)
assert_contains "$_out" "PASS  FW-001" "nft input-chain drop is detected"
assert_contains "$_out" "PASS  FW-002" "nft input-chain policy drop is default deny"

# ---------------------------------------------------------------------------
# Docker-published ports
#
# Docker DNATs published ports in PREROUTING/FORWARD, past ufw's INPUT rules.
# With "userland-proxy": false no host listener exists, so ss(8) alone would
# miss the port entirely - the inventory must merge docker's own view.
# ---------------------------------------------------------------------------

cp -R "$VULNERABLE" "$WORK/docker_nat"
grep -v -e ':3306' -e ':8080' -e ':6379' \
  "$WORK/docker_nat/cmd/ss_tuln.out" > "$WORK/docker_nat/ss.tmp"
mv "$WORK/docker_nat/ss.tmp" "$WORK/docker_nat/cmd/ss_tuln.out"
printf 'NAMES     PORTS\ndb        0.0.0.0:5432->5432/tcp\n' > "$WORK/docker_nat/cmd/docker_ps.out"
_out=$("$BIN" --fixtures "$WORK/docker_nat" --only NET --verbose --no-color 2>&1)
assert_contains "$_out" "FAIL  NET-003" "dnat-only container ports are merged into the inventory"
assert_contains "$_out" "5432/tcp(0.0.0.0,container:db)" "container publishes are marked in the inventory"

cp -R "$VULNERABLE" "$WORK/docker_guard"
printf -- '-N DOCKER-USER\n-A DOCKER-USER -j RETURN\n-A DOCKER-USER -i eth0 -p tcp --dport 3306 -j DROP\n' \
  > "$WORK/docker_guard/cmd/iptables_docker_user.out"
_out=$("$BIN" --fixtures "$WORK/docker_guard" --only FW --no-color 2>&1)
assert_contains "$_out" "WARN  FW-005" "DOCKER-USER blocking rules downgrade the bypass finding"

cp -R "$HARDENED" "$WORK/no_docker"
rm -f "$WORK/no_docker/cmd/docker_ps.out"
_out=$("$BIN" --fixtures "$WORK/no_docker" --only FW,NET --no-color 2>&1)
assert_contains "$_out" "SKIP  FW-005" "FW-005 skips cleanly without docker"
assert_contains "$_out" "SKIP  NET-005" "NET-005 skips cleanly without docker"

cp -R "$HARDENED" "$WORK/docker_web"
printf 'NAMES     PORTS\nproxy     0.0.0.0:443->443/tcp, :::443->443/tcp\n' > "$WORK/docker_web/cmd/docker_ps.out"
_out=$("$BIN" --fixtures "$WORK/docker_web" --only FW,NET --no-color 2>&1)
assert_contains "$_out" "PASS  FW-005" "intentional web publishes are not a firewall bypass"
assert_contains "$_out" "PASS  NET-005" "intentional web publishes pass the container check"

# ---------------------------------------------------------------------------
# Update backends (dnf-automatic, apk)
# ---------------------------------------------------------------------------

cp -R "$HARDENED" "$WORK/upd_dnf"
rm -rf "$WORK/upd_dnf/root/etc/apt"
mkdir -p "$WORK/upd_dnf/root/etc/dnf"
printf 'apply_updates = yes\nupgrade_type = security\n' > "$WORK/upd_dnf/root/etc/dnf/automatic.conf"
: > "$WORK/upd_dnf/cmd/dnf_security.out"
: > "$WORK/upd_dnf/cmd/needs_restarting.out"
_out=$("$BIN" --fixtures "$WORK/upd_dnf" --only UPD --no-color 2>&1)
assert_contains "$_out" "PASS  UPD-001" "dnf-automatic apply_updates is recognised"
assert_contains "$_out" "PASS  UPD-002" "dnf-automatic security-only upgrades are recognised"
assert_contains "$_out" "PASS  UPD-003" "dnf pending security updates are parsed"
assert_contains "$_out" "PASS  UPD-004" "needs-restarting is honoured on dnf hosts"

cp -R "$HARDENED" "$WORK/upd_apk"
rm -rf "$WORK/upd_apk/root/etc/apt"
mkdir -p "$WORK/upd_apk/root/etc/apk" "$WORK/upd_apk/root/etc/crontabs"
printf 'https://dl-cdn.alpinelinux.org/alpine/latest-stable/main\n' > "$WORK/upd_apk/root/etc/apk/repositories"
printf '0 4 * * * apk upgrade --available\n' > "$WORK/upd_apk/root/etc/crontabs/root"
printf 'Installed: Available:\n' > "$WORK/upd_apk/cmd/apk_version.out"
_out=$("$BIN" --fixtures "$WORK/upd_apk" --only UPD --no-color 2>&1)
assert_contains "$_out" "PASS  UPD-001" "Alpine scheduled apk upgrade is recognised"
assert_contains "$_out" "PASS  UPD-002" "Alpine repositories are recognised"
assert_contains "$_out" "PASS  UPD-003" "apk pending updates are parsed"
assert_contains "$_out" "SKIP  UPD-004" "Alpine reboot check is skipped explicitly"

# ---------------------------------------------------------------------------
# Additional filesystem/remediation checks
# ---------------------------------------------------------------------------

_out=$("$BIN" --fixtures "$VULNERABLE" --only SYS --no-color 2>&1)
assert_contains "$_out" ">> /etc/sysctl.d/99-hardening.conf" "sysctl remediation appends instead of truncating"

_out=$("$BIN" --fixtures "$HARDENED" --only NET --no-color 2>&1)
assert_not_contains "$_out" "5432" "private-IP listeners are not reported as public"

cp -R "$HARDENED" "$WORK/fs7_host"
printf '/etc/world.txt\n' > "$WORK/fs7_host/cmd/find_world_writable.out"
_out=$("$BIN" --fixtures "$WORK/fs7_host" --only FS --no-color 2>&1)
assert_contains "$_out" "FAIL  FS-007" "world-writable find output is evaluated"

# ---------------------------------------------------------------------------
# Optional network checks
# ---------------------------------------------------------------------------

_out=$("$BIN" --fixtures "$HARDENED" --with-network --domain example.com --no-color 2>&1); _rc=$?
assert_eq "$_rc" "0" "--with-network hardened host exits 0"
assert_contains "$_out" "PASS  WEB-001" "--with-network validates TLS expiry"
assert_contains "$_out" "PASS  DNS-001" "--with-network validates SPF"
assert_contains "$_out" "PASS  DNS-002" "--with-network validates DMARC"

_out=$("$BIN" --fixtures "$HARDENED" --with-network --no-color 2>&1)
assert_contains "$_out" "requires --domain" "--with-network without --domain skips network checks"

# ---------------------------------------------------------------------------
# Thresholds and hermetic fixture mode
# ---------------------------------------------------------------------------

# Build a fixture with a single low-severity warning and no failures.
cp -R "$HARDENED" "$WORK/warn_host"
printf 'X11Forwarding yes\n' > "$WORK/warn_host/root/etc/ssh/sshd_config.d/20-test.conf"
_out=$("$BIN" --fixtures "$WORK/warn_host" --only SSH --min-score 100 --no-color 2>&1); _rc=$?
assert_eq "$_rc" "3" "--min-score exits 3 when score is below the gate"
assert_contains "$_out" "WARN 1" "warning-only fixture reports one warning"

# A fixture with no files must never fall back to the real host.
mkdir -p "$WORK/empty_host"
_out=$("$BIN" --fixtures "$WORK/empty_host" --only NET --json 2>/dev/null); _rc=$?
assert_eq "$_rc" "0" "empty fixture host exits 0"
assert_contains "$_out" '"skip": 5' "empty fixture host skips network checks"
assert_contains "$_out" '"score": 100' "empty fixture host scores 100 (no invented findings)"

_out=$("$BIN" --fixtures "$HARDENED" --output "$WORK" 2>&1); _rc=$?
assert_eq "$_rc" "74" "unwritable --output path exits 74"

# ---------------------------------------------------------------------------
# Read-only guarantee
# ---------------------------------------------------------------------------

_hash_before=$(fixture_hash "$ROOT/tests/fixtures")
"$BIN" --fixtures "$VULNERABLE" --json > /dev/null 2>&1
"$BIN" --fixtures "$HARDENED" --with-network --domain example.com --json > /dev/null 2>&1
_hash_after=$(fixture_hash "$ROOT/tests/fixtures")
assert_eq "$_hash_after" "$_hash_before" "audit does not modify fixture files"

# Live smoke test on the current host: must never crash or modify anything.
"$BIN" --json --only SSH,FS,SYS > "$WORK/live.json" 2>"$WORK/live.err"; _rc=$?
if [ "$_rc" -le 2 ]; then
  pass_test "live audit exits with a documented status ($_rc)"
else
  fail_test "live audit exits with a documented status" "got $_rc: $(head -n 3 "$WORK/live.err")"
fi
assert_json_valid "$WORK/live.json" "live audit produces valid JSON"

# ---------------------------------------------------------------------------
# Single-file build
# ---------------------------------------------------------------------------

assert_file "$DIST" "dist single-file build exists"
assert_contains "$(sed -n '1p' "$DIST" 2>/dev/null)" "/usr/bin/env sh" "dist uses a POSIX sh shebang"

if [ -f "$BUILD" ]; then
  sh "$BUILD" "$WORK/rebuild.sh" >/dev/null 2>&1
  if cmp -s "$WORK/rebuild.sh" "$DIST"; then
    pass_test "committed dist matches a fresh build"
  else
    fail_test "committed dist matches a fresh build" "run scripts/build-single-file.sh and commit dist/"
  fi
else
  fail_test "committed dist matches a fresh build" "missing $BUILD"
fi

_out=$("$DIST" --fixtures "$HARDENED" --json 2>/dev/null); _rc=$?
assert_eq "$_rc" "0" "single-file build audits the hardened host"
printf '%s' "$_out" > "$WORK/dist-hardened.json"
assert_json_valid "$WORK/dist-hardened.json" "single-file build emits valid JSON"
assert_eq "$(json_field "$WORK/dist-hardened.json" score)" "100" "single-file build matches bin score"

_out=$(cd / && "$DIST" --fixtures "$HARDENED" --only SSH --json 2>/dev/null); _rc=$?
assert_eq "$_rc" "0" "single-file build works from any working directory"
assert_contains "$_out" '"id": "SSH-001"' "single-file build from / finds checks"

_out=$(cd / && "$BIN" --fixtures "$HARDENED" --only SSH --json 2>/dev/null); _rc=$?
assert_eq "$_rc" "0" "multi-file entrypoint works from any working directory"

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------

printf '\n%d test(s), %d failure(s)\n' "$TOTAL" "$FAILED"
if [ "$FAILED" -ne 0 ]; then
  printf 'failed:%s\n' "$FAILED_NAMES"
  exit 1
fi
printf 'All tests passed.\n'
exit 0
