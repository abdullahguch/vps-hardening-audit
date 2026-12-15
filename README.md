# vps-hardening-audit

**One command. 62 security checks. Zero installs.**

[![CI](https://github.com/abdullahguch/vps-hardening-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/abdullahguch/vps-hardening-audit/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/abdullahguch/vps-hardening-audit)](https://github.com/abdullahguch/vps-hardening-audit/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Sponsor](https://img.shields.io/badge/Sponsor-%E2%9D%A4-ff69b4?logo=github)](https://github.com/sponsors/abdullahguch)

A strictly read-only security and configuration audit for Linux VPS and self-hosted
hosts. It tells you what is wrong, how bad it is, and the exact command or config
snippet that fixes it — without touching a single file on the machine.

![vps-hardening-audit demo: vulnerable host vs hardened host](docs/demo.svg)

## See it in action

Same command, two hosts. First a neglected VPS — findings with evidence and a
copy-pasteable fix, exit code `2`:

```console
$ ./vps-hardening-audit.sh --only SSH,FS

vps-hardening-audit v0.3.0
Host: vulnerable-vps | OS: Ubuntu 20.04.6 LTS | Kernel: 5.15.0-88-generic | Running as: regular user
Mode: read-only audit | Checks: 25 | 2026-12-13T12:04:17Z

PASS  SSH-001   SSH daemon configuration file present (MEDIUM)
FAIL  SSH-002   Root login over SSH is restricted (HIGH)
      evidence: PermitRootLogin yes
      remediate: printf '%s\n' 'PermitRootLogin prohibit-password' > /etc/ssh/sshd_config.d/00-hardening-root-login.conf && { grep -Eq '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/' /etc/ssh/sshd_config || sed -i '1i Include /etc/ssh/sshd_config.d/*.conf' /etc/ssh/sshd_config; } && sshd -t && { systemctl reload ssh 2>/dev/null || systemctl reload sshd; }
FAIL  SSH-003   SSH password authentication is disabled (HIGH)
      evidence: PasswordAuthentication yes
FAIL  FS-009    No non-root accounts have UID 0 (CRITICAL)
      evidence: non-root UID 0 account(s): backup
FAIL  FS-010    No accounts have empty passwords (CRITICAL)
      evidence: account(s) with an empty password field: ubuntu
FAIL  FS-012    sudoers does not grant blanket NOPASSWD (HIGH)
      evidence: NOPASSWD:ALL in: /etc/sudoers.d/90-cloud-init
FAIL  FS-013    Docker socket and docker group are restricted (HIGH)
      evidence: /var/run/docker.sock mode 666 is group/other-writable

Summary  25 checks  |  PASS 3  WARN 5  FAIL 17  SKIP 0
Score   13/100 (grade F)
```

The same command after remediation — exit code `0`:

```console
$ ./vps-hardening-audit.sh --only SSH,FS

vps-hardening-audit v0.3.0
Host: hardened-vps | OS: Ubuntu 24.04.1 LTS | Kernel: 6.8.0-45-generic | Running as: regular user
Mode: read-only audit | Checks: 25 | 2026-12-13T12:04:17Z

PASS  SSH-001   SSH daemon configuration file present (MEDIUM)
PASS  SSH-002   Root login over SSH is restricted (HIGH)
PASS  SSH-003   SSH password authentication is disabled (HIGH)
PASS  SSH-004   SSH empty passwords are rejected (CRITICAL)
...
PASS  FS-001    /etc/shadow permissions are restrictive (CRITICAL)
PASS  FS-009    No non-root accounts have UID 0 (CRITICAL)
PASS  FS-010    No accounts have empty passwords (CRITICAL)
PASS  FS-011    Password aging policy is enforced (MEDIUM)
PASS  FS-012    sudoers does not grant blanket NOPASSWD (HIGH)
PASS  FS-013    Docker socket and docker group are restricted (HIGH)

Summary  25 checks  |  PASS 25  WARN 0  FAIL 0  SKIP 0
Score   100/100 (grade A)
```

Both outputs are reproducible from the fixture hosts in `tests/fixtures/`
(`vulnerable_host` and `hardened_host`), which is exactly what the test suite
asserts against. The demo image above is rendered from these outputs.

## Why

Most "server hardening" advice is a blog post from 2016 and a checklist you
run once. `vps-hardening-audit` gives you the checklist as a single portable
script:

- **Read-only by design.** No `sed -i`, no restarts, no firewall mutations, no
  writes outside the report path you pass with `--output`. Safe on production.
- **Zero dependencies.** Pure POSIX `sh` plus standard utilities (`awk`, `sed`,
  `grep`, `find`, `stat`). No Python, Go, Ruby, npm or Docker on the target.
- **High signal.** Every result has an ID, severity, evidence, and a
  copy-pasteable remediation. Exit codes make it usable in CI or cron.
- **Honest about missing data.** On a non-root shell or a host without `ufw`,
  `ss`, `dig` or `openssl`, checks `SKIP` instead of inventing failures.
- **Composable reports.** Human-friendly colorized output or stable JSON for
  dashboards, ticketing, and regression tracking.

### How this differs from Lynis

`vps-hardening-audit` is not a replacement for Lynis or OpenSCAP, and it does
not try to be. It is a narrow, fast first pass you can run on any VPS without
installing anything: one file, no dependencies, and a copy-pasteable fix for
every finding. When you need deep compliance profiles, plugin ecosystems or
audit trails, run Lynis as well.

## Quick start

### Single file (recommended)

Releases are pinned to a tag and published with a SHA256 checksum:

```sh
curl -fsSLO https://raw.githubusercontent.com/abdullahguch/vps-hardening-audit/v0.3.0/dist/vps-hardening-audit.sh
echo "624892d3a388cccab7637f8564bca4137994e70125ee8c59129a043e430facbf  vps-hardening-audit.sh" | sha256sum -c -
less vps-hardening-audit.sh          # audit the auditor, it is read-only
sudo sh vps-hardening-audit.sh
```

Or stream it directly (review first if you prefer):

```sh
curl -fsSL https://raw.githubusercontent.com/abdullahguch/vps-hardening-audit/v0.3.0/dist/vps-hardening-audit.sh \
  | sudo sh -s -- --json --output /tmp/audit.json
```

The `main` branch URL also works and always tracks the latest development
build, but pinning to a tag makes upgrades deliberate:
`https://raw.githubusercontent.com/abdullahguch/vps-hardening-audit/main/dist/vps-hardening-audit.sh`

### From a clone

```sh
git clone https://github.com/abdullahguch/vps-hardening-audit.git
cd vps-hardening-audit
sudo ./bin/vps-hardening-audit
```

`sudo` is only needed for full visibility (firewall state, `/etc/shadow`
modes, `fail2ban` jails). Without it the audit still runs and skips checks it
cannot observe.

## Usage

```text
vps-hardening-audit [OPTIONS]

  --json, --format json     Emit machine-readable JSON instead of text
  --format text             Emit the colorized human report (default)
  -o, --output FILE         Write the report to FILE (use - for stdout)
  --fixtures DIR            Audit a recorded fixture tree instead of the host
  --with-network            Enable TLS certificate and DNS (SPF/DMARC) checks
  --domain DOMAIN           Domain used by --with-network checks
  --only LIST               Run only these modules (comma separated)
  --exclude LIST            Skip these modules (comma separated)
  --min-score N             Exit 3 when the score is below N (no failures)
  --no-color                Disable ANSI colors
  -v, --verbose             Show evidence for passing checks too
  -q, --quiet               Only print the summary
  -l, --list-checks         List checks and exit
  -V, --version             Print version and exit
  -h, --help                Show help and exit
```

Examples:

```sh
sudo ./bin/vps-hardening-audit                       # full text audit
sudo ./bin/vps-hardening-audit --json -o audit.json  # machine-readable report
sudo ./bin/vps-hardening-audit --only SSH,FS,SYS     # fast, high-signal subset
sudo ./bin/vps-hardening-audit --exclude UPD         # skip package checks
./bin/vps-hardening-audit --with-network --domain example.com
sudo ./bin/vps-hardening-audit --min-score 90        # CI gate
```

Pipe to email or a webhook:

```sh
sudo ./bin/vps-hardening-audit --json --output - | curl -fsS -X POST \
  -H 'Content-Type: application/json' --data-binary @- https://example.com/hook
```

## What it checks

| Module | IDs | Focus |
| --- | --- | --- |
| SSH | `SSH-001`–`SSH-012` | sshd configuration, password auth, root login, host key modes |
| Firewall | `FW-001`–`FW-005` | UFW / firewalld / nftables / iptables posture, SSH exposure, brute-force protection, Docker publishes |
| Network | `NET-001`–`NET-005` | wildcard and public-IP sockets, container publishes, legacy admin ports, databases/caches, dev ports |
| Updates | `UPD-001`–`UPD-004` | apt/unattended-upgrades, dnf-automatic, apk, pending patches, reboot marker |
| Filesystem | `FS-001`–`FS-013` | shadow/passwd/group, sudoers/NOPASSWD, `/root`, `/tmp`, world-writable `/etc`, cron, UID 0, empty passwords, password aging, Docker |
| Kernel | `SYS-001`–`SYS-020` | ASLR, SYN cookies, rp_filter, redirects, IPv6, protected links, dmesg/kptr, ptrace, auditd, SELinux/AppArmor |
| Web/TLS | `WEB-001` | certificate validity (14-day warning, 7-day failure) |
| DNS | `DNS-001`–`DNS-002` | SPF `-all`, DMARC `p=quarantine` / `p=reject` |

<details>
<summary><strong>Full check catalog</strong> (also available with <code>--list-checks</code>)</summary>

| ID | Severity | Check |
| --- | --- | --- |
| SSH-001 | MEDIUM | SSH daemon configuration file present |
| SSH-002 | HIGH | Root login over SSH is restricted |
| SSH-003 | HIGH | SSH password authentication is disabled |
| SSH-004 | CRITICAL | SSH empty passwords are rejected |
| SSH-005 | MEDIUM | SSH public key authentication is enabled |
| SSH-006 | LOW | SSH X11 forwarding is disabled |
| SSH-007 | MEDIUM | SSH MaxAuthTries is limited |
| SSH-008 | LOW | SSH LoginGraceTime is bounded |
| SSH-009 | HIGH | SSH host private keys are 0600 root-owned |
| SSH-010 | LOW | SSH idle sessions are timed out |
| SSH-011 | LOW | SSH access is restricted to explicit users/groups |
| SSH-012 | MEDIUM | SSH keyboard-interactive password fallback is disabled |
| FW-001 | HIGH | An active host firewall is present |
| FW-002 | HIGH | Firewall default inbound policy is deny |
| FW-003 | MEDIUM | SSH is explicitly allowed through the firewall |
| FW-004 | MEDIUM | Brute-force protection (fail2ban/sshguard) is active |
| FW-005 | HIGH | Container-published ports are subject to the host firewall |
| NET-001 | LOW | Public listening socket inventory |
| NET-002 | CRITICAL | No legacy plaintext admin services exposed |
| NET-003 | HIGH | No databases or caches publicly exposed |
| NET-004 | LOW | No development/app ports publicly exposed |
| NET-005 | LOW | Container ports are not published on all interfaces |
| UPD-001 | MEDIUM | Unattended security upgrades are configured |
| UPD-002 | MEDIUM | Security repository is enabled for auto-updates |
| UPD-003 | HIGH | No pending security updates |
| UPD-004 | LOW | No pending reboot for kernel/library updates |
| FS-001 | CRITICAL | /etc/shadow permissions are restrictive |
| FS-002 | HIGH | /etc/passwd is not writable by non-root |
| FS-003 | MEDIUM | /etc/group and /etc/gshadow are protected |
| FS-004 | HIGH | sudoers configuration is locked down |
| FS-005 | MEDIUM | /root is not accessible to other users |
| FS-006 | MEDIUM | /tmp is sticky and not freely writable |
| FS-007 | HIGH | No world-writable files under /etc |
| FS-008 | MEDIUM | Cron configuration is not writable by non-root |
| FS-009 | CRITICAL | No non-root accounts have UID 0 |
| FS-010 | CRITICAL | No accounts have empty passwords |
| FS-011 | MEDIUM | Password aging policy is enforced |
| FS-012 | HIGH | sudoers does not grant blanket NOPASSWD |
| FS-013 | HIGH | Docker socket and docker group are restricted |
| SYS-001 | MEDIUM | ASLR is enabled (randomize_va_space=2) |
| SYS-002 | HIGH | TCP SYN cookies are enabled |
| SYS-003 | MEDIUM | Reverse path filtering is enabled |
| SYS-004 | MEDIUM | ICMP redirects are not accepted |
| SYS-005 | LOW | ICMP redirects are not sent |
| SYS-006 | MEDIUM | Source-routed packets are rejected |
| SYS-007 | LOW | Broadcast ICMP echo requests are ignored |
| SYS-008 | LOW | IP forwarding is disabled (non-router hosts) |
| SYS-009 | LOW | Martian packet logging is enabled |
| SYS-010 | MEDIUM | Core dumps for setuid programs are disabled |
| SYS-011 | LOW | Hardlinks to protected files are restricted |
| SYS-012 | MEDIUM | IPv6 redirects are not accepted |
| SYS-013 | MEDIUM | IPv6 source-routed packets are rejected |
| SYS-014 | LOW | Symlinks in world-writable directories are protected |
| SYS-015 | LOW | Regular files in world-writable directories are protected |
| SYS-016 | LOW | Kernel ring buffer is restricted to root |
| SYS-017 | LOW | Kernel pointers are hidden from unprivileged users |
| SYS-018 | MEDIUM | ptrace is restricted to descendants |
| SYS-019 | MEDIUM | auditd is installed with audit rules |
| SYS-020 | HIGH | A mandatory access control framework is enforcing |
| WEB-001 | HIGH | TLS certificate is valid for at least 14 days |
| DNS-001 | MEDIUM | SPF record is published and enforcing |
| DNS-002 | MEDIUM | DMARC record is published and enforcing |

</details>

## Scoring

Findings are weighted by severity and normalised against the checks that
actually applied, so skipping a missing tool does not change your grade:

| Severity | Weight | WARN counts as |
| --- | --- | --- |
| CRITICAL | 25 | 12.5 |
| HIGH | 15 | 7.5 |
| MEDIUM | 8 | 4 |
| LOW | 3 | 1.5 |

`score = 100 - (deductions / applicable weights × 100)` → grade `A ≥ 90`,
`B ≥ 80`, `C ≥ 70`, `D ≥ 60`, `F < 60`.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | No findings |
| `1` | Warnings only |
| `2` | One or more failures |
| `3` | Score below `--min-score` (and no failures) |
| `64` | Invalid usage |
| `74` | Could not write the report file |

Use them in cron/CI:

```sh
sudo ./vps-hardening-audit.sh --json -o /var/log/audit.json || \
  echo "audit found issues" | mail -s "VPS audit" root
```

## JSON output

```json
{
  "tool": "vps-hardening-audit",
  "version": "0.3.0",
  "schema_version": 1,
  "generated_at": "2026-12-13T12:04:17Z",
  "read_only": true,
  "fixtures": false,
  "host": {
    "hostname": "web-01",
    "os": "Ubuntu 24.04.1 LTS",
    "kernel": "6.8.0-45-generic",
    "user": "root",
    "is_root": true
  },
  "summary": {
    "total": 62,
    "pass": 55,
    "warn": 4,
    "fail": 2,
    "skip": 1,
    "score": 88,
    "grade": "B"
  },
  "checks": [
    {
      "id": "FS-009",
      "category": "FS",
      "severity": "CRITICAL",
      "status": "FAIL",
      "title": "No non-root accounts have UID 0",
      "evidence": "non-root UID 0 account(s): backup",
      "remediation": "usermod -u <new-uid> <account>  # or delete the account after migrating its files"
    }
  ]
}
```

The JSON contract is stable within `schema_version: 1`. Unknown fields may be
added; consumers should ignore them.

## Safety model

`vps-hardening-audit` is an auditor, not a fixer.

- It never edits configuration, restarts services, changes permissions, or
  alters firewall rules.
- It writes only to stdout/stderr, or to the single path passed with
  `--output`.
- Commands it runs are read-only: `ufw status`, `iptables -S`, `nft list
  ruleset`, `ss -tuln`, `docker ps`, `apt list --upgradable`, `dnf updateinfo
  list`, `apk version -l`, `fail2ban-client status`, `sshd -T` (root only),
  `pgrep`, `sysctl`/`/proc/sys` reads, `openssl s_client` (with
  `--with-network`), `dig`.
- Fixture mode (`--fixtures`) never falls back to the real host for file
  contents or command output, so tests are hermetic.
- It is resilient to missing tools and to unprivileged execution; inability to
  observe a check is reported as `SKIP` with a reason.

Recommended workflow: run the audit, review the `FAIL`/`WARN` entries, apply the
remediation yourself, then re-run to confirm the score improved.

## Supported platforms

- Debian, Ubuntu and derivatives (apt/unattended-upgrades aware)
- RHEL, AlmaLinux, Rocky, Fedora (dnf-automatic, firewalld/nftables/iptables aware)
- Alpine and other BusyBox environments (apk/periodic aware, POSIX `sh`, no bashisms)
- Generic Linux hosts via `/proc`, `/sys`, `ss` or `netstat`
- macOS for development/testing (fixtures and live smoke tests)

Optional binaries (`ufw`, `nft`, `firewall-cmd`, `ss`, `openssl`, `dig`,
`fail2ban-client`) unlock additional checks; absence is handled gracefully.

## FAQ

### My cloud provider has a firewall. Why does FW-001 fail?

Hetzner Cloud Firewalls, AWS security groups and similar services filter
traffic before it reaches the VM. They are invisible from inside the guest, so
FW-001 ("an active **host** firewall is present") can be an expected finding
when no in-guest firewall is running. Keep the host firewall too: cloud rules
do not follow a snapshot to another provider, and private-network or
container-to-host traffic may bypass them.

Other findings are not excused by a cloud firewall. SSH configuration, file
permissions, sysctl values, password policy and pending patches live inside the
VM and are still scored.

### Docker published a port but `ufw status` looks clean. Why?

Docker does not use ufw. A published container port (`-p 5432:5432`) is DNAT'ed
in `nat PREROUTING` and forwarded through `FORWARD`, so it never reaches the
`INPUT` rules ufw writes — and Docker inserts its own `ACCEPT` rules ahead of
anything you add with `ufw deny`. Two consequences:

- `ufw status` can look clean while a database is reachable from the internet.
- With `"userland-proxy": false` in `/etc/docker/daemon.json` there is no host
  listener at all, so `ss -tuln` shows nothing either.

`vps-hardening-audit` handles both cases: `NET-001`–`NET-004` merge `docker ps`
into the socket inventory, `NET-005` lists what is published on all interfaces,
and `FW-005` fails when a non-web container port is published without a
`DOCKER-USER` guard. Typical fixes:

```sh
# preferred: publish on loopback and put a reverse proxy in front
docker run -p 127.0.0.1:5432:5432 postgres

# or filter the published port before Docker's own ACCEPT rules
iptables -I DOCKER-USER -i eth0 -p tcp --dport 5432 -j DROP
```

### Why does the score differ from the number of failures?

Scoring is normalised against the checks that actually applied, and weighted by
severity (see below). A single HIGH finding on a host with many optional checks
skipped will not produce the same score as the same finding on a host where
every check ran.

## Development

```sh
# Run the full suite (112 assertions, no external test framework)
sh tests/run_tests.sh

# Lint
shellcheck bin/vps-hardening-audit lib/*.sh checks/*.sh scripts/*.sh tests/run_tests.sh

# Rebuild the standalone script after changing lib/ or checks/
sh scripts/build-single-file.sh
```

### Layout

```text
bin/vps-hardening-audit     multi-file entrypoint (CLI + orchestration)
lib/core.sh                 fixture-aware IO, result recording, catalog
lib/scoring.sh              severity weights, summary, exit status
lib/report.sh               terminal and JSON reporters
checks/01_ssh.sh ...        one module per file, function check_<module>
scripts/build-single-file.sh bundles everything into dist/
tests/run_tests.sh          fixture-driven test runner
tests/fixtures/             hardened_host + vulnerable_host mock trees
```

Each module exposes a `check_<name>()` function that only reads through
`vha_path` / `vha_cmd` / `vha_file_meta` / `vha_sysctl_get`. That indirection is
what makes the fixture suite deterministic. Adding a check means: emit a
`vha_pass|warn|fail|skip` record, add its ID to `vha_catalog`, rebuild `dist/`,
and extend the tests.

### Fixtures

`tests/fixtures/hardened_host` models a well-configured VPS (score 100).
`tests/fixtures/vulnerable_host` models a neglected one (score in the teens,
exit 2). Recorded command output lives in `cmd/`, permission metadata in
`fs/permissions.txt`, and kernel state in `sysctl.txt`.

```sh
./bin/vps-hardening-audit --fixtures tests/fixtures/vulnerable_host --verbose
```

## CI

`.github/workflows/ci.yml` runs ShellCheck, the full suite under both `sh` and
`bash`, a stale-bundle check (`dist/` must match a fresh build), and an Alpine
container job to prove BusyBox compatibility.

## Contributing

Issues and pull requests are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md)
for the full workflow and keep the project's constraints:

1. POSIX `sh` only — no bashisms, no new runtime dependencies.
2. Read-only — no remediation execution, ever.
3. Every new check needs an ID, severity, evidence, remediation, catalog entry,
   and a fixture-backed test.
4. `shellcheck` clean and `sh tests/run_tests.sh` green before opening a PR.

## License

MIT — see [LICENSE](LICENSE).

Security reports: see [SECURITY.md](SECURITY.md).
