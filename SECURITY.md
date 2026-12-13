# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| `0.2.x` | Yes |
| `0.1.x` | No (superseded) |

## Reporting a vulnerability

Please report security issues privately through GitHub:

<https://github.com/abdullahguch/vps-hardening-audit/security/advisories/new>

Do not open a public issue for:

- a check that could modify the host (any write, restart or firewall change);
- a remediation command that is incorrect or unsafe to run;
- a parsing bug that causes a false PASS or hides a real finding;
- command injection, path traversal or data leakage through fixtures or JSON output.

Include the version (`vps-hardening-audit --version`), the command you ran, the
relevant check ID, and the output with secrets redacted. Reports are usually
acknowledged within 3 business days.

## Scope

`vps-hardening-audit` is deliberately read-only. It reads files under `/etc`,
`/proc`, `/sys` and `/var`, runs read-only inspection commands, and writes only
to stdout/stderr or the single path passed with `--output`. Any behaviour that
contradicts this is a security bug.

The tool does not audit its own remediation commands' side effects: those are
printed for a human to review and run. Treat them as suggestions, review them,
and test them on a non-production host first.

## Dependency and supply chain

There are no runtime dependencies beyond a POSIX shell and standard Linux
utilities. The standalone build in `dist/` is generated from the tracked source
and verified by CI (`scripts/build-single-file.sh` must reproduce it byte for
byte). Release artifacts are pinned by tag and published with a SHA256
checksum in the README.
