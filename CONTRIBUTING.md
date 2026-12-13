# Contributing

Thanks for improving `vps-hardening-audit`.

## Ground rules

1. **POSIX `sh` only.** No bashisms, no arrays, no `local`, no new runtime
   dependencies. The tool must run on Debian, RHEL and Alpine with BusyBox ash.
2. **Read-only.** A check may read files, `/proc`, `/sys` and run read-only
   commands. It must never write, restart a service, change permissions or
   alter firewall rules. Remediation is printed, never executed.
3. **Deterministic tests.** Every host read goes through `vha_path`, `vha_cat`,
   `vha_cmd`, `vha_file_meta` or `vha_sysctl_get` so fixtures can substitute
   for the host.
4. **No noisy findings.** If a fact cannot be observed (non-root, missing tool),
   emit `SKIP` with a reason. Do not guess.

## Development workflow

```sh
# 1. Run the suite
sh tests/run_tests.sh

# 2. Lint (CI pins ShellCheck 0.10.0; newer versions should also pass)
shellcheck bin/vps-hardening-audit lib/*.sh checks/*.sh scripts/*.sh tests/run_tests.sh

# 3. Rebuild the standalone bundle after touching lib/ or checks/
sh scripts/build-single-file.sh
```

The suite fails if `dist/vps-hardening-audit.sh` differs from a fresh build, so
always rebuild and commit `dist/` together with the source change.

## Adding a check

1. Pick the next free ID in the module (`SSH-013`, `FW-005`, ...).
2. Emit exactly one result with `vha_pass`, `vha_warn`, `vha_fail` or `vha_skip`:
   ID, severity, status, title, evidence, remediation.
3. Add the ID, severity and title to `vha_catalog` in `lib/core.sh`.
4. Add or adjust fixture data under `tests/fixtures/{hardened_host,vulnerable_host}`
   so the hardened host stays at 100 and the vulnerable host fails the check.
5. Add assertions to `tests/run_tests.sh` (positive and negative case).
6. Rebuild `dist/`, update the catalog table in `README.md`, and run everything.

## Commit style

Small, focused commits with an imperative subject, for example:

```text
Add docker socket and docker group checks
Fix sysctl remediation to append instead of truncate
```

Do not commit local agent instructions, editor state, reports or secrets.
`YAPILACAKLAR.md` and `AGENTS.md` are intentionally untracked.

## Reporting issues

Use the GitHub issue tracker for bugs and feature requests, and
[SECURITY.md](SECURITY.md) for anything sensitive.
