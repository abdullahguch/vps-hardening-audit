#!/usr/bin/env sh
# checks/06_kernel_sysctl.sh - kernel/network hardening flags.
#
# Fixture mode reads sysctl.txt ("key = value" lines); live mode reads
# /proc/sys directly. Values are never modified.

_sys_fix() {
  printf "printf '%%s = %%s\\\\n' '%s' '%s' >> /etc/sysctl.d/99-hardening.conf && sysctl --system" "$1" "$2"
}

# _sys_check ID SEVERITY TITLE KEY EXPECTED [warn|fail] [eq|ge]
_sys_check() {
  _sy_id=$1
  _sy_sev=$2
  _sy_title=$3
  _sy_key=$4
  _sy_want=$5
  _sy_onfail=${6:-fail}
  _sy_cmp=${7:-eq}

  _sy_val=$(vha_sysctl_get "$_sy_key" 2>/dev/null) || _sy_val=""
  if [ -z "$_sy_val" ]; then
    vha_skip "$_sy_id" SYS "$_sy_sev" "$_sy_title" "sysctl $_sy_key is not exposed by this kernel"
    return 0
  fi
  _sy_val=$(vha_lower_trim "$_sy_val")
  _sy_ok=0
  case "$_sy_cmp" in
    ge)
      case "$_sy_val$_sy_want" in
        *[!0-9]*) _sy_ok=0 ;;
        *) [ "$_sy_val" -ge "$_sy_want" ] && _sy_ok=1 ;;
      esac ;;
    *)
      [ "$_sy_val" = "$_sy_want" ] && _sy_ok=1 ;;
  esac

  if [ "$_sy_ok" -eq 1 ]; then
    vha_pass "$_sy_id" SYS "$_sy_sev" "$_sy_title" "$_sy_key = $_sy_val"
  elif [ "$_sy_onfail" = "warn" ]; then
    vha_warn "$_sy_id" SYS "$_sy_sev" "$_sy_title" "$_sy_key = $_sy_val (preferred: $_sy_want)" \
      "$(_sys_fix "$_sy_key" "$_sy_want")"
  else
    vha_fail "$_sy_id" SYS "$_sy_sev" "$_sy_title" "$_sy_key = $_sy_val (expected $_sy_want)" \
      "$(_sys_fix "$_sy_key" "$_sy_want")"
  fi
}

_sys_auditd() {
  if ! vha_path /etc/audit/auditd.conf >/dev/null 2>&1; then
    vha_skip SYS-019 SYS MEDIUM "auditd is installed with audit rules" "auditd is not installed"
    return 0
  fi
  _sy_audit_rules=0
  _sy_audit_files=""
  for _sy_afp in "${VHA_ROOTFS}"/etc/audit/rules.d/*.rules "${VHA_ROOTFS}/etc/audit/audit.rules"; do
    [ -f "$_sy_afp" ] || continue
    _sy_n=$(grep -Evc '^[[:space:]]*(#|$)' "$_sy_afp" 2>/dev/null || true)
    case "$_sy_n" in ''|*[!0-9]*) _sy_n=0 ;; esac
    if [ "$_sy_n" -gt 0 ]; then
      _sy_audit_rules=$((_sy_audit_rules + _sy_n))
      _sy_audit_files="$_sy_audit_files $(vha_logical "$_sy_afp")"
    fi
  done
  if [ "$_sy_audit_rules" -gt 0 ]; then
    vha_pass SYS-019 SYS MEDIUM "auditd is installed with audit rules" \
      "$_sy_audit_rules audit rule(s) in:$_sy_audit_files"
  else
    vha_warn SYS-019 SYS MEDIUM "auditd is installed with audit rules" \
      "auditd is configured but no audit rules were found" \
      "printf '%s\\n' '-w /etc/passwd -p wa -k identity' '-w /etc/shadow -p wa -k identity' > /etc/audit/rules.d/50-identity.rules && augenrules --load"
  fi
}

_sys_mac() {
  _sy_mac=""
  _sy_mac_state=""
  if vha_path /sys/fs/selinux/enforce >/dev/null 2>&1; then
    _sy_mac="SELinux"
    if [ "$(vha_cat /sys/fs/selinux/enforce 2>/dev/null)" = "1" ]; then
      _sy_mac_state="enforcing"
    else
      _sy_mac_state="permissive"
    fi
  elif vha_path /sys/module/apparmor/parameters/enabled >/dev/null 2>&1; then
    _sy_mac="AppArmor"
    case "$(vha_cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" in
      Y|y) _sy_mac_state="enabled" ;;
      *)   _sy_mac_state="disabled" ;;
    esac
  elif vha_path /etc/selinux/config >/dev/null 2>&1; then
    _sy_mac="SELinux"
    _sy_mac_state=$(vha_cat /etc/selinux/config 2>/dev/null \
      | sed -n 's/^SELINUX=\(.*\)$/\1/p' | head -n 1 | tr '[:upper:]' '[:lower:]')
    [ -n "$_sy_mac_state" ] || _sy_mac_state="unknown"
  fi

  if [ -z "$_sy_mac" ]; then
    vha_skip SYS-020 SYS HIGH "A mandatory access control framework is enforcing" \
      "neither SELinux nor AppArmor was detected"
  elif [ "$_sy_mac_state" = "enforcing" ] || [ "$_sy_mac_state" = "enabled" ]; then
    vha_pass SYS-020 SYS HIGH "A mandatory access control framework is enforcing" "$_sy_mac $_sy_mac_state"
  else
    vha_warn SYS-020 SYS HIGH "A mandatory access control framework is enforcing" \
      "$_sy_mac is $_sy_mac_state" \
      "set SELINUX=enforcing in /etc/selinux/config (reboot) or enable AppArmor profiles, e.g. 'aa-enforce /etc/apparmor.d/*'"
  fi
}

check_kernel_sysctl() {
  _sys_check SYS-001 MEDIUM "ASLR is enabled (randomize_va_space=2)" \
    kernel.randomize_va_space 2
  _sys_check SYS-002 HIGH "TCP SYN cookies are enabled" \
    net.ipv4.tcp_syncookies 1
  _sys_check SYS-003 MEDIUM "Reverse path filtering is enabled" \
    net.ipv4.conf.all.rp_filter 1
  _sys_check SYS-004 MEDIUM "ICMP redirects are not accepted" \
    net.ipv4.conf.all.accept_redirects 0
  _sys_check SYS-005 LOW "ICMP redirects are not sent" \
    net.ipv4.conf.all.send_redirects 0
  _sys_check SYS-006 MEDIUM "Source-routed packets are rejected" \
    net.ipv4.conf.all.accept_source_route 0
  _sys_check SYS-007 LOW "Broadcast ICMP echo requests are ignored" \
    net.ipv4.icmp_echo_ignore_broadcasts 1
  _sys_check SYS-008 LOW "IP forwarding is disabled (non-router hosts)" \
    net.ipv4.ip_forward 0 warn
  _sys_check SYS-009 LOW "Martian packet logging is enabled" \
    net.ipv4.conf.all.log_martians 1
  _sys_check SYS-010 MEDIUM "Core dumps for setuid programs are disabled" \
    fs.suid_dumpable 0
  _sys_check SYS-011 LOW "Hardlinks to protected files are restricted" \
    fs.protected_hardlinks 1
  _sys_check SYS-012 MEDIUM "IPv6 redirects are not accepted" \
    net.ipv6.conf.all.accept_redirects 0
  _sys_check SYS-013 MEDIUM "IPv6 source-routed packets are rejected" \
    net.ipv6.conf.all.accept_source_route 0
  _sys_check SYS-014 LOW "Symlinks in world-writable directories are protected" \
    fs.protected_symlinks 1
  _sys_check SYS-015 LOW "Regular files in world-writable directories are protected" \
    fs.protected_regular 2
  _sys_check SYS-016 LOW "Kernel ring buffer is restricted to root" \
    kernel.dmesg_restrict 1
  _sys_check SYS-017 LOW "Kernel pointers are hidden from unprivileged users" \
    kernel.kptr_restrict 1 fail ge
  _sys_check SYS-018 MEDIUM "ptrace is restricted to descendants" \
    kernel.yama.ptrace_scope 1 fail ge
  _sys_auditd
  _sys_mac
}
