#!/usr/bin/env sh
# checks/06_kernel_sysctl.sh - kernel/network hardening flags.
#
# Fixture mode reads sysctl.txt ("key = value" lines); live mode reads
# /proc/sys directly. Values are never modified.

_sys_check() {
  # id severity title key expected remediation
  _sy_id=$1
  _sy_sev=$2
  _sy_title=$3
  _sy_key=$4
  _sy_want=$5
  _sy_fix=$6

  _sy_val=$(vha_sysctl_get "$_sy_key" 2>/dev/null) || _sy_val=""
  if [ -z "$_sy_val" ]; then
    vha_skip "$_sy_id" SYS "$_sy_sev" "$_sy_title" "sysctl $_sy_key is not exposed by this kernel"
    return 0
  fi
  _sy_val=$(vha_lower_trim "$_sy_val")
  if [ "$_sy_val" = "$_sy_want" ]; then
    vha_pass "$_sy_id" SYS "$_sy_sev" "$_sy_title" "$_sy_key = $_sy_val"
  else
    vha_fail "$_sy_id" SYS "$_sy_sev" "$_sy_title" "$_sy_key = $_sy_val (expected $_sy_want)" \
      "printf '%s = %s\\n' '$_sy_key' '$_sy_want' > /etc/sysctl.d/99-hardening.conf && sysctl --system"
  fi
}

check_kernel_sysctl() {
  _sys_check SYS-001 MEDIUM "ASLR is enabled (randomize_va_space=2)" \
    kernel.randomize_va_space 2 ""
  _sys_check SYS-002 HIGH "TCP SYN cookies are enabled" \
    net.ipv4.tcp_syncookies 1 ""
  _sys_check SYS-003 MEDIUM "Reverse path filtering is enabled" \
    net.ipv4.conf.all.rp_filter 1 ""
  _sys_check SYS-004 MEDIUM "ICMP redirects are not accepted" \
    net.ipv4.conf.all.accept_redirects 0 ""
  _sys_check SYS-005 LOW "ICMP redirects are not sent" \
    net.ipv4.conf.all.send_redirects 0 ""
  _sys_check SYS-006 MEDIUM "Source-routed packets are rejected" \
    net.ipv4.conf.all.accept_source_route 0 ""
  _sys_check SYS-007 LOW "Broadcast ICMP echo requests are ignored" \
    net.ipv4.icmp_echo_ignore_broadcasts 1 ""
  _sys_check SYS-008 LOW "IP forwarding is disabled (non-router hosts)" \
    net.ipv4.ip_forward 0 ""
  _sys_check SYS-009 LOW "Martian packet logging is enabled" \
    net.ipv4.conf.all.log_martians 1 ""
  _sys_check SYS-010 MEDIUM "Core dumps for setuid programs are disabled" \
    fs.suid_dumpable 0 ""
  _sys_check SYS-011 LOW "Hardlinks to protected files are restricted" \
    fs.protected_hardlinks 1 ""
}
