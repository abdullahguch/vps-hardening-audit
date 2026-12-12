#!/usr/bin/env sh
# checks/04_system_updates.sh - automatic security updates and pending patches.
#
# Debian/Ubuntu focused (unattended-upgrades + apt). Hosts without apt are
# reported as SKIP with guidance instead of being scored as failures.

check_system_updates() {
  _upd_root="$VHA_ROOTFS"
  if [ ! -d "$_upd_root/etc/apt" ]; then
    _upd_msg="not a Debian/Ubuntu host (no /etc/apt); use dnf-automatic or equivalent"
    vha_skip UPD-001 UPD MEDIUM "Unattended security upgrades are configured" "$_upd_msg"
    vha_skip UPD-002 UPD MEDIUM "Security repository is enabled for auto-updates" "$_upd_msg"
    vha_skip UPD-003 UPD HIGH "No pending security updates" "$_upd_msg"
    vha_skip UPD-004 UPD LOW "No pending reboot for kernel/library updates" "$_upd_msg"
    return 0
  fi

  # UPD-001 automatic upgrades enabled
  _upd_auto="$_upd_root/etc/apt/apt.conf.d/20auto-upgrades"
  if [ -r "$_upd_auto" ] && grep -Eq 'Unattended-Upgrade[[:space:]]+"1"' "$_upd_auto" 2>/dev/null; then
    vha_pass UPD-001 UPD MEDIUM "Unattended security upgrades are configured" \
      "APT::Periodic::Unattended-Upgrade \"1\" in 20auto-upgrades"
  elif [ -r "$_upd_auto" ]; then
    vha_warn UPD-001 UPD MEDIUM "Unattended security upgrades are configured" \
      "20auto-upgrades exists but Unattended-Upgrade is not \"1\"" \
      "printf 'APT::Periodic::Update-Package-Lists \"1\";\\nAPT::Periodic::Unattended-Upgrade \"1\";\\n' > /etc/apt/apt.conf.d/20auto-upgrades"
  else
    vha_warn UPD-001 UPD MEDIUM "Unattended security upgrades are configured" \
      "unattended-upgrades is not configured" \
      "apt-get install -y unattended-upgrades && dpkg-reconfigure -plow unattended-upgrades"
  fi

  # UPD-002 security origin enabled
  _upd_sec="$_upd_root/etc/apt/apt.conf.d/50unattended-upgrades"
  if [ -r "$_upd_sec" ] && grep -Eq '^[[:space:]]*"[^"]*-security"' "$_upd_sec" 2>/dev/null; then
    vha_pass UPD-002 UPD MEDIUM "Security repository is enabled for auto-updates" \
      "security origin enabled in 50unattended-upgrades"
  else
    vha_warn UPD-002 UPD MEDIUM "Security repository is enabled for auto-updates" \
      "no enabled -security origin in 50unattended-upgrades" \
      "sed -i 's|^//\\(.*-security.*\\)|\\1|' /etc/apt/apt.conf.d/50unattended-upgrades"
  fi

  # UPD-003 pending security updates
  _upd_listing=$(vha_cmd apt_upgradable apt list --upgradable 2>/dev/null); _upd_rc=$?
  if [ "$_upd_rc" -ne 0 ]; then
    vha_skip UPD-003 UPD HIGH "No pending security updates" \
      "apt is unavailable or unreadable (run 'apt update' as root to refresh metadata)"
  else
    _upd_sec_count=$(printf '%s\n' "$_upd_listing" | grep -c -- '-security' 2>/dev/null || true)
    case "$_upd_sec_count" in ''|*[!0-9]*) _upd_sec_count=0 ;; esac
    if [ "$_upd_sec_count" -eq 0 ]; then
      vha_pass UPD-003 UPD HIGH "No pending security updates" "no pending updates from the security repository"
    else
      vha_fail UPD-003 UPD HIGH "No pending security updates" \
        "$_upd_sec_count pending security update(s)" \
        "apt-get update && apt-get upgrade -y && (command -v unattended-upgrade >/dev/null && unattended-upgrade -d)"
    fi
  fi

  # UPD-004 reboot pending
  if vha_path /var/run/reboot-required >/dev/null 2>&1; then
    vha_warn UPD-004 UPD LOW "No pending reboot for kernel/library updates" \
      "/var/run/reboot-required exists" \
      "Schedule a reboot during a maintenance window: shutdown -r +5 'security reboot'"
  else
    vha_pass UPD-004 UPD LOW "No pending reboot for kernel/library updates" \
      "no /var/run/reboot-required marker"
  fi
}
