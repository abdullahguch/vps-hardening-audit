#!/usr/bin/env sh
# checks/04_system_updates.sh - automatic security updates and pending patches.
#
# Supports Debian/Ubuntu (apt + unattended-upgrades), RHEL/Fedora family
# (dnf + dnf-automatic) and Alpine (apk + periodic cron). Hosts with an
# unknown package manager are reported as SKIP with guidance instead of being
# scored as failures. Nothing is installed or upgraded.

_upd_reboot_marker() {
  if vha_path /var/run/reboot-required >/dev/null 2>&1; then
    printf '/var/run/reboot-required'
    return 0
  fi
  if vha_path /run/reboot-required >/dev/null 2>&1; then
    printf '/run/reboot-required'
    return 0
  fi
  return 1
}

_upd_check_apt() {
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
}

_upd_check_dnf() {
  _upd_dnf="$_upd_root/etc/dnf/automatic.conf"
  if [ -r "$_upd_dnf" ] && grep -Eq '^[[:space:]]*apply_updates[[:space:]]*=[[:space:]]*yes' "$_upd_dnf" 2>/dev/null; then
    vha_pass UPD-001 UPD MEDIUM "Unattended security upgrades are configured" \
      "apply_updates = yes in /etc/dnf/automatic.conf"
  elif [ -r "$_upd_dnf" ]; then
    vha_warn UPD-001 UPD MEDIUM "Unattended security upgrades are configured" \
      "dnf-automatic is configured but apply_updates is not yes" \
      "sed -i 's/^[[:space:]]*apply_updates.*/apply_updates = yes/' /etc/dnf/automatic.conf && systemctl enable --now dnf-automatic.timer"
  else
    vha_warn UPD-001 UPD MEDIUM "Unattended security upgrades are configured" \
      "dnf-automatic is not configured" \
      "dnf install -y dnf-automatic && sed -i 's/^[[:space:]]*apply_updates.*/apply_updates = yes/' /etc/dnf/automatic.conf && systemctl enable --now dnf-automatic.timer"
  fi

  if [ -r "$_upd_dnf" ] && grep -Eq '^[[:space:]]*upgrade_type[[:space:]]*=[[:space:]]*security' "$_upd_dnf" 2>/dev/null; then
    vha_pass UPD-002 UPD MEDIUM "Security repository is enabled for auto-updates" \
      "dnf-automatic upgrade_type = security"
  else
    vha_warn UPD-002 UPD MEDIUM "Security repository is enabled for auto-updates" \
      "dnf-automatic is not restricted to security updates" \
      "sed -i 's/^[[:space:]]*upgrade_type.*/upgrade_type = security/' /etc/dnf/automatic.conf && systemctl restart dnf-automatic.timer"
  fi

  _upd_listing=$(vha_cmd dnf_security dnf -q updateinfo list --security 2>/dev/null); _upd_rc=$?
  if [ "$_upd_rc" -ne 0 ]; then
    vha_skip UPD-003 UPD HIGH "No pending security updates" \
      "dnf metadata not available (run 'dnf updateinfo list --security' as root)"
  else
    _upd_sec_count=$(printf '%s\n' "$_upd_listing" | awk 'NF > 0' | wc -l | tr -d ' ')
    case "$_upd_sec_count" in ''|*[!0-9]*) _upd_sec_count=0 ;; esac
    if [ "$_upd_sec_count" -eq 0 ]; then
      vha_pass UPD-003 UPD HIGH "No pending security updates" "dnf reports no pending security updates"
    else
      vha_fail UPD-003 UPD HIGH "No pending security updates" \
        "$_upd_sec_count pending security update(s)" \
        "dnf upgrade --security -y && (command -v needs-restarting >/dev/null && needs-restarting -r)"
    fi
  fi
}

_upd_check_apk() {
  _upd_cron_hit=""
  for _upd_cf in "$_upd_root/etc/crontabs/root" "$_upd_root"/etc/periodic/daily/*; do
    [ -f "$_upd_cf" ] || continue
    if grep -Eq '(^|[[:space:]])apk[[:space:]]+upgrade' "$_upd_cf" 2>/dev/null; then
      _upd_cron_hit=$_upd_cf
      break
    fi
  done
  if [ -n "$_upd_cron_hit" ]; then
    vha_pass UPD-001 UPD MEDIUM "Unattended security upgrades are configured" \
      "scheduled apk upgrade found in $(vha_logical "$_upd_cron_hit")"
  else
    vha_warn UPD-001 UPD MEDIUM "Unattended security upgrades are configured" \
      "no scheduled apk upgrade found" \
      "printf '0 4 * * * apk upgrade --available\\n' >> /etc/crontabs/root && rc-service crond restart"
  fi

  if [ -r "$_upd_root/etc/apk/repositories" ] && grep -q . "$_upd_root/etc/apk/repositories" 2>/dev/null; then
    vha_pass UPD-002 UPD MEDIUM "Security repository is enabled for auto-updates" \
      "Alpine repositories are configured (fixes ship in main/community)"
  else
    vha_warn UPD-002 UPD MEDIUM "Security repository is enabled for auto-updates" \
      "no configured Alpine repositories" \
      "printf '%s\\n' 'https://dl-cdn.alpinelinux.org/alpine/latest-stable/main' 'https://dl-cdn.alpinelinux.org/alpine/latest-stable/community' > /etc/apk/repositories"
  fi

  _upd_listing=$(vha_cmd apk_version apk version -l '<' 2>/dev/null); _upd_rc=$?
  if [ "$_upd_rc" -ne 0 ]; then
    vha_skip UPD-003 UPD HIGH "No pending security updates" \
      "apk index not available (run 'apk update' as root)"
  else
    _upd_sec_count=$(printf '%s\n' "$_upd_listing" | awk 'NR > 1 && NF > 0' | wc -l | tr -d ' ')
    case "$_upd_sec_count" in ''|*[!0-9]*) _upd_sec_count=0 ;; esac
    if [ "$_upd_sec_count" -eq 0 ]; then
      vha_pass UPD-003 UPD HIGH "No pending security updates" "apk reports no pending package updates"
    else
      vha_fail UPD-003 UPD HIGH "No pending security updates" \
        "$_upd_sec_count pending package update(s)" \
        "apk update && apk upgrade --available"
    fi
  fi
}

check_system_updates() {
  _upd_root="$VHA_ROOTFS"
  _upd_family=""
  if [ -d "$_upd_root/etc/apt" ] || [ -f "$_upd_root/etc/apt/sources.list" ]; then
    _upd_family="apt"
  elif [ -d "$_upd_root/etc/dnf" ] || [ -f "$_upd_root/etc/dnf/automatic.conf" ] \
    || [ -d "$_upd_root/etc/yum.repos.d" ] || [ -f "$_upd_root/etc/yum.conf" ]; then
    _upd_family="dnf"
  elif [ -d "$_upd_root/etc/apk" ] || [ -f "$_upd_root/etc/apk/repositories" ]; then
    _upd_family="apk"
  else
    case "$(vha_os_id)" in
      debian|ubuntu|linuxmint|pop|kali|raspbian) _upd_family="apt" ;;
      fedora|rhel|centos|rocky|almalinux|ol|oracle) _upd_family="dnf" ;;
      alpine) _upd_family="apk" ;;
    esac
  fi

  case "$_upd_family" in
    apt)
      _upd_check_apt ;;
    dnf)
      _upd_check_dnf ;;
    apk)
      _upd_check_apk ;;
    *)
      _upd_msg="unsupported package manager (no apt/dnf/apk detected)"
      vha_skip UPD-001 UPD MEDIUM "Unattended security upgrades are configured" "$_upd_msg"
      vha_skip UPD-002 UPD MEDIUM "Security repository is enabled for auto-updates" "$_upd_msg"
      vha_skip UPD-003 UPD HIGH "No pending security updates" "$_upd_msg"
      vha_skip UPD-004 UPD LOW "No pending reboot for kernel/library updates" "$_upd_msg"
      return 0 ;;
  esac

  # UPD-004 pending reboot (shared)
  if _upd_marker=$(_upd_reboot_marker); then
    vha_warn UPD-004 UPD LOW "No pending reboot for kernel/library updates" \
      "$_upd_marker exists" \
      "Schedule a reboot during a maintenance window: shutdown -r +5 'security reboot'"
  elif [ "$_upd_family" = "dnf" ]; then
    _upd_nr=$(vha_cmd needs_restarting dnf needs-restarting -r 2>/dev/null); _upd_nr_rc=$?
    case "$_upd_nr_rc" in
      0) vha_pass UPD-004 UPD LOW "No pending reboot for kernel/library updates" \
           "needs-restarting reports no reboot required" ;;
      1) vha_warn UPD-004 UPD LOW "No pending reboot for kernel/library updates" \
           "needs-restarting reports a reboot is required" \
           "Schedule a reboot during a maintenance window: shutdown -r +5 'security reboot'" ;;
      *) vha_skip UPD-004 UPD LOW "No pending reboot for kernel/library updates" \
           "needs-restarting unavailable; check manually" ;;
    esac
  elif [ "$_upd_family" = "apk" ]; then
    vha_skip UPD-004 UPD LOW "No pending reboot for kernel/library updates" \
      "Alpine has no reboot marker; reboot after kernel upgrades"
  else
    vha_pass UPD-004 UPD LOW "No pending reboot for kernel/library updates" \
      "no /var/run/reboot-required marker"
  fi
}
