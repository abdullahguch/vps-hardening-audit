#!/usr/bin/env sh
# checks/05_filesystem_perms.sh - ownership/permission hygiene for sensitive paths.
#
# Live mode uses stat(1). Fixture mode reads fs/permissions.txt so tests do
# not depend on the host's real permissions.

_fs_load() {
  _fs_meta=$(vha_file_meta "$1" 2>/dev/null) || return 1
  _FS_MODE=${_fs_meta%% *}
  _FS_OWNER=${_fs_meta#* }
  return 0
}

# True when group or other have a write bit.
_fs_nonroot_writable() {
  _fnw=$(printf '%s' "$1" | awk '
    { m = $0; n = length(m)
      if (n < 3) { print "?", "?"; exit }
      print substr(m, n - 1, 1), substr(m, n, 1) }')
  # shellcheck disable=SC2086
  set -- $_fnw
  case "$1" in 2|3|6|7) return 0 ;; esac
  case "$2" in 2|3|6|7) return 0 ;; esac
  return 1
}

_fs_no_other_perms() {
  case "$1" in
    *0) return 0 ;;
    *)  return 1 ;;
  esac
}

_fs_sticky() {
  [ "${#1}" -eq 4 ] || return 1
  case "$1" in 1*) return 0 ;; *) return 1 ;; esac
}

check_filesystem_perms() {
  # FS-001 /etc/shadow
  if ! _fs_load /etc/shadow; then
    vha_skip FS-001 FS CRITICAL "/etc/shadow permissions are restrictive" "/etc/shadow not readable"
  else
    case "$_FS_MODE" in
      600|640|400|440)
        if [ "$_FS_OWNER" = "root" ]; then
          vha_pass FS-001 FS CRITICAL "/etc/shadow permissions are restrictive" "/etc/shadow mode $_FS_MODE owner $_FS_OWNER"
        else
          vha_fail FS-001 FS CRITICAL "/etc/shadow permissions are restrictive" "/etc/shadow owner $_FS_OWNER (expected root)" \
            "chown root:shadow /etc/shadow && chmod 640 /etc/shadow"
        fi ;;
      *)
        vha_fail FS-001 FS CRITICAL "/etc/shadow permissions are restrictive" "/etc/shadow mode $_FS_MODE owner $_FS_OWNER" \
          "chown root:shadow /etc/shadow && chmod 640 /etc/shadow" ;;
    esac
  fi

  # FS-002 /etc/passwd
  if ! _fs_load /etc/passwd; then
    vha_skip FS-002 FS HIGH "/etc/passwd is not writable by non-root" "/etc/passwd not readable"
  elif _fs_nonroot_writable "$_FS_MODE"; then
    vha_fail FS-002 FS HIGH "/etc/passwd is not writable by non-root" "/etc/passwd mode $_FS_MODE is group/other-writable" \
      "chmod 644 /etc/passwd && chown root:root /etc/passwd"
  elif [ "$_FS_OWNER" != "root" ]; then
    vha_fail FS-002 FS HIGH "/etc/passwd is not writable by non-root" "/etc/passwd owner $_FS_OWNER (expected root)" \
      "chown root:root /etc/passwd"
  else
    vha_pass FS-002 FS HIGH "/etc/passwd is not writable by non-root" "/etc/passwd mode $_FS_MODE owner $_FS_OWNER"
  fi

  # FS-003 /etc/group + /etc/gshadow
  _fs3_bad=""
  if _fs_load /etc/group; then
    if _fs_nonroot_writable "$_FS_MODE"; then
      _fs3_bad="$_fs3_bad /etc/group(mode $_FS_MODE);"
    fi
    if [ "$_FS_OWNER" != "root" ]; then
      _fs3_bad="$_fs3_bad /etc/group(owner $_FS_OWNER);"
    fi
  fi
  if _fs_load /etc/gshadow; then
    if _fs_nonroot_writable "$_FS_MODE" || ! _fs_no_other_perms "$_FS_MODE"; then
      _fs3_bad="$_fs3_bad /etc/gshadow(mode $_FS_MODE);"
    fi
    if [ "$_FS_OWNER" != "root" ]; then
      _fs3_bad="$_fs3_bad /etc/gshadow(owner $_FS_OWNER);"
    fi
  fi
  if [ ! -r "${VHA_ROOTFS}/etc/group" ] && [ -z "$VHA_ROOTFS" ] && [ ! -r /etc/group ]; then
    vha_skip FS-003 FS MEDIUM "/etc/group and /etc/gshadow are protected" "not readable"
  elif [ -z "$_fs3_bad" ]; then
    vha_pass FS-003 FS MEDIUM "/etc/group and /etc/gshadow are protected" "/etc/group and /etc/gshadow are root-owned and not group/other-writable"
  else
    vha_fail FS-003 FS MEDIUM "/etc/group and /etc/gshadow are protected" "insecure:$_fs3_bad" \
      "chown root:root /etc/group /etc/gshadow && chmod 644 /etc/group && chmod 640 /etc/gshadow"
  fi

  # FS-004 sudoers
  if ! _fs_load /etc/sudoers; then
    vha_skip FS-004 FS HIGH "sudoers configuration is locked down" "/etc/sudoers not readable"
  else
    _fs4_bad=""
    case "$_FS_MODE" in
      440|400|000) : ;;
      *) _fs4_bad="$_fs4_bad /etc/sudoers(mode $_FS_MODE);" ;;
    esac
    if [ "$_FS_OWNER" != "root" ]; then
      _fs4_bad="$_fs4_bad /etc/sudoers(owner $_FS_OWNER);"
    fi
    _fs4_dir=""
    if [ -n "$VHA_ROOTFS" ]; then _fs4_dir="$VHA_ROOTFS/etc/sudoers.d"; else _fs4_dir="/etc/sudoers.d"; fi
    if [ -d "$_fs4_dir" ]; then
      for _fs4_f in "$_fs4_dir"/*; do
        [ -f "$_fs4_f" ] || continue
        _fs4_logical=$(vha_logical "$_fs4_f")
        if _fs_load "$_fs4_logical"; then
          if _fs_nonroot_writable "$_FS_MODE"; then
            _fs4_bad="$_fs4_bad $_fs4_logical(mode $_FS_MODE);"
          fi
        fi
      done
    fi
    if [ -z "$_fs4_bad" ]; then
      vha_pass FS-004 FS HIGH "sudoers configuration is locked down" "/etc/sudoers mode $_FS_MODE, drop-ins not group/other-writable"
    else
      vha_fail FS-004 FS HIGH "sudoers configuration is locked down" "insecure:$_fs4_bad" \
        "chown -R root:root /etc/sudoers /etc/sudoers.d && chmod 440 /etc/sudoers && chmod 440 /etc/sudoers.d/*"
    fi
  fi

  # FS-005 /root
  if ! _fs_load /root; then
    vha_skip FS-005 FS MEDIUM "/root is not accessible to other users" "/root not readable"
  else
    case "$_FS_MODE" in
      700|750|550|500)
        vha_pass FS-005 FS MEDIUM "/root is not accessible to other users" "/root mode $_FS_MODE owner $_FS_OWNER" ;;
      *)
        vha_fail FS-005 FS MEDIUM "/root is not accessible to other users" "/root mode $_FS_MODE" \
          "chmod 700 /root" ;;
    esac
  fi

  # FS-006 /tmp sticky bit
  if ! _fs_load /tmp; then
    vha_skip FS-006 FS MEDIUM "/tmp is sticky and not freely writable" "/tmp not readable"
  elif _fs_sticky "$_FS_MODE" && [ "$_FS_MODE" = "1777" ]; then
    vha_pass FS-006 FS MEDIUM "/tmp is sticky and not freely writable" "/tmp mode 1777"
  else
    vha_fail FS-006 FS MEDIUM "/tmp is sticky and not freely writable" "/tmp mode $_FS_MODE (expected 1777)" \
      "chmod 1777 /tmp"
  fi

  # FS-007 world-writable files under /etc
  _fs7=$(vha_cmd find_world_writable find /etc -xdev -type f -perm -0002 2>/dev/null); _fs7_rc=$?
  if [ "$_fs7_rc" -ne 0 ]; then
    vha_skip FS-007 FS HIGH "No world-writable files under /etc" "find(1) unavailable"
  elif [ -n "$_fs7" ]; then
    _fs7_n=$(printf '%s\n' "$_fs7" | grep -c . 2>/dev/null || true)
    vha_fail FS-007 FS HIGH "No world-writable files under /etc" \
      "$_fs7_n world-writable file(s) under /etc: $(printf '%s' "$_fs7" | tr '\n' ' ' | cut -c1-300)" \
      "chmod o-w \$(find /etc -xdev -type f -perm -0002)"
  else
    vha_pass FS-007 FS HIGH "No world-writable files under /etc" "no world-writable files found under /etc"
  fi

  # FS-008 cron configuration
  _fs8_bad=""
  _fs8_seen=0
  for _fs8_p in /etc/crontab /etc/cron.d /etc/cron.daily /etc/cron.hourly; do
    if _fs_load "$_fs8_p"; then
      _fs8_seen=$((_fs8_seen + 1))
      if _fs_nonroot_writable "$_FS_MODE"; then
        _fs8_bad="$_fs8_bad $_fs8_p(mode $_FS_MODE);"
      fi
    fi
  done
  if [ "$_fs8_seen" -eq 0 ]; then
    vha_skip FS-008 FS MEDIUM "Cron configuration is not writable by non-root" "no cron configuration found"
  elif [ -z "$_fs8_bad" ]; then
    vha_pass FS-008 FS MEDIUM "Cron configuration is not writable by non-root" \
      "cron files/directories checked: $_fs8_seen"
  else
    vha_fail FS-008 FS MEDIUM "Cron configuration is not writable by non-root" "insecure:$_fs8_bad" \
      "chmod 644 /etc/crontab && chmod 755 /etc/cron.d /etc/cron.daily /etc/cron.hourly"
  fi
}
