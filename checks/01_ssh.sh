#!/usr/bin/env sh
# checks/01_ssh.sh - SSH daemon configuration and host key permissions.
#
# Effective configuration is resolved in the same order as OpenSSH:
#   * when running as root on a live host, `sshd -T` is authoritative;
#   * otherwise the main sshd_config is parsed and every `Include` directive
#     is expanded in place (drop-ins are only read where the include sits,
#     which matches distro defaults and avoids assuming an include exists).
#
# OpenSSH uses the first obtained value, so parsing stops at the first match
# and at any `Match` block (per-connection overrides are not global policy).

VHA_SSHD_CONF=""
VHA_SSH_FLAT=""
_SSH_RUNTIME=""

_ssh_rootfs() {
  printf '%s' "${VHA_ROOTFS:-}"
}

# Map a logical Include path (absolute, or relative to /etc/ssh) into the
# fixture tree when fixtures are in use.
_ssh_resolve_include() {
  case "$1" in
    /*) printf '%s%s' "$(_ssh_rootfs)" "$1" ;;
    *)  printf '%s/etc/ssh/%s' "$(_ssh_rootfs)" "$1" ;;
  esac
}

# Print the effective config as a flat stream, expanding Include in place.
# Recursion runs in a subshell so each file keeps its own loop variables.
_ssh_expand_file() {
  _se_file=$1
  _se_depth=${2:-0}
  [ "$_se_depth" -le 5 ] || return 0
  [ -r "$_se_file" ] || return 0
  while IFS= read -r _se_line || [ -n "$_se_line" ]; do
    _se_kw=$(printf '%s\n' "$_se_line" | awk '{ print tolower($1) }')
    if [ "$_se_kw" = "include" ]; then
      _se_pat=$(printf '%s\n' "$_se_line" \
        | sed -e 's/^[[:space:]]*[Ii][Nn][Cc][Ll][Uu][Dd][Ee][[:space:]]*//' \
              -e 's/[[:space:]]*$//' -e 's/^"//' -e 's/"$//')
      _se_resolved=$(_ssh_resolve_include "$_se_pat")
      # shellcheck disable=SC2086  # intentional glob expansion of the Include pattern
      for _se_inc in $_se_resolved; do
        [ -f "$_se_inc" ] || continue
        ( _ssh_expand_file "$_se_inc" $((_se_depth + 1)) )
      done
    else
      printf '%s\n' "$_se_line"
    fi
  done < "$_se_file"
}

# First value for a keyword in a flattened config stream.
_ssh_parse_stream() {
  awk -v want="$1" '
    BEGIN { want = tolower(want) }
    {
      line = $0
      sub(/\r$/, "", line)
      sub(/^[ \t]+/, "", line)
      sub(/[ \t]+$/, "", line)
      if (line == "" || line ~ /^#/) next
      kw = line
      sub(/[ \t=].*/, "", kw)
      kw = tolower(kw)
      if (kw == "match") exit
      if (kw != want) next
      val = line
      sub(/^[^ \t=]+/, "", val)
      sub(/^[ \t=]+/, "", val)
      sub(/[ \t]+#.*$/, "", val)
      sub(/^"/, "", val)
      sub(/"$/, "", val)
      gsub(/[ \t]+/, " ", val)
      print val
      exit
    }'
}

# First value for a keyword in `sshd -T` output.
_ssh_parse_runtime() {
  awk -v want="$1" '
    tolower($1) == want {
      $1 = ""
      sub(/^[ \t]+/, "")
      print
      exit
    }'
}

_ssh_get() {
  _sg_want=$1
  _sg_val=""
  if [ -n "$_SSH_RUNTIME" ]; then
    _sg_val=$(printf '%s\n' "$_SSH_RUNTIME" | _ssh_parse_runtime "$_sg_want")
  fi
  if [ -z "$_sg_val" ] && [ -n "$VHA_SSH_FLAT" ]; then
    _sg_val=$(printf '%s\n' "$VHA_SSH_FLAT" | _ssh_parse_stream "$_sg_want")
    # ChallengeResponseAuthentication is the legacy spelling of
    # KbdInteractiveAuthentication; sshd treats them as the same option.
    if [ -z "$_sg_val" ] && [ "$_sg_want" = "kbdinteractiveauthentication" ]; then
      _sg_val=$(printf '%s\n' "$VHA_SSH_FLAT" | _ssh_parse_stream "challengeresponseauthentication")
    fi
  fi
  [ -n "$_sg_val" ] || return 1
  printf '%s' "$_sg_val"
}

_ssh_val() {
  _sv=$( _ssh_get "$1" )
  if [ -n "$_sv" ]; then
    vha_lower_trim "$_sv"
  else
    printf '%s' "$2"
  fi
}

# Convert sshd time values (30, 30s, 2m, 1h) to seconds.
_ssh_seconds() {
  _ss_val=$(vha_lower_trim "$1")
  case "$_ss_val" in
    *s|*m|*h) _ss_n=${_ss_val%?} ;;
    *)        _ss_n=$_ss_val ;;
  esac
  case "$_ss_n" in
    ''|*[!0-9]*) printf '0'; return 0 ;;
  esac
  case "$_ss_val" in
    *m) _ss_n=$((_ss_n * 60)) ;;
    *h) _ss_n=$((_ss_n * 3600)) ;;
  esac
  printf '%s' "$_ss_n"
}

# Remediation that writes a drop-in (OpenSSH keeps the first value) and makes
# sure the drop-in directory is actually included. Reload works on both
# Debian/Ubuntu (ssh) and RHEL/Fedora (sshd).
_ssh_remediate() {
  _sr_slug=$1
  _sr_l1=$2
  _sr_l2=${3:-}
  _sr_args="'$_sr_l1'"
  [ -n "$_sr_l2" ] && _sr_args="$_sr_args '$_sr_l2'"
  printf "printf '%%s\\\\n' %s > /etc/ssh/sshd_config.d/00-hardening-%s.conf && { grep -Eq '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\\.d/' /etc/ssh/sshd_config || sed -i '1s,^,Include /etc/ssh/sshd_config.d/*.conf\\\\n,' /etc/ssh/sshd_config; } && sshd -t && { systemctl reload ssh 2>/dev/null || systemctl reload sshd; }" \
    "$_sr_args" "$_sr_slug"
}

_ssh_skip_all() {
  _sa=$1
  vha_skip SSH-001 SSH MEDIUM "SSH daemon configuration file present" "$_sa"
  vha_skip SSH-002 SSH HIGH "Root login over SSH is restricted" "$_sa"
  vha_skip SSH-003 SSH HIGH "SSH password authentication is disabled" "$_sa"
  vha_skip SSH-004 SSH CRITICAL "SSH empty passwords are rejected" "$_sa"
  vha_skip SSH-005 SSH MEDIUM "SSH public key authentication is enabled" "$_sa"
  vha_skip SSH-006 SSH LOW "SSH X11 forwarding is disabled" "$_sa"
  vha_skip SSH-007 SSH MEDIUM "SSH MaxAuthTries is limited" "$_sa"
  vha_skip SSH-008 SSH LOW "SSH LoginGraceTime is bounded" "$_sa"
  vha_skip SSH-009 SSH HIGH "SSH host private keys are 0600 root-owned" "$_sa"
  vha_skip SSH-010 SSH LOW "SSH idle sessions are timed out" "$_sa"
  vha_skip SSH-011 SSH LOW "SSH access is restricted to explicit users/groups" "$_sa"
  vha_skip SSH-012 SSH MEDIUM "SSH keyboard-interactive password fallback is disabled" "$_sa"
}

check_ssh() {
  VHA_SSHD_CONF=$(vha_path /etc/ssh/sshd_config 2>/dev/null) || VHA_SSHD_CONF=""
  if [ -z "$VHA_SSHD_CONF" ]; then
    _ssh_skip_all "sshd is not installed (/etc/ssh/sshd_config not found)"
    return 0
  fi
  _ssh_conf_logical=$(vha_logical "$VHA_SSHD_CONF")
  VHA_SSH_FLAT=$(_ssh_expand_file "$VHA_SSHD_CONF" 0)

  # `sshd -T` prints the merged config but requires root and a live host.
  _SSH_RUNTIME=""
  if [ -z "${VHA_FIXTURES:-}" ] && vha_is_root && vha_have sshd; then
    _SSH_RUNTIME=$(sshd -T 2>/dev/null) || _SSH_RUNTIME=""
  fi

  vha_pass SSH-001 SSH MEDIUM "SSH daemon configuration file present" "$_ssh_conf_logical"

  # SSH-002 root login
  _rootlogin=$(_ssh_val permitrootlogin "prohibit-password")
  case "$_rootlogin" in
    no|prohibit-password|without-password|forced-commands-only)
      vha_pass SSH-002 SSH HIGH "Root login over SSH is restricted" "PermitRootLogin $_rootlogin" ;;
    *)
      vha_fail SSH-002 SSH HIGH "Root login over SSH is restricted" "PermitRootLogin $_rootlogin" \
        "$(_ssh_remediate root-login "PermitRootLogin prohibit-password")" ;;
  esac

  # SSH-003 password authentication
  _pwauth=$(_ssh_val passwordauthentication "yes")
  if [ "$_pwauth" = "no" ]; then
    vha_pass SSH-003 SSH HIGH "SSH password authentication is disabled" "PasswordAuthentication no"
  else
    vha_fail SSH-003 SSH HIGH "SSH password authentication is disabled" "PasswordAuthentication $_pwauth" \
      "$(_ssh_remediate password-auth "PasswordAuthentication no")"
  fi

  # SSH-004 empty passwords
  _emptypw=$(_ssh_val permitemptypasswords "no")
  if [ "$_emptypw" = "no" ]; then
    vha_pass SSH-004 SSH CRITICAL "SSH empty passwords are rejected" "PermitEmptyPasswords no"
  else
    vha_fail SSH-004 SSH CRITICAL "SSH empty passwords are rejected" "PermitEmptyPasswords $_emptypw" \
      "$(_ssh_remediate empty-passwords "PermitEmptyPasswords no")"
  fi

  # SSH-005 public key authentication
  _pubkey=$(_ssh_val pubkeyauthentication "yes")
  if [ "$_pubkey" = "yes" ]; then
    vha_pass SSH-005 SSH MEDIUM "SSH public key authentication is enabled" "PubkeyAuthentication yes"
  else
    vha_fail SSH-005 SSH MEDIUM "SSH public key authentication is enabled" "PubkeyAuthentication $_pubkey" \
      "$(_ssh_remediate pubkey-auth "PubkeyAuthentication yes")"
  fi

  # SSH-006 X11 forwarding
  _x11=$(_ssh_val x11forwarding "no")
  if [ "$_x11" = "no" ]; then
    vha_pass SSH-006 SSH LOW "SSH X11 forwarding is disabled" "X11Forwarding no"
  else
    vha_warn SSH-006 SSH LOW "SSH X11 forwarding is disabled" "X11Forwarding $_x11" \
      "$(_ssh_remediate x11-forwarding "X11Forwarding no")"
  fi

  # SSH-007 MaxAuthTries
  if _mat=$(_ssh_get maxauthtries); then
    _mat=$(vha_lower_trim "$_mat")
    if vha_int_le "$_mat" 4; then
      vha_pass SSH-007 SSH MEDIUM "SSH MaxAuthTries is limited" "MaxAuthTries $_mat"
    else
      vha_fail SSH-007 SSH MEDIUM "SSH MaxAuthTries is limited" "MaxAuthTries $_mat (> 4)" \
        "$(_ssh_remediate max-auth-tries "MaxAuthTries 4")"
    fi
  else
    vha_warn SSH-007 SSH MEDIUM "SSH MaxAuthTries is limited" "not set (OpenSSH default: 6)" \
      "$(_ssh_remediate max-auth-tries "MaxAuthTries 4")"
  fi

  # SSH-008 LoginGraceTime
  if _lgt=$(_ssh_get logingracetime); then
    _lgt_s=$(_ssh_seconds "$_lgt")
    if [ "$_lgt_s" -le 60 ] && [ "$_lgt_s" -gt 0 ] 2>/dev/null; then
      vha_pass SSH-008 SSH LOW "SSH LoginGraceTime is bounded" "LoginGraceTime $_lgt"
    else
      vha_warn SSH-008 SSH LOW "SSH LoginGraceTime is bounded" "LoginGraceTime $_lgt (> 60s)" \
        "$(_ssh_remediate login-grace-time "LoginGraceTime 30")"
    fi
  else
    vha_warn SSH-008 SSH LOW "SSH LoginGraceTime is bounded" "not set (OpenSSH default: 120s)" \
      "$(_ssh_remediate login-grace-time "LoginGraceTime 30")"
  fi

  # SSH-009 host key permissions
  if [ -n "$VHA_ROOTFS" ]; then _ssh_keydir="$VHA_ROOTFS/etc/ssh"; else _ssh_keydir="/etc/ssh"; fi
  _ssh_keys=0
  _ssh_bad=""
  for _sk in "$_ssh_keydir"/ssh_host_*_key; do
    [ -f "$_sk" ] || continue
    _ssh_keys=$((_ssh_keys + 1))
    _sk_logical=$(vha_logical "$_sk")
    _sk_meta=$(vha_file_meta "$_sk_logical" 2>/dev/null) || { _ssh_bad="$_ssh_bad ${_sk##*/}(unknown);"; continue; }
    _sk_mode=${_sk_meta%% *}
    _sk_owner=${_sk_meta#* }
    if [ "$_sk_mode" != "600" ] || [ "$_sk_owner" != "root" ]; then
      _ssh_bad="$_ssh_bad ${_sk##*/}($_sk_mode $_sk_owner);"
    fi
  done
  if [ "$_ssh_keys" -eq 0 ]; then
    vha_skip SSH-009 SSH HIGH "SSH host private keys are 0600 root-owned" "no host keys found in $_ssh_keydir"
  elif [ -z "$_ssh_bad" ]; then
    vha_pass SSH-009 SSH HIGH "SSH host private keys are 0600 root-owned" "$_ssh_keys host key(s) verified (0600 root)"
  else
    vha_fail SSH-009 SSH HIGH "SSH host private keys are 0600 root-owned" "insecure:$_ssh_bad" \
      "chown root:root /etc/ssh/ssh_host_*_key && chmod 600 /etc/ssh/ssh_host_*_key"
  fi

  # SSH-010 idle timeout
  if _cai=$(_ssh_get clientaliveinterval); then
    _cai=$(vha_lower_trim "$_cai")
    _cai_s=$(_ssh_seconds "$_cai")
    if [ "$_cai_s" -gt 0 ] 2>/dev/null; then
      vha_pass SSH-010 SSH LOW "SSH idle sessions are timed out" "ClientAliveInterval $_cai"
    else
      vha_warn SSH-010 SSH LOW "SSH idle sessions are timed out" "ClientAliveInterval $_cai" \
        "$(_ssh_remediate idle-timeout "ClientAliveInterval 300" "ClientAliveCountMax 2")"
    fi
  else
    vha_warn SSH-010 SSH LOW "SSH idle sessions are timed out" "not set (sessions never time out)" \
      "$(_ssh_remediate idle-timeout "ClientAliveInterval 300" "ClientAliveCountMax 2")"
  fi

  # SSH-011 user/group allow-list
  _allow=""
  if _au=$(_ssh_get allowusers); then _allow="AllowUsers $_au"; fi
  if _ag=$(_ssh_get allowgroups); then _allow="$_allow AllowGroups $_ag"; fi
  if [ -n "$_allow" ]; then
    vha_pass SSH-011 SSH LOW "SSH access is restricted to explicit users/groups" "$_allow"
  else
    vha_warn SSH-011 SSH LOW "SSH access is restricted to explicit users/groups" "no AllowUsers/AllowGroups directive" \
      "$(_ssh_remediate allow-list "AllowGroups ssh-users")"
  fi

  # SSH-012 keyboard-interactive fallback (legacy alias is handled in _ssh_get)
  _kbd=$(_ssh_val kbdinteractiveauthentication "unset")
  if [ "$_kbd" = "no" ]; then
    vha_pass SSH-012 SSH MEDIUM "SSH keyboard-interactive password fallback is disabled" "KbdInteractiveAuthentication no"
  elif [ "$_kbd" = "unset" ]; then
    vha_warn SSH-012 SSH MEDIUM "SSH keyboard-interactive password fallback is disabled" \
      "not set (may fall back to PAM password auth)" \
      "$(_ssh_remediate kbd-interactive "KbdInteractiveAuthentication no")"
  else
    vha_warn SSH-012 SSH MEDIUM "SSH keyboard-interactive password fallback is disabled" \
      "KbdInteractiveAuthentication $_kbd" \
      "$(_ssh_remediate kbd-interactive "KbdInteractiveAuthentication no")"
  fi
}
