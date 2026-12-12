#!/usr/bin/env sh
# checks/01_ssh.sh - SSH daemon configuration and host key permissions.
#
# Reads /etc/ssh/sshd_config plus /etc/ssh/sshd_config.d/*.conf (drop-ins).
# OpenSSH uses the first obtained value, and distribution drop-ins are
# included before the main settings, so drop-ins are evaluated first.

VHA_SSHD_CONF=""

_ssh_config_files() {
  _sc_dir=""
  if [ -n "$VHA_ROOTFS" ]; then
    _sc_dir="$VHA_ROOTFS/etc/ssh/sshd_config.d"
  else
    _sc_dir="/etc/ssh/sshd_config.d"
  fi
  if [ -d "$_sc_dir" ]; then
    for _sc_f in "$_sc_dir"/*.conf; do
      [ -f "$_sc_f" ] || continue
      printf '%s\n' "$_sc_f"
    done
  fi
}

_ssh_parse_file() {
  awk -v want="$2" '
    BEGIN { want = tolower(want); found = 0 }
    {
      line = $0
      sub(/#.*/, "", line)
      gsub(/^[ \t]+|[ \t]+$/, "", line)
      if (line == "") next
      n = split(line, a, /[ \t=]+/)
      k = tolower(a[1])
      if (k == "match") exit
      if (k == want && !found) {
        v = ""
        for (i = 2; i <= n; i++) {
          if (a[i] == "") continue
          v = (v == "" ? a[i] : v " " a[i])
        }
        print v
        found = 1
        exit
      }
    }
  ' "$1"
}

# First matching value for a keyword, or nothing.
_ssh_get() {
  _sg_val=""
  for _sg_f in $(_ssh_config_files); do
    _sg_val=$(_ssh_parse_file "$_sg_f" "$1")
    if [ -n "$_sg_val" ]; then
      printf '%s' "$_sg_val"
      return 0
    fi
  done
  _sg_val=$(_ssh_parse_file "$VHA_SSHD_CONF" "$1")
  if [ -n "$_sg_val" ]; then
    printf '%s' "$_sg_val"
    return 0
  fi
  return 1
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

  vha_pass SSH-001 SSH MEDIUM "SSH daemon configuration file present" "$_ssh_conf_logical"

  # SSH-002 root login
  _rootlogin=$(_ssh_val permitrootlogin "prohibit-password")
  case "$_rootlogin" in
    no|prohibit-password|without-password|forced-commands-only)
      vha_pass SSH-002 SSH HIGH "Root login over SSH is restricted" "PermitRootLogin $_rootlogin" ;;
    *)
      vha_fail SSH-002 SSH HIGH "Root login over SSH is restricted" "PermitRootLogin $_rootlogin" \
        "sed -i 's/^#*PermitRootLogin.*/PermitRootLogin prohibit-password/' /etc/ssh/sshd_config && sshd -t && systemctl reload sshd" ;;
  esac

  # SSH-003 password authentication
  _pwauth=$(_ssh_val passwordauthentication "yes")
  if [ "$_pwauth" = "no" ]; then
    vha_pass SSH-003 SSH HIGH "SSH password authentication is disabled" "PasswordAuthentication no"
  else
    vha_fail SSH-003 SSH HIGH "SSH password authentication is disabled" "PasswordAuthentication $_pwauth" \
      "sed -i 's/^#*PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config && sshd -t && systemctl reload sshd"
  fi

  # SSH-004 empty passwords
  _emptypw=$(_ssh_val permitemptypasswords "no")
  if [ "$_emptypw" = "no" ]; then
    vha_pass SSH-004 SSH CRITICAL "SSH empty passwords are rejected" "PermitEmptyPasswords no"
  else
    vha_fail SSH-004 SSH CRITICAL "SSH empty passwords are rejected" "PermitEmptyPasswords $_emptypw" \
      "sed -i 's/^#*PermitEmptyPasswords.*/PermitEmptyPasswords no/' /etc/ssh/sshd_config && sshd -t && systemctl reload sshd"
  fi

  # SSH-005 public key authentication
  _pubkey=$(_ssh_val pubkeyauthentication "yes")
  if [ "$_pubkey" = "yes" ]; then
    vha_pass SSH-005 SSH MEDIUM "SSH public key authentication is enabled" "PubkeyAuthentication yes"
  else
    vha_fail SSH-005 SSH MEDIUM "SSH public key authentication is enabled" "PubkeyAuthentication $_pubkey" \
      "sed -i 's/^#*PubkeyAuthentication.*/PubkeyAuthentication yes/' /etc/ssh/sshd_config && sshd -t && systemctl reload sshd"
  fi

  # SSH-006 X11 forwarding
  _x11=$(_ssh_val x11forwarding "no")
  if [ "$_x11" = "no" ]; then
    vha_pass SSH-006 SSH LOW "SSH X11 forwarding is disabled" "X11Forwarding no"
  else
    vha_warn SSH-006 SSH LOW "SSH X11 forwarding is disabled" "X11Forwarding $_x11" \
      "printf '\nX11Forwarding no\n' >> /etc/ssh/sshd_config && sshd -t && systemctl reload sshd"
  fi

  # SSH-007 MaxAuthTries
  if _mat=$(_ssh_get maxauthtries); then
    _mat=$(vha_lower_trim "$_mat")
    if vha_int_le "$_mat" 4; then
      vha_pass SSH-007 SSH MEDIUM "SSH MaxAuthTries is limited" "MaxAuthTries $_mat"
    else
      vha_fail SSH-007 SSH MEDIUM "SSH MaxAuthTries is limited" "MaxAuthTries $_mat (> 4)" \
        "sed -i 's/^#*MaxAuthTries.*/MaxAuthTries 4/' /etc/ssh/sshd_config && sshd -t && systemctl reload sshd"
    fi
  else
    vha_warn SSH-007 SSH MEDIUM "SSH MaxAuthTries is limited" "not set (OpenSSH default: 6)" \
      "printf '\nMaxAuthTries 4\n' >> /etc/ssh/sshd_config && sshd -t && systemctl reload sshd"
  fi

  # SSH-008 LoginGraceTime
  if _lgt=$(_ssh_get logingracetime); then
    _lgt_s=$(_ssh_seconds "$_lgt")
    if [ "$_lgt_s" -le 60 ] && [ "$_lgt_s" -gt 0 ] 2>/dev/null; then
      vha_pass SSH-008 SSH LOW "SSH LoginGraceTime is bounded" "LoginGraceTime $_lgt"
    else
      vha_warn SSH-008 SSH LOW "SSH LoginGraceTime is bounded" "LoginGraceTime $_lgt (> 60s)" \
        "sed -i 's/^#*LoginGraceTime.*/LoginGraceTime 30/' /etc/ssh/sshd_config && sshd -t && systemctl reload sshd"
    fi
  else
    vha_warn SSH-008 SSH LOW "SSH LoginGraceTime is bounded" "not set (OpenSSH default: 120s)" \
      "printf '\nLoginGraceTime 30\n' >> /etc/ssh/sshd_config && sshd -t && systemctl reload sshd"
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
        "printf '\nClientAliveInterval 300\nClientAliveCountMax 2\n' >> /etc/ssh/sshd_config && sshd -t && systemctl reload sshd"
    fi
  else
    vha_warn SSH-010 SSH LOW "SSH idle sessions are timed out" "not set (sessions never time out)" \
      "printf '\nClientAliveInterval 300\nClientAliveCountMax 2\n' >> /etc/ssh/sshd_config && sshd -t && systemctl reload sshd"
  fi

  # SSH-011 user/group allow-list
  _allow=""
  if _au=$(_ssh_get allowusers); then _allow="AllowUsers $_au"; fi
  if _ag=$(_ssh_get allowgroups); then _allow="$_allow AllowGroups $_ag"; fi
  if [ -n "$_allow" ]; then
    vha_pass SSH-011 SSH LOW "SSH access is restricted to explicit users/groups" "$_allow"
  else
    vha_warn SSH-011 SSH LOW "SSH access is restricted to explicit users/groups" "no AllowUsers/AllowGroups directive" \
      "printf '\nAllowGroups ssh-users\n' >> /etc/ssh/sshd_config && sshd -t && systemctl reload sshd"
  fi

  # SSH-012 keyboard-interactive fallback
  _kbd=$(_ssh_val kbdinteractiveauthentication "unset")
  if [ "$_kbd" = "no" ]; then
    vha_pass SSH-012 SSH MEDIUM "SSH keyboard-interactive password fallback is disabled" "KbdInteractiveAuthentication no"
  elif [ "$_kbd" = "unset" ]; then
    vha_warn SSH-012 SSH MEDIUM "SSH keyboard-interactive password fallback is disabled" \
      "not set (may fall back to PAM password auth)" \
      "printf '\nKbdInteractiveAuthentication no\n' >> /etc/ssh/sshd_config && sshd -t && systemctl reload sshd"
  else
    vha_warn SSH-012 SSH MEDIUM "SSH keyboard-interactive password fallback is disabled" \
      "KbdInteractiveAuthentication $_kbd" \
      "sed -i 's/^#*KbdInteractiveAuthentication.*/KbdInteractiveAuthentication no/' /etc/ssh/sshd_config && sshd -t && systemctl reload sshd"
  fi
}
