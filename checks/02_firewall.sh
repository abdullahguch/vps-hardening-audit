#!/usr/bin/env sh
# checks/02_firewall.sh - host firewall posture (ufw, firewalld, nftables, iptables).
#
# All inspection is read-only. When the audit runs as a regular user, tools
# such as ufw/iptables cannot report state, so the checks SKIP instead of
# reporting a false negative.

check_firewall() {
  _fw_kind=""
  _fw_ufw=""
  _fw_nft=""
  _fw_ipt=""
  _fw_fc_state=""
  _fw_fc_all=""

  _fw_ufw=$(vha_cmd ufw_status ufw status verbose 2>/dev/null); _fw_ufw_rc=$?
  if [ "$_fw_ufw_rc" -eq 0 ]; then
    case "$_fw_ufw" in
      *"Status: active"*) _fw_kind="ufw" ;;
    esac
  fi
  if [ -z "$_fw_kind" ]; then
    _fw_fc_state=$(vha_cmd firewalld_state firewall-cmd --state 2>/dev/null)
    if [ "$_fw_fc_state" = "running" ]; then
      _fw_kind="firewalld"
      _fw_fc_all=$(vha_cmd firewalld_all firewall-cmd --list-all 2>/dev/null)
    fi
  fi
  if [ -z "$_fw_kind" ]; then
    _fw_nft=$(vha_cmd nft_ruleset nft list ruleset 2>/dev/null)
    case "$_fw_nft" in
      *"hook input"*"policy drop"*) _fw_kind="nftables" ;;
    esac
  fi
  if [ -z "$_fw_kind" ]; then
    _fw_ipt=$(vha_cmd iptables_s iptables -S 2>/dev/null)
    case "$_fw_ipt" in
      *"-P INPUT DROP"*|*"-P INPUT REJECT"*) _fw_kind="iptables" ;;
    esac
  fi

  _fw_label=${_fw_kind:-"no firewall"}

  if [ -z "$_fw_kind" ] && [ -z "$VHA_FIXTURES" ] && ! vha_is_root; then
    vha_skip FW-001 FW HIGH "An active host firewall is present" "requires root to inspect firewall state"
    vha_skip FW-002 FW HIGH "Firewall default inbound policy is deny" "requires root to inspect firewall state"
    vha_skip FW-003 FW MEDIUM "SSH is explicitly allowed through the firewall" "requires root to inspect firewall state"
  else
    # FW-001 presence
    if [ -n "$_fw_kind" ]; then
      vha_pass FW-001 FW HIGH "An active host firewall is present" "active firewall: $_fw_kind"
    else
      vha_fail FW-001 FW HIGH "An active host firewall is present" "no active host firewall detected" \
        "apt-get install -y ufw && ufw default deny incoming && ufw default allow outgoing && ufw allow 22/tcp && ufw --force enable"
    fi

    # FW-002 inbound policy
    _fw_policy="unknown"
    if [ -z "$_fw_kind" ]; then
      _fw_policy="accept"
    fi
    case "$_fw_kind" in
      ufw)
        _fw_policy=$(printf '%s\n' "$_fw_ufw" | sed -n 's/^Default: \([a-z]*\) (incoming).*/\1/p' | head -n 1)
        ;;
      firewalld)
        case "$_fw_fc_all" in
          *"target: ACCEPT"*) _fw_policy="accept" ;;
          *"target:"*)        _fw_policy="deny" ;;
          *)                  _fw_policy="unknown" ;;
        esac
        ;;
      nftables)
        case "$_fw_nft" in
          *"hook input"*"policy drop"*) _fw_policy="deny" ;;
          *)                            _fw_policy="unknown" ;;
        esac
        ;;
      iptables)
        case "$_fw_ipt" in
          *"-P INPUT DROP"*)   _fw_policy="deny" ;;
          *"-P INPUT REJECT"*) _fw_policy="reject" ;;
          *"-P INPUT ACCEPT"*) _fw_policy="accept" ;;
          *)                   _fw_policy="unknown" ;;
        esac
        ;;
    esac
    case "$_fw_policy" in
      deny)
        vha_pass FW-002 FW HIGH "Firewall default inbound policy is deny" "default inbound: deny ($_fw_label)" ;;
      reject)
        vha_pass FW-002 FW HIGH "Firewall default inbound policy is deny" "default inbound: reject ($_fw_label)" ;;
      accept)
        vha_fail FW-002 FW HIGH "Firewall default inbound policy is deny" "default inbound: allow ($_fw_label)" \
          "ufw default deny incoming && ufw --force enable" ;;
      *)
        vha_warn FW-002 FW HIGH "Firewall default inbound policy is deny" "could not determine inbound policy ($_fw_label)" \
          "ufw default deny incoming" ;;
    esac

    # FW-003 SSH explicitly allowed
    if [ -z "$_fw_kind" ]; then
      vha_skip FW-003 FW MEDIUM "SSH is explicitly allowed through the firewall" "no host firewall to evaluate"
    else
      _fw_ssh="no"
      case "$_fw_kind" in
        ufw)
          case "$_fw_ufw" in
            *"22/tcp"*|*"OpenSSH"*) _fw_ssh="yes" ;;
          esac ;;
        firewalld)
          case "$_fw_fc_all" in
            *"services:"*"ssh"*) _fw_ssh="yes" ;;
          esac ;;
        nftables)
          case "$_fw_nft" in
            *"dport 22"*|*"dport ssh"*) _fw_ssh="yes" ;;
          esac ;;
        iptables)
          case "$_fw_ipt" in
            *"--dport 22"*|*"--dport ssh"*) _fw_ssh="yes" ;;
          esac ;;
      esac
      if [ "$_fw_ssh" = "yes" ]; then
        vha_pass FW-003 FW MEDIUM "SSH is explicitly allowed through the firewall" "SSH port is allowed ($_fw_label)"
      else
        vha_warn FW-003 FW MEDIUM "SSH is explicitly allowed through the firewall" \
          "no explicit SSH allow rule found ($_fw_label); verify before enabling default-deny" \
          "ufw allow 22/tcp"
      fi
    fi
  fi

  # FW-004 brute-force protection
  if [ -n "$VHA_FIXTURES" ] || vha_is_root; then
    _fw_f2=$(vha_cmd fail2ban_status fail2ban-client status 2>/dev/null); _fw_f2_rc=$?
    if [ "$_fw_f2_rc" -eq 0 ]; then
      case "$_fw_f2" in
        *"Jail list:"*)
          if printf '%s\n' "$_fw_f2" | grep -q 'Jail list:[[:space:]]*[A-Za-z0-9]'; then
            vha_pass FW-004 FW MEDIUM "Brute-force protection (fail2ban/sshguard) is active" \
              "fail2ban running with at least one jail"
          else
            vha_warn FW-004 FW MEDIUM "Brute-force protection (fail2ban/sshguard) is active" \
              "fail2ban installed but no jail is enabled" \
              "printf '[sshd]\nenabled = true\n' > /etc/fail2ban/jail.d/sshd.local && systemctl restart fail2ban"
          fi ;;
        *)
          vha_warn FW-004 FW MEDIUM "Brute-force protection (fail2ban/sshguard) is active" \
            "fail2ban/sshguard not detected" \
            "apt-get install -y fail2ban && systemctl enable --now fail2ban" ;;
      esac
    elif [ -n "$VHA_FIXTURES" ]; then
      vha_warn FW-004 FW MEDIUM "Brute-force protection (fail2ban/sshguard) is active" \
        "fail2ban/sshguard not detected" \
        "apt-get install -y fail2ban && systemctl enable --now fail2ban"
    else
      vha_skip FW-004 FW MEDIUM "Brute-force protection (fail2ban/sshguard) is active" \
        "fail2ban/sshguard not installed or not queryable"
    fi
  else
    vha_skip FW-004 FW MEDIUM "Brute-force protection (fail2ban/sshguard) is active" \
      "requires root to query fail2ban"
  fi
}
