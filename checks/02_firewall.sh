#!/usr/bin/env sh
# checks/02_firewall.sh - host firewall posture (ufw, firewalld, nftables, iptables).
#
# All inspection is read-only. When the audit runs as a regular user, tools
# such as ufw/iptables cannot report state, so the checks SKIP instead of
# reporting a false negative.

# True when an nftables input-hook chain has "policy drop" (other chains may
# also drop without protecting inbound traffic).
_fw_nft_input_drop() {
  printf '%s\n' "$1" | awk '
    function flush() {
      if (blk ~ /hook[ \t]+input/ && blk ~ /policy[ \t]+drop/) found = 1
      blk = ""
    }
    /^[ \t]*chain[ \t]/ {
      if (inchain) flush()
      inchain = 1
      blk = $0
      next
    }
    inchain {
      blk = blk "\n" $0
      if ($0 ~ /^[ \t]*\}/) { flush(); inchain = 0 }
    }
    END {
      if (inchain) flush()
      exit(found ? 0 : 1)
    }'
}

# True when the last INPUT rule is an unconditional DROP/REJECT, which is the
# common "policy ACCEPT + final drop" pattern.
_fw_ipt_last_drop() {
  printf '%s\n' "$1" | awk '
    $0 ~ /^-A INPUT / { last = $0 }
    END {
      if (last ~ /-j[ \t]+(DROP|REJECT)([ \t]|$)/) exit 0
      exit 1
    }'
}

_fw_install_hint() {
  case "$(vha_os_id)" in
    debian|ubuntu|linuxmint|pop|kali|raspbian)
      printf 'apt-get update && apt-get install -y ufw && ufw default deny incoming && ufw default allow outgoing && ufw allow 22/tcp && ufw --force enable' ;;
    fedora|rhel|centos|rocky|almalinux|ol|oracle)
      printf 'dnf install -y firewalld && systemctl enable --now firewalld && firewall-cmd --permanent --add-service=ssh && firewall-cmd --reload' ;;
    alpine)
      printf 'apk add --no-cache ufw && ufw default deny incoming && ufw default allow outgoing && ufw allow 22/tcp && ufw --force enable' ;;
    *)
      printf 'apt-get install -y ufw && ufw default deny incoming && ufw default allow outgoing && ufw allow 22/tcp && ufw --force enable' ;;
  esac
}

_fw_f2_install_hint() {
  case "$(vha_os_id)" in
    fedora|rhel|centos|rocky|almalinux|ol|oracle)
      printf 'dnf install -y epel-release fail2ban && systemctl enable --now fail2ban' ;;
    alpine)
      printf 'apk add --no-cache fail2ban && rc-update add fail2ban default && rc-service fail2ban start' ;;
    *)
      printf 'apt-get install -y fail2ban && systemctl enable --now fail2ban' ;;
  esac
}

_fw_deny_hint() {
  case "$1" in
    ufw)       printf 'ufw default deny incoming && ufw --force enable' ;;
    firewalld) printf 'firewall-cmd --permanent --set-target=DROP && firewall-cmd --reload' ;;
    iptables)  printf 'iptables -P INPUT DROP && iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT' ;;
    nftables)  printf "nft 'add rule inet filter input ct state established,related accept'  # then set 'policy drop' on the input chain in /etc/nftables.conf" ;;
    *)         printf 'ufw default deny incoming && ufw --force enable' ;;
  esac
}

check_firewall() {
  _fw_kind=""
  _fw_ufw=""
  _fw_nft=""
  _fw_ipt=""
  _fw_fc_state=""
  _fw_fc_all=""

  # Docker publishes container ports with its own DNAT rules in PREROUTING and
  # FORWARD, ahead of ufw's INPUT rules, so a container port can stay reachable
  # even when "ufw status" looks clean. Collect what is published on all
  # interfaces; loopback-only publishes are harmless and are ignored.
  _fw_dp_rc=127
  _fw_dp=""
  _fw_dpw=""
  _fw_dp_raw=$(vha_cmd docker_ps docker ps --format '{{.Names}} {{.Ports}}' 2>/dev/null); _fw_dp_rc=$?
  if [ "$_fw_dp_rc" -eq 0 ]; then
    _fw_dpw=$(vha_docker_public_ports "$_fw_dp_raw" | awk '
      $1 == "80" || $1 == "443" || $1 == "8443" { printf "%s/%s(%s) ", $1, $2, $4 }' | sed 's/[[:space:]]*$//')
    _fw_dp=$(vha_docker_public_ports "$_fw_dp_raw" | awk '
      $1 != "80" && $1 != "443" && $1 != "8443" { printf "%s/%s(%s) ", $1, $2, $4 }' | sed 's/[[:space:]]*$//')
  fi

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
    if [ -n "$_fw_nft" ] && _fw_nft_input_drop "$_fw_nft"; then
      _fw_kind="nftables"
    fi
  fi
  _fw_ipt_drop=0
  if [ -z "$_fw_kind" ] || [ "$_fw_kind" = "iptables" ]; then
    _fw_ipt=$(vha_cmd iptables_s iptables -S 2>/dev/null)
    _fw_ipt_rc=$?
    if [ "$_fw_ipt_rc" -eq 0 ]; then
      if _fw_ipt_last_drop "$_fw_ipt"; then _fw_ipt_drop=1; fi
      case "$_fw_ipt" in
        *"-P INPUT DROP"*|*"-P INPUT REJECT"*|*"-P INPUT ACCEPT"*)
          [ -z "$_fw_kind" ] && _fw_kind="iptables" ;;
      esac
    fi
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
        "$(_fw_install_hint)"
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
        if _fw_nft_input_drop "$_fw_nft"; then _fw_policy="deny"; else _fw_policy="unknown"; fi
        ;;
      iptables)
        case "$_fw_ipt" in
          *"-P INPUT DROP"*)   _fw_policy="deny" ;;
          *"-P INPUT REJECT"*) _fw_policy="reject" ;;
          *)                   _fw_policy="accept" ;;
        esac
        # Trailing reject/drop rule is an effective default-deny policy even
        # when the chain policy itself is ACCEPT.
        [ "$_fw_ipt_drop" -eq 1 ] && _fw_policy="deny"
        ;;
    esac
    _fw_dp_note=""
    [ -n "$_fw_dp" ] && _fw_dp_note="; container port(s) bypass it: $_fw_dp (see FW-005)"
    case "$_fw_policy" in
      deny)
        vha_pass FW-002 FW HIGH "Firewall default inbound policy is deny" "default inbound: deny ($_fw_label)$_fw_dp_note" ;;
      reject)
        vha_pass FW-002 FW HIGH "Firewall default inbound policy is deny" "default inbound: reject ($_fw_label)$_fw_dp_note" ;;
      accept)
        vha_fail FW-002 FW HIGH "Firewall default inbound policy is deny" "default inbound: allow ($_fw_label)" \
          "$(_fw_deny_hint "$_fw_kind")" ;;
      *)
        vha_warn FW-002 FW HIGH "Firewall default inbound policy is deny" "could not determine inbound policy ($_fw_label)" \
          "$(_fw_deny_hint "$_fw_kind")" ;;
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

  # FW-004 brute-force protection (fail2ban, sshguard or crowdsec)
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
          "fail2ban produced unexpected output" \
          "systemctl restart fail2ban && fail2ban-client status" ;;
    esac
  else
    # sshguard/crowdsec may guard the host without fail2ban.
    _fw_sg=$(vha_cmd sshguard_ps pgrep -x sshguard 2>/dev/null); _fw_sg_rc=$?
    _fw_cs=$(vha_cmd crowdsec_ps pgrep -x crowdsec 2>/dev/null); _fw_cs_rc=$?
    if [ "$_fw_sg_rc" -eq 0 ] && [ -n "$_fw_sg" ]; then
      vha_pass FW-004 FW MEDIUM "Brute-force protection (fail2ban/sshguard) is active" "sshguard is running"
    elif [ "$_fw_cs_rc" -eq 0 ] && [ -n "$_fw_cs" ]; then
      vha_pass FW-004 FW MEDIUM "Brute-force protection (fail2ban/sshguard) is active" "crowdsec is running"
    elif vha_path /etc/fail2ban/jail.conf >/dev/null 2>&1 || vha_path /etc/fail2ban/jail.local >/dev/null 2>&1; then
      vha_warn FW-004 FW MEDIUM "Brute-force protection (fail2ban/sshguard) is active" \
        "fail2ban is installed but not running or not queryable" \
        "systemctl enable --now fail2ban && systemctl restart fail2ban"
    elif vha_path /etc/sshguard/sshguard.conf >/dev/null 2>&1 || vha_path /usr/local/etc/sshguard/sshguard.conf >/dev/null 2>&1; then
      vha_warn FW-004 FW MEDIUM "Brute-force protection (fail2ban/sshguard) is active" \
        "sshguard is configured but not running or not queryable" \
        "systemctl enable --now sshguard"
    else
      vha_warn FW-004 FW MEDIUM "Brute-force protection (fail2ban/sshguard) is active" \
        "fail2ban/sshguard/crowdsec not detected" \
        "$(_fw_f2_install_hint)"
    fi
  fi

  # FW-005 docker-published ports and the host firewall
  #
  # ufw writes its rules into the INPUT chain, but a published container port
  # is DNAT'ed in nat PREROUTING and forwarded through FORWARD, so it never
  # reaches those rules. DOCKER-USER is the supported hook for filtering such
  # traffic before Docker's own ACCEPT rules.
  if [ "$_fw_dp_rc" -ne 0 ]; then
    vha_skip FW-005 FW HIGH "Container-published ports are subject to the host firewall" \
      "docker is not installed or not queryable"
  elif [ -z "$_fw_dp" ] && [ -z "$_fw_dpw" ]; then
    vha_pass FW-005 FW HIGH "Container-published ports are subject to the host firewall" \
      "no container port is published on 0.0.0.0 or ::"
  elif [ -z "$_fw_dp" ]; then
    vha_pass FW-005 FW HIGH "Container-published ports are subject to the host firewall" \
      "only standard web port(s) are published on all interfaces: $_fw_dpw"
  else
    _fw_du=$(vha_cmd iptables_docker_user iptables -S DOCKER-USER 2>/dev/null); _fw_du_rc=$?
    if [ "$_fw_du_rc" -ne 0 ]; then
      vha_warn FW-005 FW HIGH "Container-published ports are subject to the host firewall" \
        "container port(s) published on all interfaces: $_fw_dp; cannot read the DOCKER-USER chain" \
        "sudo iptables -S DOCKER-USER  # verify as root, then restrict the published ports"
    elif printf '%s\n' "$_fw_du" | grep -Eq -- '-j[[:space:]]+(DROP|REJECT)'; then
      vha_warn FW-005 FW HIGH "Container-published ports are subject to the host firewall" \
        "container port(s) published on all interfaces: $_fw_dp; DOCKER-USER contains blocking rules - verify each port is covered"
    else
      vha_fail FW-005 FW HIGH "Container-published ports are subject to the host firewall" \
        "container port(s) published on all interfaces: $_fw_dp; DOCKER-USER has no DROP/REJECT rule, so ufw does not filter them" \
        "publish on loopback (-p 127.0.0.1:<port>:<port>) or add: iptables -I DOCKER-USER -i <iface> -p tcp --dport <port> -j DROP"
    fi
  fi
}
