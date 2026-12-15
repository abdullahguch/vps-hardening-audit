#!/usr/bin/env sh
# checks/03_network_ports.sh - publicly reachable listening sockets.
#
# Parses ss(8) output (or netstat(8) as a fallback) and reports sockets bound
# to wildcard addresses (0.0.0.0 / [::] / *) as well as sockets bound directly
# to a public IP. Loopback, RFC1918/CGNAT, link-local and IPv6 ULA addresses
# are not considered public. No connections are opened.

_ports_public() {
  printf '%s\n' "$1" | awk '
    function ispublic(a,   host) {
      host = a
      sub(/:[0-9]+$/, "", host)
      gsub(/^\[/, "", host)
      gsub(/\]$/, "", host)
      if (host == "0.0.0.0" || host == "::" || host == "*") return 1
      if (host ~ /^127\./) return 0
      if (host ~ /^10\./) return 0
      if (host ~ /^192\.168\./) return 0
      if (host ~ /^172\.(1[6-9]|2[0-9]|3[01])\./) return 0
      if (host ~ /^169\.254\./) return 0
      if (host ~ /^100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\./) return 0
      if (host ~ /^(22[4-9]|23[0-9])\./) return 0
      if (host ~ /^255\./) return 0
      if (host == "::1") return 0
      if (host ~ /^fe80:/) return 0
      if (host ~ /^f[cd][0-9a-f][0-9a-f]:/) return 0
      if (host ~ /^::ffff:127\./) return 0
      return 1
    }
    {
      proto = tolower($1)
      if (proto !~ /^(tcp|udp)/) next
      state = toupper($2)
      if (state != "LISTEN" && state != "UNCONN") next
      addr = ""
      for (i = 4; i <= NF; i++) {
        if ($i ~ /:[0-9]+$/ && $i !~ /:\*$/) { addr = $i; break }
      }
      if (addr == "") next
      if (!ispublic(addr)) next
      port = addr
      sub(/.*:/, "", port)
      key = port "/" proto
      if (key in seen) next
      seen[key] = 1
      print port, proto, addr
    }'
}

_ports_classify() {
  # $1 = port, prints legacy|data|dev|other
  case "$1" in
    21|23|512|513|514|445|3389|2375|2376) printf 'legacy' ;;
    2379|2380|3306|5432|5984|6379|9200|11211|27017) printf 'data' ;;
    3000|5000|5601|8000|8080|8081|9000|9090|15672) printf 'dev' ;;
    *) printf 'other' ;;
  esac
}

# NET-005: what Docker publishes past the host firewall.
#   $1 = rc of `docker ps`, $2 = "port proto host name" lines from
#   vha_docker_public_ports (all interfaces only).
_net_container_check() {
  if [ "$1" -ne 0 ]; then
    vha_skip NET-005 NET LOW "Container ports are not published on all interfaces" \
      "docker is not installed or not queryable"
    return 0
  fi
  if [ -z "$2" ]; then
    vha_pass NET-005 NET LOW "Container ports are not published on all interfaces" \
      "no container port is published on 0.0.0.0 or ::"
    return 0
  fi

  _nc_web=""
  _nc_other=""
  while IFS=' ' read -r _nc_port _nc_proto _nc_host _nc_name; do
    [ -n "$_nc_port" ] || continue
    case "$_nc_port" in
      80|443|8443) _nc_web="$_nc_web $_nc_port/$_nc_proto($_nc_name)" ;;
      *)           _nc_other="$_nc_other $_nc_port/$_nc_proto($_nc_name)" ;;
    esac
  done <<EOF
$2
EOF

  if [ -z "$_nc_other" ]; then
    vha_pass NET-005 NET LOW "Container ports are not published on all interfaces" \
      "only standard web port(s) published:$_nc_web"
  else
    vha_warn NET-005 NET LOW "Container ports are not published on all interfaces" \
      "container port(s) published on all interfaces:$_nc_other$_nc_web" \
      "publish on loopback (-p 127.0.0.1:<port>:<port>) or front it with a reverse proxy; ufw does not filter docker publishes"
  fi
}

check_network_ports() {
  _np_raw=""
  _np_rc=127
  _np_raw=$(vha_cmd ss_tuln ss -tuln 2>/dev/null); _np_rc=$?
  if [ "$_np_rc" -ne 0 ]; then
    _np_raw=$(vha_cmd netstat_tuln netstat -tuln 2>/dev/null); _np_rc=$?
  fi

  # Docker publishes container ports with its own DNAT rules. When the
  # userland proxy is disabled ("userland-proxy": false) no host listener
  # exists, so ss/netstat sees nothing even though the port is reachable.
  # Merge docker's view into the inventory so such ports are still audited.
  _np_docker_rc=127
  _np_docker=""
  _np_ctr=""
  _np_docker=$(vha_cmd docker_ps docker ps --format '{{.Names}} {{.Ports}}' 2>/dev/null); _np_docker_rc=$?
  if [ "$_np_docker_rc" -eq 0 ]; then
    _np_ctr=$(vha_docker_public_ports "$_np_docker")
  fi

  if [ "$_np_rc" -ne 0 ] && [ -z "$_np_ctr" ]; then
    _np_msg="cannot enumerate sockets (ss/netstat unavailable)"
    vha_skip NET-001 NET LOW "Public listening socket inventory" "$_np_msg"
    vha_skip NET-002 NET CRITICAL "No legacy plaintext admin services exposed" "$_np_msg"
    vha_skip NET-003 NET HIGH "No databases or caches publicly exposed" "$_np_msg"
    vha_skip NET-004 NET LOW "No development/app ports publicly exposed" "$_np_msg"
    _net_container_check "$_np_docker_rc" "$_np_ctr"
    return 0
  fi

  _np_list=$(_ports_public "$_np_raw")
  _np_keys=""
  _np_legacy=""
  _np_data=""
  _np_dev=""
  _np_inventory=""
  _np_count=0

  if [ -n "$_np_list" ]; then
    while IFS=' ' read -r _np_port _np_proto _np_addr; do
      [ -n "$_np_port" ] || continue
      _np_keys="$_np_keys $_np_port/$_np_proto"
      _np_count=$((_np_count + 1))
      _np_inventory="$_np_inventory $_np_port/$_np_proto($_np_addr)"
      case "$(_ports_classify "$_np_port")" in
        legacy) _np_legacy="$_np_legacy $_np_port/$_np_proto" ;;
        data)   _np_data="$_np_data $_np_port/$_np_proto" ;;
        dev)    _np_dev="$_np_dev $_np_port/$_np_proto" ;;
      esac
    done <<EOF
$_np_list
EOF
  fi

  if [ -n "$_np_ctr" ]; then
    while IFS=' ' read -r _np_port _np_proto _np_addr _np_name; do
      [ -n "$_np_port" ] || continue
      case " $_np_keys " in
        *" $_np_port/$_np_proto "*) continue ;;
      esac
      _np_keys="$_np_keys $_np_port/$_np_proto"
      _np_count=$((_np_count + 1))
      _np_inventory="$_np_inventory $_np_port/$_np_proto($_np_addr,container:$_np_name)"
      case "$(_ports_classify "$_np_port")" in
        legacy) _np_legacy="$_np_legacy $_np_port/$_np_proto" ;;
        data)   _np_data="$_np_data $_np_port/$_np_proto" ;;
        dev)    _np_dev="$_np_dev $_np_port/$_np_proto" ;;
      esac
    done <<EOF
$_np_ctr
EOF
  fi

  if [ "$_np_count" -eq 0 ]; then
    vha_pass NET-001 NET LOW "Public listening socket inventory" \
      "no public TCP/UDP listeners bound to wildcard or public addresses"
  else
    vha_pass NET-001 NET LOW "Public listening socket inventory" \
      "$_np_count public listener(s):$(printf '%s' "$_np_inventory" | cut -c1-400)"
  fi

  if [ -n "$_np_legacy" ]; then
    vha_fail NET-002 NET CRITICAL "No legacy plaintext admin services exposed" \
      "public legacy service(s):$_np_legacy" \
      "ss -tulpn | grep -E ':(21|23|445|3389|2375)\\b'  # stop or firewall the service"
  else
    vha_pass NET-002 NET CRITICAL "No legacy plaintext admin services exposed" \
      "no telnet/FTP/SMB/RDP/docker-API ports publicly bound"
  fi

  if [ -n "$_np_data" ]; then
    vha_fail NET-003 NET HIGH "No databases or caches publicly exposed" \
      "public data service(s):$_np_data" \
      "bind the service to 127.0.0.1; for containers publish on loopback (-p 127.0.0.1:<port>:<port>) because ufw cannot filter docker publishes"
  else
    vha_pass NET-003 NET HIGH "No databases or caches publicly exposed" \
      "no database/cache ports publicly bound"
  fi

  if [ -n "$_np_dev" ]; then
    vha_warn NET-004 NET LOW "No development/app ports publicly exposed" \
      "public dev/app port(s):$_np_dev" \
      "bind dev servers to 127.0.0.1 or put them behind a reverse proxy with TLS"
  else
    vha_pass NET-004 NET LOW "No development/app ports publicly exposed" \
      "no common development/app ports publicly bound"
  fi

  _net_container_check "$_np_docker_rc" "$_np_ctr"
}
