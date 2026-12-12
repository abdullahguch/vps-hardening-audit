#!/usr/bin/env sh
# checks/07_web_mail_hygiene.sh - optional network checks (TLS + DNS hygiene).
#
# Only runs with --with-network and --domain. Uses openssl(1)/dig(1) when
# available; fixture mode uses recorded outputs so tests stay offline.

_web_tls_days() {
  _wt_domain=$1
  if [ -n "$VHA_FIXTURES" ]; then
    vha_cmd tls_cert_days sh -c ':'
    return $?
  fi
  vha_have openssl || return 127
  _wt_end=$(printf '' | openssl s_client -connect "$_wt_domain:443" -servername "$_wt_domain" 2>/dev/null \
    | openssl x509 -noout -enddate 2>/dev/null | sed 's/^notAfter=//')
  [ -n "$_wt_end" ] || return 1
  if _wt_epoch=$(date -d "$_wt_end" '+%s' 2>/dev/null); then
    :
  elif _wt_epoch=$(date -j -f '%b %d %T %Y %Z' "$_wt_end" '+%s' 2>/dev/null); then
    :
  else
    return 1
  fi
  _wt_now=$(date '+%s' 2>/dev/null || echo 0)
  printf '%s' "$(( (_wt_epoch - _wt_now) / 86400 ))"
}

check_web_mail_hygiene() {
  if [ "${VHA_WITH_NETWORK:-0}" != "1" ]; then
    _wm_msg="requires --with-network"
    vha_skip WEB-001 WEB HIGH "TLS certificate is valid for at least 14 days" "$_wm_msg"
    vha_skip DNS-001 DNS MEDIUM "SPF record is published and enforcing" "$_wm_msg"
    vha_skip DNS-002 DNS MEDIUM "DMARC record is published and enforcing" "$_wm_msg"
    return 0
  fi

  if [ -z "${VHA_DOMAIN:-}" ]; then
    _wm_msg="requires --domain example.com"
    vha_skip WEB-001 WEB HIGH "TLS certificate is valid for at least 14 days" "$_wm_msg"
    vha_skip DNS-001 DNS MEDIUM "SPF record is published and enforcing" "$_wm_msg"
    vha_skip DNS-002 DNS MEDIUM "DMARC record is published and enforcing" "$_wm_msg"
    return 0
  fi

  # WEB-001 TLS certificate expiry
  _wm_days=$(_web_tls_days "$VHA_DOMAIN"); _wm_rc=$?
  if [ "$_wm_rc" -ne 0 ]; then
    vha_skip WEB-001 WEB HIGH "TLS certificate is valid for at least 14 days" \
      "could not retrieve certificate for $VHA_DOMAIN:443 (openssl missing or handshake failed)"
  else
    case "$_wm_days" in
      ''|*[!0-9-]*) vha_skip WEB-001 WEB HIGH "TLS certificate is valid for at least 14 days" \
        "unparseable certificate expiry" ;;
      *)
        if [ "$_wm_days" -lt 0 ]; then
          vha_fail WEB-001 WEB HIGH "TLS certificate is valid for at least 14 days" \
            "certificate for $VHA_DOMAIN expired" \
            "certbot renew --force-renewal && systemctl reload nginx"
        elif [ "$_wm_days" -lt 7 ]; then
          vha_fail WEB-001 WEB HIGH "TLS certificate is valid for at least 14 days" \
            "certificate for $VHA_DOMAIN expires in $_wm_days day(s)" \
            "certbot renew --force-renewal && systemctl reload nginx"
        elif [ "$_wm_days" -lt 14 ]; then
          vha_warn WEB-001 WEB HIGH "TLS certificate is valid for at least 14 days" \
            "certificate for $VHA_DOMAIN expires in $_wm_days day(s)" \
            "certbot renew && systemctl reload nginx"
        else
          vha_pass WEB-001 WEB HIGH "TLS certificate is valid for at least 14 days" \
            "certificate for $VHA_DOMAIN valid for $_wm_days day(s)"
        fi ;;
    esac
  fi

  # DNS-001 SPF
  _wm_spf=$(vha_cmd dns_txt dig +short TXT "$VHA_DOMAIN" 2>/dev/null); _wm_rc=$?
  if [ "$_wm_rc" -ne 0 ]; then
    vha_skip DNS-001 DNS MEDIUM "SPF record is published and enforcing" "dig(1) unavailable"
  else
    _wm_spf_flat=$(printf '%s' "$_wm_spf" | tr -d '"' | tr '\n' ' ')
    case "$_wm_spf_flat" in
      *v=spf1*-all*)
        vha_pass DNS-001 DNS MEDIUM "SPF record is published and enforcing" "SPF contains -all" ;;
      *v=spf1*)
        vha_warn DNS-001 DNS MEDIUM "SPF record is published and enforcing" \
          "SPF exists but does not end with -all (soft/permissive)" \
          "update the TXT record to end with -all once all senders are listed" ;;
      *)
        vha_fail DNS-001 DNS MEDIUM "SPF record is published and enforcing" "no v=spf1 TXT record for $VHA_DOMAIN" \
          "add a TXT record: v=spf1 include:_spf.example.com -all" ;;
    esac
  fi

  # DNS-002 DMARC
  _wm_dmarc=$(vha_cmd dns_dmarc dig +short TXT "_dmarc.$VHA_DOMAIN" 2>/dev/null); _wm_rc=$?
  if [ "$_wm_rc" -ne 0 ]; then
    vha_skip DNS-002 DNS MEDIUM "DMARC record is published and enforcing" "dig(1) unavailable"
  else
    _wm_dmarc_flat=$(printf '%s' "$_wm_dmarc" | tr -d '"' | tr '\n' ' ')
    case "$_wm_dmarc_flat" in
      *v=DMARC1*p=reject*|*v=DMARC1*p=quarantine*)
        vha_pass DNS-002 DNS MEDIUM "DMARC record is published and enforcing" \
          "DMARC policy is enforcing" ;;
      *v=DMARC1*)
        vha_warn DNS-002 DNS MEDIUM "DMARC record is published and enforcing" \
          "DMARC exists but policy is not enforcing (p=none)" \
          "move to p=quarantine, then p=reject after reviewing reports" ;;
      *)
        vha_fail DNS-002 DNS MEDIUM "DMARC record is published and enforcing" \
          "no v=DMARC1 TXT record at _dmarc.$VHA_DOMAIN" \
          "add a TXT record at _dmarc.$VHA_DOMAIN: v=DMARC1; p=quarantine; rua=mailto:dmarc@$VHA_DOMAIN" ;;
    esac
  fi
}
