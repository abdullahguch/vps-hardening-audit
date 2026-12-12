#!/usr/bin/env sh
# lib/report.sh - terminal (colorized) and JSON reporters.

# ---------------------------------------------------------------------------
# Colors
# ---------------------------------------------------------------------------

vha_setup_colors() {
  _vc_mode=${VHA_COLOR:-auto}
  case "$_vc_mode" in
    never|no|off)
      VHA_C_RESET=''; VHA_C_BOLD=''; VHA_C_RED=''; VHA_C_YELLOW=''
      VHA_C_GREEN=''; VHA_C_DIM='' ;;
    always|yes|on|auto)
      if [ "$_vc_mode" = "always" ] || { [ -t 1 ] && [ "${TERM:-dumb}" != "dumb" ]; }; then
        VHA_C_RESET=$(printf '\033[0m')
        VHA_C_BOLD=$(printf '\033[1m')
        VHA_C_RED=$(printf '\033[31m')
        VHA_C_YELLOW=$(printf '\033[33m')
        VHA_C_GREEN=$(printf '\033[32m')
        VHA_C_DIM=$(printf '\033[2m')
      else
        VHA_C_RESET=''; VHA_C_BOLD=''; VHA_C_RED=''; VHA_C_YELLOW=''
        VHA_C_GREEN=''; VHA_C_DIM=''
      fi ;;
  esac
}

# ---------------------------------------------------------------------------
# Terminal report
# ---------------------------------------------------------------------------

vha_report_text() {
  _vt_verbose=${VHA_VERBOSE:-0}
  _vt_quiet=${VHA_QUIET:-0}

  printf '%s%s%s\n' "$VHA_C_BOLD" "vps-hardening-audit v$VHA_VERSION" "$VHA_C_RESET"
  if vha_is_root; then _vt_role="root"; else _vt_role="regular user"; fi
  printf 'Host: %s | OS: %s | Kernel: %s | Running as: %s\n' \
    "$(vha_hostname)" "$(vha_os_pretty)" "$(vha_kernel)" "$_vt_role"
  printf 'Mode: read-only audit | Checks: %s | %s\n' "${VHA_TOTAL:-0}" "$(vha_now)"

  if [ "$_vt_quiet" != "1" ]; then
    printf '\n'
    printf '%s' "$VHA_RESULTS" | awk \
      -v rs="$VHA_RS" -v fs="$VHA_US" -v nl="$VHA_NL" \
      -v verbose="$_vt_verbose" \
      -v creset="$VHA_C_RESET" -v cdim="$VHA_C_DIM" \
      -v cgreen="$VHA_C_GREEN" -v cyellow="$VHA_C_YELLOW" \
      -v cred="$VHA_C_RED" -v cbold="$VHA_C_BOLD" '
      function unesc(s) { gsub(/@@NL@@/, "\n", s); return s }
      BEGIN { RS = rs; FS = fs }
      NF >= 7 {
        id = $1; sev = $3; status = $4; title = $5; ev = $6; fix = $7
        color = cdim
        if (status == "PASS") color = cgreen
        else if (status == "WARN") color = cyellow
        else if (status == "FAIL") color = cred
        printf "%s%-4s%s  %s%-8s%s  %s", color, status, creset, cbold, id, creset, title
        if (sev != "INFO") printf " %s(%s)%s", cdim, sev, creset
        printf "\n"
        ev = unesc(ev)
        fix = unesc(fix)
        if (ev != "" && (status != "PASS" || verbose)) {
          gsub(/\n/, "\n               ", ev)
          printf "      %sevidence:%s %s\n", cdim, creset, ev
        }
        if (fix != "" && (status == "FAIL" || status == "WARN")) {
          gsub(/\n/, "\n               ", fix)
          printf "      %sremediate:%s %s\n", cdim, creset, fix
        }
      }'
  fi

  printf '\n%sSummary%s  %s checks  %s|%s  %sPASS%s %s  %sWARN%s %s  %sFAIL%s %s  %sSKIP%s %s\n' \
    "$VHA_C_BOLD" "$VHA_C_RESET" "${VHA_TOTAL:-0}" "$VHA_C_RESET" "$VHA_C_RESET" \
    "$VHA_C_GREEN" "$VHA_C_RESET" "${VHA_PASS:-0}" \
    "$VHA_C_YELLOW" "$VHA_C_RESET" "${VHA_WARN:-0}" \
    "$VHA_C_RED" "$VHA_C_RESET" "${VHA_FAIL:-0}" \
    "$VHA_C_DIM" "$VHA_C_RESET" "${VHA_SKIP:-0}"

  _vt_grade_color=$VHA_C_GREEN
  case "${VHA_GRADE:-F}" in
    C|D) _vt_grade_color=$VHA_C_YELLOW ;;
    F)   _vt_grade_color=$VHA_C_RED ;;
  esac
  printf 'Score   %s%s/100%s (grade %s%s%s)\n' \
    "$VHA_C_BOLD" "${VHA_SCORE:-100}" "$VHA_C_RESET" \
    "$_vt_grade_color" "${VHA_GRADE:-A}" "$VHA_C_RESET"
}

# ---------------------------------------------------------------------------
# JSON report
# ---------------------------------------------------------------------------

# Escape a single-line string for JSON output.
vha_json_esc() {
  printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e 's/	/ /g' | tr -d '\r'
}

vha_report_json() {
  _vj_now=$(vha_now)
  if vha_is_root; then _vj_root="true"; else _vj_root="false"; fi

  printf '{\n'
  printf '  "tool": "vps-hardening-audit",\n'
  printf '  "version": "%s",\n' "$(vha_json_esc "$VHA_VERSION")"
  printf '  "schema_version": 1,\n'
  printf '  "generated_at": "%s",\n' "$_vj_now"
  printf '  "read_only": true,\n'
  printf '  "fixtures": %s,\n' "$([ -n "$VHA_FIXTURES" ] && printf 'true' || printf 'false')"
  printf '  "host": {\n'
  printf '    "hostname": "%s",\n' "$(vha_json_esc "$(vha_hostname)")"
  printf '    "os": "%s",\n' "$(vha_json_esc "$(vha_os_pretty)")"
  printf '    "kernel": "%s",\n' "$(vha_json_esc "$(vha_kernel)")"
  printf '    "user": "%s",\n' "$(vha_json_esc "$(vha_user)")"
  printf '    "is_root": %s\n' "$_vj_root"
  printf '  },\n'
  printf '  "summary": {\n'
  printf '    "total": %s,\n' "${VHA_TOTAL:-0}"
  printf '    "pass": %s,\n' "${VHA_PASS:-0}"
  printf '    "warn": %s,\n' "${VHA_WARN:-0}"
  printf '    "fail": %s,\n' "${VHA_FAIL:-0}"
  printf '    "skip": %s,\n' "${VHA_SKIP:-0}"
  printf '    "score": %s,\n' "${VHA_SCORE:-100}"
  printf '    "grade": "%s"\n' "${VHA_GRADE:-A}"
  printf '  },\n'
  printf '  "checks": [\n'

  printf '%s' "$VHA_RESULTS" | awk \
    -v rs="$VHA_RS" -v fs="$VHA_US" '
    function esc(s,   out, i, c) {
      gsub(/@@NL@@/, "\n", s)
      out = ""
      for (i = 1; i <= length(s); i++) {
        c = substr(s, i, 1)
        if (c == "\\")      out = out "\\\\"
        else if (c == "\"") out = out "\\\""
        else if (c == "\n") out = out "\\n"
        else if (c == "\t") out = out " "
        else if (c == "\r") out = out ""
        else                out = out c
      }
      return out
    }
    BEGIN { RS = rs; FS = fs; first = 1 }
    NF >= 7 {
      if (!first) printf ",\n"
      first = 0
      printf "    {\n"
      printf "      \"id\": \"%s\",\n", esc($1)
      printf "      \"category\": \"%s\",\n", esc($2)
      printf "      \"severity\": \"%s\",\n", esc($3)
      printf "      \"status\": \"%s\",\n", esc($4)
      printf "      \"title\": \"%s\",\n", esc($5)
      printf "      \"evidence\": \"%s\",\n", esc($6)
      printf "      \"remediation\": \"%s\"\n", esc($7)
      printf "    }"
    }
    END { if (!first) printf "\n" }'

  printf '  ]\n'
  printf '}\n'
}
