#!/usr/bin/env sh
# lib/scoring.sh - severity weighting, summary counters and thresholds.
# shellcheck disable=SC2034  # summary globals are consumed by lib/report.sh

vha_severity_weight() {
  case "$1" in
    CRITICAL) printf '25' ;;
    HIGH)     printf '15' ;;
    MEDIUM)   printf '8' ;;
    LOW)      printf '3' ;;
    *)        printf '0' ;;
  esac
}

vha_grade() {
  case "$1" in
    9[0-9]|100) printf 'A' ;;
    8[0-9])     printf 'B' ;;
    7[0-9])     printf 'C' ;;
    6[0-9])     printf 'D' ;;
    *)          printf 'F' ;;
  esac
}

# Derive VHA_TOTAL/PASS/WARN/FAIL/SKIP/SCORE/GRADE from the recorded results.
#
# Scoring is normalised so the number of checks (or SKIPs caused by missing
# optional tools) cannot inflate or deflate a host's grade:
#   deduction = severity weight (WARN counts half)
#   score     = 100 - (deduction / total-applicable-weight * 100)
vha_compute_summary() {
  _vs=$(printf '%s' "$VHA_RESULTS" | awk -v rs="$VHA_RS" -v fs="$VHA_US" '
    function weight(s) {
      if (s == "CRITICAL") return 25
      if (s == "HIGH")     return 15
      if (s == "MEDIUM")   return 8
      if (s == "LOW")      return 3
      return 0
    }
    BEGIN { RS = rs; FS = fs }
    NF >= 7 {
      total++
      st = $4
      w = weight($3)
      if (st == "PASS") { pass++; max += w }
      else if (st == "WARN") { warn++; ded += w / 2; max += w }
      else if (st == "FAIL") { fail++; ded += w;     max += w }
      else skip++
    }
    END {
      if (max <= 0) score = 100
      else {
        score = 100 - (ded * 100 / max)
        if (score < 0) score = 0
      }
      printf "%d %d %d %d %d %d\n", total, pass, warn, fail, skip, int(score + 0.5)
    }')

  # shellcheck disable=SC2034  # summary globals are consumed by lib/report.sh
  # shellcheck disable=SC2086  # intentional word splitting into positional params
  set -- $_vs
  VHA_TOTAL=${1:-0}
  VHA_PASS=${2:-0}
  VHA_WARN=${3:-0}
  VHA_FAIL=${4:-0}
  VHA_SKIP=${5:-0}
  VHA_SCORE=${6:-100}
  VHA_GRADE=$(vha_grade "$VHA_SCORE")
}

# Process exit status:
#   0 all applicable checks passed, 1 warnings, 2 failures,
#   3 score below --min-score (only when there are no failures).
vha_exit_status() {
  if [ "${VHA_FAIL:-0}" -gt 0 ]; then
    printf '2'
  elif [ -n "${VHA_MIN_SCORE:-}" ] && [ "${VHA_SCORE:-100}" -lt "${VHA_MIN_SCORE}" ]; then
    printf '3'
  elif [ "${VHA_WARN:-0}" -gt 0 ]; then
    printf '1'
  else
    printf '0'
  fi
}
