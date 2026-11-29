#!/usr/bin/env bash
# =============================================================================
# CampusShield - Latency test (run on the CLIENT, e.g. Kali)
#
# WHAT: Measures how long ALLOWED websites take to open through the gateway,
#       so we can compare two situations:
#         on  = blocking ON  (every packet passes through Suricata first)
#         off = blocking OFF (blocking paused, packets skip Suricata)
#       The difference is the delay that CampusShield adds.
#
# WHY:  A firewall must not make normal (academic) websites noticeably slower.
#       This gives a number for the thesis and the committee instead of
#       "it feels the same".
#
# USAGE (on Kali):
#   bash latency_test.sh on        # blocking is ON on the gateway
#   bash latency_test.sh off       # after: sudo ./stage3-dpi-sni/blocking.sh pause
#   bash latency_test.sh compare   # prints ON vs OFF side by side
#
# WHAT IS MEASURED for each request (curl timings, in milliseconds):
#   tcp   = time until the TCP connection is open
#   tls   = time of the TLS handshake only (this is where Suricata reads the
#           SNI, so this is where any extra delay would show)
#   total = time until the whole answer has arrived
# The MEDIAN (middle value) is reported, not the average, because one slow
# request on the internet or the VM would pull the average up.
# =============================================================================

ROUNDS=10                                 # how many times each site is opened
# Results (latency_on.csv, latency_off.csv) are saved next to this script,
# so all project files stay in one folder and "compare" finds them there.
OUT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Only ALLOWED websites: blocked ones never finish, so they cannot be timed.
SITES=( www.bahria.edu.pk www.google.com en.wikipedia.org github.com www.python.org )

# median: reads numbers (one per line) and prints the middle one.
median() {
  grep -v '^$' | sort -n | awk '{a[NR]=$1} END {
    if (NR == 0) { print "-"; exit }
    if (NR % 2) print a[(NR+1)/2]; else printf "%.1f\n", (a[NR/2] + a[NR/2+1]) / 2 }'
}

# ---------------------------------------------------------------------------
# Measure mode: on / off
# ---------------------------------------------------------------------------
measure() {
  local label=$1
  local csv="$OUT_DIR/latency_$label.csv"
  echo "site,round,tcp_ms,tls_ms,total_ms" > "$csv"
  echo "=== Measuring with blocking $label ($ROUNDS rounds per site) ==="

  for r in $(seq 1 "$ROUNDS"); do
    for s in "${SITES[@]}"; do
      # -w prints curl's own timers in seconds; -I asks for headers only.
      t=$(curl -s -I -m 20 -o /dev/null \
            -w '%{time_connect} %{time_appconnect} %{time_total}' "https://$s")
      if [[ $? -ne 0 ]]; then
        echo "  $s round $r: failed, skipped"   # a failed request has no valid timing
        continue
      fi
      # Convert seconds to milliseconds; tls = handshake end - TCP connect.
      read -r tcp tls total < <(echo "$t" | awk '{printf "%.1f %.1f %.1f", $1*1000, ($2-$1)*1000, $3*1000}')
      echo "$s,$r,$tcp,$tls,$total" >> "$csv"
    done
    echo "  round $r of $ROUNDS done"
  done

  echo
  summary "$csv"
  echo "Saved: $csv"
}

# summary: median tcp / tls / total per site, and for all sites together.
summary() {
  local csv=$1
  printf "%-20s %10s %10s %10s\n" "site" "tcp(ms)" "tls(ms)" "total(ms)"
  for s in "${SITES[@]}" ALL; do
    if [[ $s == ALL ]]; then rows=$(tail -n +2 "$csv"); else rows=$(grep "^$s," "$csv"); fi
    printf "%-20s %10s %10s %10s\n" "$s" \
      "$(echo "$rows" | cut -d, -f3 | median)" \
      "$(echo "$rows" | cut -d, -f4 | median)" \
      "$(echo "$rows" | cut -d, -f5 | median)"
  done
}

# ---------------------------------------------------------------------------
# Compare mode: ON vs OFF
# ---------------------------------------------------------------------------
compare() {
  local on="$OUT_DIR/latency_on.csv" off="$OUT_DIR/latency_off.csv"
  [[ -f $on && -f $off ]] || { echo "Run 'on' and 'off' first."; exit 1; }
  echo "=== Median time, blocking OFF vs ON (milliseconds) ==="
  printf "%-20s %12s %12s %12s\n" "site" "TLS off" "TLS on" "total diff"
  for s in "${SITES[@]}" ALL; do
    if [[ $s == ALL ]]; then a=$(tail -n +2 "$off"); b=$(tail -n +2 "$on")
    else a=$(grep "^$s," "$off"); b=$(grep "^$s," "$on"); fi
    tls_off=$(echo "$a" | cut -d, -f4 | median)
    tls_on=$(echo "$b" | cut -d, -f4 | median)
    tot_off=$(echo "$a" | cut -d, -f5 | median)
    tot_on=$(echo "$b" | cut -d, -f5 | median)
    if [[ $tot_on == - || $tot_off == - ]]; then diff="-"     # site failed in one run
    else diff=$(awk -v x="$tot_on" -v y="$tot_off" 'BEGIN{printf "%+.1f", x-y}'); fi
    printf "%-20s %12s %12s %12s\n" "$s" "$tls_off" "$tls_on" "$diff"
  done
  echo
  echo "total diff = (blocking ON) - (blocking OFF). A small number, or one that"
  echo "changes sign between sites, means CampusShield adds no noticeable delay."
}

case "${1:-}" in
  on|off)  measure "$1" ;;
  compare) compare ;;
  *)       sed -n '2,27p' "$0" ;;   # print the explanation at the top
esac
