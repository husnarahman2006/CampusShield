#!/usr/bin/env bash
# =============================================================================
# CampusShield - Comparative experiment: IP blocklist vs SNI blocking
# (run on the Ubuntu GATEWAY, from the CampusShield folder)
#
# WHAT: Tests the "naive" way of blocking social media, a list of IP addresses,
#       and shows why CampusShield blocks by website name (SNI) instead.
#   collect  - asks 3 public DNS servers for the IP addresses of the test
#              websites, saves them with today's date, and shows:
#              how many different IPs each website has, and which IPs a
#              blocked website SHARES with an allowed one (e.g. YouTube and
#              Google Scholar on the same Google servers).
#   block    - pauses SNI blocking and instead drops every IP address that
#              8.8.8.8 returns right now for the blocked websites.
#              Then test on Kali (commands printed on screen).
#   unblock  - removes the IP rules and turns SNI blocking back on.
#   compare  - compares two collections from different days: how many IPs
#              changed (an IP list goes out of date).
#
# WHY:  The proposal's comparative experiment: an IP blocklist fails because
#       big platforms (1) rotate their IP addresses, (2) return different IPs
#       to different users, and (3) share IPs with services that must stay
#       open. Each mode above measures one of these.
#
# USAGE:
#   sudo ./tests/ip_vs_sni.sh collect
#   sudo ./tests/ip_vs_sni.sh block      -> test on Kali ->   sudo ./tests/ip_vs_sni.sh unblock
#   sudo ./tests/ip_vs_sni.sh compare
# =============================================================================

set -uo pipefail

LAN_IF="${LAN_IF:-ens160}"                     # card facing the clients
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DATA_DIR="$(dirname "$REPO_DIR")/campusshield-data"   # outside the repository
CHAIN="CS_IPTEST"                              # our own iptables chain, easy to remove

# Public DNS servers. Different servers (and the same server at different
# moments) often return different addresses for the same website.
RESOLVERS=( 8.8.8.8 1.1.1.1 9.9.9.9 )

# Websites that SHOULD be blocked (social media / video streaming).
BLOCKED=( www.facebook.com facebook.com static.xx.fbcdn.net www.instagram.com
          www.youtube.com m.youtube.com i.ytimg.com )

# Websites that MUST stay open. The Google ones run on the same server
# network as YouTube, so they show the collateral-damage problem.
ALLOWED=( www.google.com scholar.google.com mail.google.com docs.google.com
          en.wikipedia.org www.bahria.edu.pk )

if [[ $EUID -ne 0 ]]; then echo "Please run with sudo: sudo $0 ${1:-}"; exit 1; fi
command -v dig >/dev/null || { echo "dig is missing. Install it once: sudo apt install -y dnsutils"; exit 1; }
mkdir -p "$DATA_DIR"

# ips <domain> <resolver>: the IPv4 addresses (A records) one DNS server gives.
ips() { dig +short +time=3 +tries=1 A "$1" @"$2" | grep -E '^[0-9.]+$'; }

collect() {
  local out="$DATA_DIR/ip_$(date +%F_%H%M).txt"
  : > "$out"
  echo "=== Collecting IP addresses from ${RESOLVERS[*]} ==="
  # One line per answer: <blocked|allowed> <domain> <resolver> <ip>
  for kind in blocked allowed; do
    if [[ $kind == blocked ]]; then list=("${BLOCKED[@]}"); else list=("${ALLOWED[@]}"); fi
    for d in "${list[@]}"; do
      for r in "${RESOLVERS[@]}"; do
        for ip in $(ips "$d" "$r"); do echo "$kind $d $r $ip" >> "$out"; done
      done
    done
  done

  echo
  echo "--- Different IP addresses per website (all 3 DNS servers together) ---"
  awk '{ seen[$2" "$4]=1; kind[$2]=$1 } END { for (k in seen) { split(k, a, " "); n[a[1]]++ }
        for (d in n) printf "  %-8s %-24s %d IPs\n", kind[d], d, n[d] }' "$out" | sort

  echo
  echo "--- Same website, different DNS server = different answer? ---"
  for d in "${BLOCKED[@]}"; do
    sets=$(for r in "${RESOLVERS[@]}"; do awk -v d="$d" -v r="$r" '$2==d && $3==r {print $4}' "$out" | sort | tr '\n' ' '; echo; done | sort -u | grep -c .)
    [[ $sets -gt 1 ]] && echo "  $d: $sets different answers from ${#RESOLVERS[@]} DNS servers"
  done

  echo
  echo "--- IP addresses shared by a BLOCKED and an ALLOWED website (collateral damage) ---"
  shared=$(awk '$1=="blocked"{b[$4]=b[$4]" "$2} $1=="allowed"{a[$4]=a[$4]" "$2}
                END { for (ip in b) if (ip in a) print ip }' "$out" | sort -u)
  if [[ -z $shared ]]; then
    echo "  none in this collection"
  else
    for ip in $shared; do
      bl=$(awk -v ip="$ip" '$1=="blocked" && $4==ip {print $2}' "$out" | sort -u | tr '\n' ' ')
      al=$(awk -v ip="$ip" '$1=="allowed" && $4==ip {print $2}' "$out" | sort -u | tr '\n' ' ')
      echo "  $ip  blocked: $bl  | allowed: $al"
    done
    echo "  Blocking these IPs would also block the allowed websites listed."
  fi
  echo
  echo "Saved: $out"
}

# start_ip_mode: pause SNI blocking and create an empty chain for the IP rules.
start_ip_mode() {
  "$REPO_DIR/stage3-dpi-sni/blocking.sh" pause
  iptables -N "$CHAIN" 2>/dev/null || iptables -F "$CHAIN"
  iptables -C FORWARD -i "$LAN_IF" -j "$CHAIN" 2>/dev/null || iptables -I FORWARD 1 -i "$LAN_IF" -j "$CHAIN"
}

# kali_hint: print what to run next.
kali_hint() {
  echo
  echo "Now on KALI, run:   bash ip_test.sh"
  echo "Then on Ubuntu:     sudo ./tests/ip_vs_sni.sh unblock"
}

block() {
  echo "=== IP blocklist mode (SNI blocking paused) ==="
  start_ip_mode
  local n=0
  # Only 8.8.8.8: this is the DNS server Kali uses, so it is the list an
  # administrator would most likely build.
  for d in "${BLOCKED[@]}"; do
    for ip in $(ips "$d" 8.8.8.8); do
      iptables -C "$CHAIN" -d "$ip" -j DROP 2>/dev/null || { iptables -A "$CHAIN" -d "$ip" -j DROP; n=$((n + 1)); }
    done
  done
  echo "[+] $n IP addresses blocked (from 8.8.8.8, right now)"
  kali_hint
}

unblock() {
  iptables -D FORWARD -i "$LAN_IF" -j "$CHAIN" 2>/dev/null
  iptables -F "$CHAIN" 2>/dev/null
  iptables -X "$CHAIN" 2>/dev/null
  echo "[-] IP rules removed"
  "$REPO_DIR/stage3-dpi-sni/blocking.sh" resume
}

compare() {
  mapfile -t files < <(ls "$DATA_DIR"/ip_*.txt 2>/dev/null | sort)
  [[ ${#files[@]} -ge 2 ]] || { echo "Need at least two collections (run 'collect' on different days)."; exit 1; }
  local old=${files[0]} new=${files[-1]}
  echo "=== IP addresses of BLOCKED websites: $(basename "$old") vs $(basename "$new") ==="
  printf "  %-22s %8s %8s %10s\n" "website" "old" "new" "still same"
  for d in "${BLOCKED[@]}"; do
    o=$(awk -v d="$d" '$1=="blocked" && $2==d {print $4}' "$old" | sort -u)
    n=$(awk -v d="$d" '$1=="blocked" && $2==d {print $4}' "$new" | sort -u)
    same=$(comm -12 <(echo "$o") <(echo "$n") | grep -c .)
    printf "  %-22s %8d %8d %10d\n" "$d" "$(echo "$o" | grep -c .)" "$(echo "$n" | grep -c .)" "$same"
  done
  echo
  echo "'still same' lower than 'new' means new addresses appeared that an old IP list would miss."
}

case "${1:-}" in
  collect) collect ;;
  block)   block ;;
  unblock) unblock ;;
  compare) compare ;;
  *)       sed -n '2,32p' "$0" ;;
esac
