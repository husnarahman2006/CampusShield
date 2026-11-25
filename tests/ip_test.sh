#!/usr/bin/env bash
# =============================================================================
# CampusShield - IP vs SNI test (run on the CLIENT, e.g. Kali)
#
# WHAT: Asks three public DNS servers (1.1.1.1, 9.9.9.9, 8.8.4.4) for the IP
#       addresses of YouTube, Facebook and Instagram, then tries to open each
#       website through EACH of those addresses, and prints ALLOW or BLOCK.
#
# WHY:  A student can change their DNS server and get different IP addresses.
#       Run this twice:
#         1. while the gateway uses IP blocking   (sudo ./tests/ip_vs_sni.sh block)
#            -> addresses missing from the IP list show ALLOW
#         2. while the gateway uses SNI blocking  (sudo ./tests/ip_vs_sni.sh unblock)
#            -> every address shows BLOCK, because the website NAME is checked
#
# USAGE (on Kali):  bash ip_test.sh
# =============================================================================

SITES=( www.youtube.com www.facebook.com www.instagram.com )
DNS_SERVERS=( 1.1.1.1 9.9.9.9 8.8.4.4 )

allow=0; block=0
printf "%-20s %-17s %s\n" "website" "IP address" "result"

for site in "${SITES[@]}"; do
  # All IPv4 addresses that the three DNS servers give for this website
  # (dig prints one address per line; grep keeps only real IP addresses).
  ips=$(for dns in "${DNS_SERVERS[@]}"; do dig +short A "$site" @"$dns"; done \
        | grep -E '^[0-9.]+$' | sort -u)

  for ip in $ips; do
    # --resolve makes curl connect to THIS address while still asking for the
    # real website name, exactly like a browser after a DNS lookup.
    if curl -m 10 -sI --resolve "$site:443:$ip" "https://$site" -o /dev/null; then
      result=ALLOW; allow=$((allow + 1))
    else
      result=BLOCK; block=$((block + 1))
    fi
    printf "%-20s %-17s %s\n" "$site" "$ip" "$result"
  done
done

echo
echo "Total: $((allow + block)) addresses   ALLOW: $allow   BLOCK: $block"
