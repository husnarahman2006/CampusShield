#!/usr/bin/env bash
# =============================================================================
# CampusShield - Automated website test (run on the CLIENT, e.g. Kali)
#
# WHAT: Opens a fixed list of websites through the CampusShield gateway and
#       checks each result against what SHOULD happen:
#         BLOCK - social media / video streaming (listed in the database)
#         ALLOW - academic and other normal websites
#       Prints a PASS/FAIL table, a summary, and saves everything to a CSV file.
#
# WHY:  One command tests many sites the same way every time, so the result
#       can be repeated in front of the committee and reported in the thesis
#       (accuracy, false positives, false negatives).
#
# USAGE (on Kali):  bash site_test.sh            # results also saved to site_test_results.csv
#                                                 # in the same folder as this script
#
# HOW A RESULT IS DECIDED (from curl, not from time alone):
#   curl succeeded (any HTTP answer)                         -> ALLOW
#   TCP connects, but the TLS handshake never gets an answer -> BLOCK
#       (this is exactly what CampusShield does: it lets the TCP connection
#        open, then drops the Client Hello that carries the SNI)
#   TCP does not connect, or the name could not be resolved  -> UNREACHABLE
#   TLS failed for another reason (certificate error, reset)  -> ERROR
#       (UNREACHABLE and ERROR are network/website problems, NOT counted)
#   The TCP check is a separate plain connection to port 443, because curl
#   reports its connect time as 0 whenever the TLS step times out.
#   A result that differs from the expected one is tested again with a
#   longer timeout, so a slow website or a slow VM is not counted as a block.
#   Final proof is on the gateway: every BLOCK must also appear in
#   "sudo ./tests/demo.sh blocked" (Suricata's own record).
# =============================================================================

TIMEOUT=10                                  # first try: seconds to wait for each site
RETRY_TIMEOUT=25                            # second try for unexpected results
# Save the results next to this script, so all project files stay in one folder.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="$SCRIPT_DIR/site_test_results.csv"

# Sites that MUST be blocked (their domain is in the social-media or
# video-streaming category). Subdomains are included on purpose, to test the
# "subdomain matches its parent" rule.
BLOCK_SITES=(
  www.facebook.com facebook.com m.facebook.com connect.facebook.net
  static.xx.fbcdn.net www.messenger.com www.instagram.com instagram.com
  www.tiktok.com www.snapchat.com x.com twitter.com www.threads.net
  www.pinterest.com www.reddit.com discord.com www.tumblr.com
  www.snackvideo.com likee.video www.bigo.tv
  www.youtube.com m.youtube.com i.ytimg.com youtu.be www.twitch.tv www.netflix.com
)

# Sites that MUST stay open: academic, research, programming and general sites.
# web.whatsapp.com is here because messaging is deliberately NOT blocked.
ALLOW_SITES=(
  www.bahria.edu.pk www.hec.gov.pk www.google.com scholar.google.com
  en.wikipedia.org github.com stackoverflow.com www.coursera.org
  www.khanacademy.org ieeexplore.ieee.org www.w3schools.com docs.python.org
  www.microsoft.com www.linkedin.com www.dawn.com mail.google.com
  outlook.office.com web.whatsapp.com www.python.org www.mit.edu
)

echo "site,expected,result,status,curl_code,tcp_connected,seconds" > "$OUT"
pass=0; fail=0; err=0
fp=0      # false positive: should be allowed but was blocked
fn=0      # false negative: should be blocked but was allowed

# Try one site once. Prints: <result> <curl exit code> <tcp connected yes/no> <total time>
try_site() {
  local site=$1 limit=$2 total code tcp result
  # -I asks for headers only (fast); -w prints the total time taken.
  total=$(curl -s -I -m "$limit" -o /dev/null -w '%{time_total}' "https://$site")
  code=$?
  if [[ $code -eq 0 ]]; then
    echo "ALLOW $code yes $total"
    return
  fi
  # curl failed. Was it the TCP step or the TLS step?
  # Open a plain TCP connection to port 443 (no TLS, so no SNI is sent and
  # CampusShield has nothing to block). If it opens, the network path works.
  if timeout "$limit" bash -c "exec 3<>/dev/tcp/$site/443" 2>/dev/null; then
    tcp=yes
    if [[ $code -eq 28 ]]; then
      result=BLOCK          # TCP works, but the TLS handshake was never answered
    else
      result=ERROR          # TLS failed for another reason (not CampusShield)
    fi
  else
    tcp=no
    result=UNREACHABLE      # DNS or TCP failed: network/website problem
  fi
  echo "$result $code $tcp $total"
}

# Test one site, retry once if the result is unexpected, and record it.
test_site() {
  local site=$1 expected=$2 out result code tcp total note=""
  read -r result code tcp total < <(try_site "$site" "$TIMEOUT")
  if [[ $result != "$expected" ]]; then
    # Unexpected: maybe the site or the VM was just slow. Try again, longer.
    read -r result code tcp total < <(try_site "$site" "$RETRY_TIMEOUT")
    note=" (retried)"
  fi

  local status
  if [[ $result == UNREACHABLE || $result == ERROR ]]; then
    status=SKIP; err=$((err + 1))
  elif [[ $result == "$expected" ]]; then
    status=PASS; pass=$((pass + 1))
  else
    status=FAIL; fail=$((fail + 1))
    if [[ $expected == ALLOW ]]; then fp=$((fp + 1)); else fn=$((fn + 1)); fi
  fi

  printf "%-24s expected %-5s  got %-11s %-4s (curl %s, tcp %s, %.1fs)%s\n" \
         "$site" "$expected" "$result" "$status" "$code" "$tcp" "$total" "$note"
  echo "$site,$expected,$result,$status,$code,$tcp,$total" >> "$OUT"
}

echo "=== Sites that should be BLOCKED ==="
for s in "${BLOCK_SITES[@]}"; do test_site "$s" BLOCK; done
echo
echo "=== Sites that should be ALLOWED ==="
for s in "${ALLOW_SITES[@]}"; do test_site "$s" ALLOW; done

total=$((pass + fail))
echo
echo "=== Summary ==="
echo "Tested: $((total + err))   PASS: $pass   FAIL: $fail   Not counted (network/website problem): $err"
[[ $total -gt 0 ]] && echo "Accuracy: $pass/$total ($(( 100 * pass / total ))%)"
echo "False positives (allowed site was blocked): $fp"
echo "False negatives (blocked site was allowed): $fn"
echo "Saved: $OUT"
echo "Confirm on the gateway: sudo ./tests/demo.sh blocked  (every BLOCK above should be listed there)"
