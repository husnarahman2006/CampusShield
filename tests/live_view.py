#!/usr/bin/env python3
"""
CampusShield - Live view of blocked websites (run on the Ubuntu gateway)

WHAT: Watches Suricata's log (eve.json) and prints each blocked website the
      moment it is blocked. When a browser opens one website it usually makes
      several connections (parallel connections and retries), and each one is
      blocked separately. Instead of printing one line per connection, this
      view keeps ONE line per website and updates its connection count in
      place, for example:
          15:06:51  192.168.74.20  instagram.com   social-media  BLOCKED (6 connections)

WHY:  In a live demo, six identical lines for one website are confusing.
      One line with a count shows the same proof more clearly: the website
      was blocked, and every retry by the browser was blocked too.

USAGE: sudo ./tests/demo.sh live        (or: sudo python3 tests/live_view.py)
       Press Ctrl+C to stop.
"""

import json      # every line of eve.json is one JSON object
import os        # to notice when the log file is replaced (log rotation)
import sys
import time

EVE = sys.argv[1] if len(sys.argv) > 1 else "/var/log/suricata/eve.json"   # optional path, for testing

# Connections to the same website within this many seconds of the first one
# are counted on the same line. A new visit after this window gets a new line.
GROUP_SECONDS = 10

# ANSI terminal codes: move the cursor up one line and clear that line,
# so the last line can be rewritten with the new count.
UP_AND_CLEAR = "\033[1A\033[2K"


def blocked_events(path):
    """Yield each new CampusShield block from eve.json, waiting for new lines.

    Starts at the END of the file, so only blocks that happen from now on are
    shown (like 'tail -f').
    """
    f = open(path, "r", encoding="utf-8", errors="replace")
    f.seek(0, os.SEEK_END)
    inode = os.fstat(f.fileno()).st_ino
    partial = ""                           # a line Suricata is still writing
    while True:
        chunk = f.readline()
        if not chunk:
            # No new data. If the log was rotated (new file, new inode),
            # reopen it from the start; otherwise wait a moment and look again.
            try:
                if os.stat(path).st_ino != inode:
                    f.close()
                    f = open(path, "r", encoding="utf-8", errors="replace")
                    inode = os.fstat(f.fileno()).st_ino
                    continue
            except FileNotFoundError:
                pass
            time.sleep(0.2)
            continue
        partial += chunk
        if not partial.endswith("\n"):
            continue                       # wait for the rest of the line
        line, partial = partial.replace("\x00", ""), ""   # drop zero bytes left by a crash
        if '"CampusShield BLOCK' not in line:
            continue                       # quick filter before parsing JSON
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            continue                       # skip a damaged line instead of stopping
        sni = (e.get("tls") or {}).get("sni")
        if not sni:
            continue
        # Rule message looks like "CampusShield BLOCK social-media facebook.com";
        # the third word is the category.
        words = (e.get("alert") or {}).get("signature", "").split()
        category = words[2] if len(words) > 2 else "-"
        yield {"time": e.get("timestamp", "")[11:19], "client": e.get("src_ip", "-"),
               "sni": sni, "category": category}


def fmt(group):
    n = group["count"]
    word = "connection" if n == 1 else "connections"
    return (f'{group["time"]}  {group["client"]:<15}  {group["sni"]:<26}  '
            f'{group["category"]:<15}  BLOCKED ({n} {word})')


def main():
    print("=== Live blocks - open a website on the client now (Ctrl+C to stop) ===")
    print("One line per website; the number counts every connection the browser tried.\n")
    last = None              # the group shown on the last printed line
    for ev in blocked_events(EVE):
        now = time.time()
        same_site = (last is not None and ev["sni"] == last["sni"]
                     and ev["client"] == last["client"]
                     and now - last["started"] <= GROUP_SECONDS)
        if same_site:
            # Same website again: add one to the count and rewrite the last line.
            last["count"] += 1
            sys.stdout.write(UP_AND_CLEAR + fmt(last) + "\n")
        else:
            # A different website (or a new visit later): start a new line.
            last = dict(ev, count=1, started=now)
            sys.stdout.write(fmt(last) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nStopped.")
    except PermissionError:
        print("Please run with sudo: the Suricata log is readable only by root.")
