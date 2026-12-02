#!/usr/bin/env python3
# failed_login_detector.py
# reads a linux auth.log and flags login activity that looks like an attack.
# learning project. only tested on made-up sample logs so far.

import re
import sys
from datetime import datetime

FAILED = re.compile(r"^(\w+\s+\d+ \d+:\d+:\d+) .* Failed password for (?:invalid user )?(\S+) from (\S+)")
ACCEPTED = re.compile(r"^(\w+\s+\d+ \d+:\d+:\d+) .* Accepted password for (\S+) from (\S+)")

# thresholds, tune these
BURST_COUNT = 5        # this many failures...
BURST_WINDOW_MIN = 10  # ...inside this many minutes = brute force burst
FTS_COUNT = 3          # this many failures before a success from same ip+user = flag it
SLOW_COUNT = 10        # this many total failures from one ip...
SLOW_HOURS = 1         # ...spread over more than this many hours = slow guessing

YEAR = 2026  # auth.log lines have no year so we just assume one

def parse_time(s):
    s = " ".join(s.split())  # "Dec  2" -> "Dec 2"
    return datetime.strptime(f"{YEAR} {s}", "%Y %b %d %H:%M:%S")

def main(path):
    failures = []  # (time, user, ip)
    accepted = []  # (time, user, ip)
    with open(path) as f:
        for line in f:
            m = FAILED.search(line)
            if m:
                failures.append((parse_time(m.group(1)), m.group(2), m.group(3)))
                continue
            m = ACCEPTED.search(line)
            if m:
                accepted.append((parse_time(m.group(1)), m.group(2), m.group(3)))

    print(f"read {path}: {len(failures)} failed logins, {len(accepted)} accepted\n")

    by_ip = {}
    for t, u, ip in failures:
        by_ip.setdefault(ip, []).append((t, u))

    # 1. brute force bursts: a lot of failures from one ip in a short window
    print("== brute force bursts ==")
    found = False
    for ip, events in sorted(by_ip.items()):
        times = sorted(t for t, _ in events)
        for i in range(len(times)):
            j = i
            while j < len(times) and (times[j] - times[i]).total_seconds() <= BURST_WINDOW_MIN * 60:
                j += 1
            if j - i >= BURST_COUNT:
                mins = int((times[j-1] - times[i]).total_seconds() // 60)
                print(f"  {ip}: {j - i} failures in {mins} min "
                      f"({times[i].strftime('%b %d %H:%M')} - {times[j-1].strftime('%H:%M')})")
                found = True
                break
    if not found:
        print("  none")

    # 2. failures then a success, same user and ip. this one means it worked.
    print("\n== failures then a success (same user + ip) ==")
    found = False
    for t, u, ip in accepted:
        earlier = [f for f in failures if f[1] == u and f[2] == ip and f[0] < t]
        if len(earlier) >= FTS_COUNT:
            print(f"  user '{u}' from {ip}: {len(earlier)} failures, then accepted at {t.strftime('%b %d %H:%M')}")
            print("    ^ the guessing probably worked, check this account")
            found = True
    if not found:
        print("  none")

    # 3. slow guessing: failures too spread out for the burst check
    print("\n== slow spread-out guessing ==")
    found = False
    for ip, events in sorted(by_ip.items()):
        if len(events) >= SLOW_COUNT:
            times = sorted(t for t, _ in events)
            span_h = (times[-1] - times[0]).total_seconds() / 3600
            if span_h >= SLOW_HOURS:
                users = ", ".join(sorted(set(u for _, u in events)))
                print(f"  {ip}: {len(events)} failures over {span_h:.1f} hours (users tried: {users})")
                found = True
    if not found:
        print("  none")

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: python3 failed_login_detector.py <auth.log file>")
        sys.exit(1)
    main(sys.argv[1])
