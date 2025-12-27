#!/usr/bin/env python3

import time
import re
from collections import defaultdict

LOG_FILE = "/var/log/auth.log"
CHECK_INTERVAL = 30
THRESHOLD = 5
TIME_WINDOW = 300

failed_attempts = defaultdict(list)
seen_lines = set()

def monitor():
    print("[*] SSH Brute-Force Detector started")
    print("[*] Monitoring:", LOG_FILE)
    print("[*] Threshold:", THRESHOLD, "attempts in", TIME_WINDOW, "seconds\n")

    while True:
        try:
            with open(LOG_FILE, "r") as log:
                for line in log:
                    if line in seen_lines:
                        continue
                    seen_lines.add(line)

                    if "Failed password" in line:
                        match = re.search(r"Failed password.* from (\S+)", line)
                        if match:
                            ip = match.group(1)
                            now = time.time()

                            failed_attempts[ip].append(now)
                            failed_attempts[ip] = [
                                t for t in failed_attempts[ip]
                                if t > now - TIME_WINDOW
                            ]

                            if len(failed_attempts[ip]) >= THRESHOLD:
                                print(f"[ALERT] Possible brute-force attack from {ip} "
                                      f"({len(failed_attempts[ip])} failed attempts)")
                                print("-" * 60)

        except PermissionError:
            print("[ERROR] Run this script with sudo.")
            break
        except KeyboardInterrupt:
            print("\n[*] Monitoring stopped")
            break

        time.sleep(CHECK_INTERVAL)

if __name__ == "__main__":
    monitor()
