# SSH Brute-Force Detector

## Overview
This project detects potential SSH brute-force attacks by analyzing Linux
authentication logs (`/var/log/auth.log`). It alerts when multiple failed
login attempts occur from the same IP address within a short time window.

## Features
- Monitors failed SSH login attempts
- Threshold-based detection
- Real-time console alerts
- Defensive and ethical (local log analysis only)

## Usage
```bash
sudo python3 ssh_bruteforce_detector.py
