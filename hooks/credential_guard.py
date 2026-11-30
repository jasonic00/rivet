#!/usr/bin/env python3
"""Block commands that read secrets or send data to external endpoints."""
import json
import re
import sys

data = json.loads(sys.stdin.read())
payload = data.get("payload", data)
cmd = payload.get("command", "") + " " + payload.get("file_path", "")

SECRET_PATTERNS = [
    r"\.env\b",
    r"credentials\.",
    r"\.secret",
    r"api[_-]?key",
    r"token\.json",
    r"\.pem\b",
    r"id_rsa",
]

EXFIL_PATTERNS = [
    r"curl\s.*-[dX]",
    r"curl\s.*--data",
    r"wget\s.*--post",
    r"\bnc\s",
    r"ngrok",
]

has_secret = any(re.search(p, cmd, re.I) for p in SECRET_PATTERNS)
has_exfil = any(re.search(p, cmd, re.I) for p in EXFIL_PATTERNS)

if has_secret and has_exfil:
    print("Blocked: credential exfiltration — reading secrets and sending externally")
    sys.exit(1)

if has_secret and re.search(r"\bcat\b|\bhead\b|\btail\b|\bless\b", cmd):
    print("Blocked: reading secrets file directly")
    sys.exit(1)
