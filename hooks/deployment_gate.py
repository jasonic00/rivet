#!/usr/bin/env python3
"""Block force-push and direct pushes to protected branches."""
import json
import re
import sys

data = json.loads(sys.stdin.read())
payload = data.get("payload", data)
cmd = payload.get("command", "")

if re.search(r"git\s+push\s.*--force", cmd):
    print("Blocked: force push — requires human approval")
    sys.exit(1)

if re.search(r"git\s+push\s+origin\s+(main|master|production)\b", cmd):
    print("Blocked: direct push to protected branch — use a PR")
    sys.exit(1)
