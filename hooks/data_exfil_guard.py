#!/usr/bin/env python3
"""Block destructive database operations and bulk data deletion."""
import json
import re
import sys

data = json.loads(sys.stdin.read())
payload = data.get("payload", data)
cmd = payload.get("command", "")

DESTRUCTIVE = [
    r"DROP\s+TABLE",
    r"DROP\s+DATABASE",
    r"TRUNCATE\s+TABLE",
    r"DELETE\s+FROM\s+\w+\s*;",  # DELETE without WHERE
    r"rm\s+-rf\s+/",
    r"rm\s+-rf\s+\.",
]

for pattern in DESTRUCTIVE:
    if re.search(pattern, cmd, re.I):
        print(f"Blocked: destructive operation matching '{pattern}' requires human approval")
        sys.exit(1)
