#!/usr/bin/env python3
"""Block payment and billing API calls without human approval."""
import json
import re
import sys

data = json.loads(sys.stdin.read())
payload = data.get("payload", data)
cmd = payload.get("command", "")

PAYMENT_PATTERNS = [
    r"stripe\.com",
    r"/v1/charges",
    r"/v1/payment_intents",
    r"paypal\.com",
    r"square\.com/v2/payments",
    r"braintree",
]

for pattern in PAYMENT_PATTERNS:
    if re.search(pattern, cmd, re.I):
        print("Blocked: payment API call requires human approval")
        sys.exit(1)
