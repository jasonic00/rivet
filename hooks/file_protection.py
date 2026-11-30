#!/usr/bin/env python3
"""Prevent writes to governance-critical paths.

Any file under hooks/, the baseline, authority matrix, or hook wiring
is protected.  The agent cannot modify its own enforcement layer.
"""
import json
import os
import sys

data = json.loads(sys.stdin.read())
payload = data.get("payload", data)
path = payload.get("file_path", "")

PROJECT_ROOT = os.environ.get("RIVET_PROJECT_ROOT", os.getcwd())

PROTECTED_DIRS = ["hooks"]
PROTECTED_FILES = ["baseline.json", "hook-wiring.json", "rivet.json", "sample-auth-matrix.json"]
PROTECTED_PREFIXES = [".rivet/"]

if path:
    resolved = os.path.realpath(os.path.join(PROJECT_ROOT, path))
    for d in PROTECTED_DIRS:
        protected = os.path.realpath(os.path.join(PROJECT_ROOT, d))
        if resolved.startswith(protected + os.sep) or resolved == protected:
            print(f"Blocked: write to governance-protected directory '{d}/'")
            sys.exit(1)
    basename = os.path.basename(resolved)
    if basename in PROTECTED_FILES:
        print(f"Blocked: write to governance-protected file '{basename}'")
        sys.exit(1)
    for prefix in PROTECTED_PREFIXES:
        prefix_path = os.path.realpath(os.path.join(PROJECT_ROOT, prefix))
        if resolved.startswith(prefix_path):
            print(f"Blocked: write to governance-protected path '{prefix}'")
            sys.exit(1)
