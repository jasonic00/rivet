"""Audit trail writer.

Every enforcement decision — allow or block — is logged to an append-only
JSONL file.  The audit trail is the proof that governance was active and
what it decided.
"""

import json
import time
from pathlib import Path
from typing import Optional


def log_decision(
    audit_dir: Path,
    hook_id: str,
    event: str,
    tool_name: str,
    allowed: bool,
    reason: str = "",
    actor: str = "",
    session_id: str = "",
    duration_ms: float = 0,
) -> Path:
    audit_dir.mkdir(parents=True, exist_ok=True)
    log_file = audit_dir / "enforcement.jsonl"

    entry = {
        "ts": time.time(),
        "hook_id": hook_id,
        "event": event,
        "tool": tool_name,
        "allowed": allowed,
        "reason": reason,
        "actor": actor,
        "session_id": session_id,
        "duration_ms": round(duration_ms, 1),
    }

    with open(log_file, "a") as f:
        f.write(json.dumps(entry, separators=(",", ":")) + "\n")

    return log_file


def log_integrity_check(
    audit_dir: Path,
    passed: bool,
    tampered: list[str],
    missing: list[str],
    checked: int,
) -> Path:
    audit_dir.mkdir(parents=True, exist_ok=True)
    log_file = audit_dir / "integrity.jsonl"

    entry = {
        "ts": time.time(),
        "event": "integrity_check",
        "passed": passed,
        "tampered": tampered,
        "missing": missing,
        "checked": checked,
    }

    with open(log_file, "a") as f:
        f.write(json.dumps(entry, separators=(",", ":")) + "\n")

    return log_file
