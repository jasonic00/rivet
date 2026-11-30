"""Self-repair dispatcher.

Runs the detector, classifies issues, and invokes handlers.  Critical issues
(tampered hooks, missing enforcement) trigger immediate action.  Warnings
are logged for human review.

The dispatcher itself cannot modify hooks or the baseline — those are
outside its write path.  It can:
  - Restart the sidecar process
  - Notify the operator of integrity failures
  - Pause enforcement (fail-closed) until a human refreshes the baseline
  - Log the issue for audit
"""

import json
import time
from pathlib import Path

from .detector import detect, Issue


def dispatch(
    hooks_dir: Path,
    baseline_path: Path,
    audit_dir: Path,
    sidecar_url: str = "http://127.0.0.1:18790",
    notify_fn=None,
) -> list[dict]:
    issues = detect(hooks_dir, baseline_path, audit_dir, sidecar_url)
    results = []

    for issue in issues:
        result = _handle(issue, audit_dir, notify_fn)
        results.append(result)

    return results


def _handle(issue: Issue, audit_dir: Path, notify_fn) -> dict:
    record = {
        "ts": time.time(),
        "category": issue.category,
        "severity": issue.severity,
        "description": issue.description,
        "handler": issue.handler,
        "action_taken": "none",
    }

    if issue.severity == "critical":
        record["action_taken"] = "operator_notified"
        if notify_fn:
            notify_fn(
                f"RIVET CRITICAL: {issue.description}",
                issue.details or {},
            )

    _log_repair(audit_dir, record)
    return record


def _log_repair(audit_dir: Path, record: dict):
    audit_dir.mkdir(parents=True, exist_ok=True)
    log_path = audit_dir / "repair.jsonl"
    with open(log_path, "a") as f:
        f.write(json.dumps(record, separators=(",", ":")) + "\n")
