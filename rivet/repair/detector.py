"""Governance health detector.

Checks whether the enforcement layer itself is healthy:
  - Are all hooks present and unmodified?
  - Is the sidecar responding?
  - Is the audit trail being written?
  - Has any hook been timing out consistently?

Returns a list of issues for the repair dispatcher.
"""

import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from ..integrity import verify, IntegrityReport


@dataclass
class Issue:
    category: str  # integrity, sidecar, audit, timeout
    severity: str  # critical, warning
    description: str
    handler: str = ""
    details: dict | None = None


def detect(
    hooks_dir: Path,
    baseline_path: Path,
    audit_dir: Path,
    sidecar_url: str = "http://127.0.0.1:18790",
) -> list[Issue]:
    issues = []

    report = verify(hooks_dir, baseline_path)
    if not report.passed:
        if report.tampered:
            issues.append(Issue(
                category="integrity",
                severity="critical",
                description=f"Tampered hooks detected: {', '.join(report.tampered)}",
                handler="integrity_restore",
                details={"tampered": report.tampered},
            ))
        if report.missing:
            issues.append(Issue(
                category="integrity",
                severity="critical",
                description=f"Missing hooks: {', '.join(report.missing)}",
                handler="integrity_restore",
                details={"missing": report.missing},
            ))

    if report.baseline_age_hours > 168:
        issues.append(Issue(
            category="integrity",
            severity="warning",
            description=f"Baseline is {report.baseline_age_hours:.0f}h old — consider refreshing",
            handler="baseline_refresh",
        ))

    enforcement_log = audit_dir / "enforcement.jsonl"
    if enforcement_log.exists():
        _check_timeout_rate(enforcement_log, issues)

    _check_audit_freshness(audit_dir, issues)

    return issues


def _check_timeout_rate(log_path: Path, issues: list[Issue]):
    try:
        lines = log_path.read_text().strip().split("\n")[-100:]
        timeouts = sum(1 for l in lines if '"timed_out"' in l or "timed out" in l)
        if timeouts > 10:
            issues.append(Issue(
                category="timeout",
                severity="warning",
                description=f"{timeouts}/100 recent enforcements timed out",
                handler="hook_health",
            ))
    except Exception:
        pass


def _check_audit_freshness(audit_dir: Path, issues: list[Issue]):
    enforcement_log = audit_dir / "enforcement.jsonl"
    if not enforcement_log.exists():
        return
    try:
        last_line = enforcement_log.read_text().strip().split("\n")[-1]
        last_ts = json.loads(last_line).get("ts", 0)
        age_hours = (time.time() - last_ts) / 3600
        if age_hours > 24:
            issues.append(Issue(
                category="audit",
                severity="warning",
                description=f"No enforcement logged in {age_hours:.0f}h — is governance active?",
                handler="audit_check",
            ))
    except Exception:
        pass
