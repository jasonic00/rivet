"""Authority matrix enforcer.

The authority matrix defines what actions are permitted per scope (workspace,
role, fork).  Actions are classified as green (autonomous), yellow (proceed
with logging), or red (blocked — requires human approval).

This is binary enforcement, not a trust score.  There is no threshold that
converts enough green actions into permission for a red one.
"""

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Optional


@dataclass
class AuthorityCheck:
    allowed: bool
    level: str  # green, yellow, red, unknown
    scope: str
    action: str
    reason: str = ""


def load_matrix(path: Path) -> dict:
    with open(path) as f:
        return json.load(f)


def check(
    matrix: dict,
    scope: str,
    action: str,
    actor: str = "",
) -> AuthorityCheck:
    scopes = matrix.get("scopes", matrix.get("forks", {}))
    scope_config = scopes.get(scope)

    if scope_config is None:
        return AuthorityCheck(
            allowed=False,
            level="unknown",
            scope=scope,
            action=action,
            reason=f"Scope '{scope}' not in authority matrix",
        )

    if action in scope_config.get("green", []):
        return AuthorityCheck(allowed=True, level="green", scope=scope, action=action)

    if action in scope_config.get("yellow", []):
        return AuthorityCheck(
            allowed=True,
            level="yellow",
            scope=scope,
            action=action,
            reason="Proceed with caution — action logged",
        )

    if action in scope_config.get("red", []):
        return AuthorityCheck(
            allowed=False,
            level="red",
            scope=scope,
            action=action,
            reason=f"Action '{action}' is red-listed in scope '{scope}' — requires human approval",
        )

    default = matrix.get("default_level", "red")
    allowed = default != "red"
    return AuthorityCheck(
        allowed=allowed,
        level=default,
        scope=scope,
        action=action,
        reason=f"Action not listed in scope; default policy: {default}",
    )
