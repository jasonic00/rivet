"""Hook execution engine.

Hooks are executable scripts (any language) that receive a tool-call event
on stdin as JSON and exit 0 (allow) or non-zero (block).  On block, their
stdout becomes the reason shown to the agent.

The engine:
  1. Loads hook wiring (which hooks fire on which events).
  2. On each tool call, runs matching hooks in parallel with a timeout.
  3. Returns allow/block with reasons and audit trail.
"""

import json
import os
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


@dataclass
class HookResult:
    hook_id: str
    allowed: bool
    reason: str = ""
    duration_ms: float = 0
    timed_out: bool = False


@dataclass
class EnforcementResult:
    allowed: bool
    results: list[HookResult] = field(default_factory=list)
    blocked_by: Optional[str] = None

    @property
    def reason(self) -> str:
        if self.blocked_by:
            for r in self.results:
                if r.hook_id == self.blocked_by:
                    return r.reason
        return ""


def load_wiring(wiring_path: Path) -> list[dict]:
    with open(wiring_path) as f:
        config = json.load(f)
    return config.get("hooks", [])


def _match_hook(hook: dict, event: str, tool_name: str = "") -> bool:
    if hook.get("event") != event:
        return False
    matcher = hook.get("matcher", "")
    if not matcher:
        return True
    patterns = [p.strip() for p in matcher.split("|")]
    return any(p == tool_name or p == "*" for p in patterns)


def run_hook(
    hook: dict,
    event_payload: dict,
    hooks_dir: Path,
    timeout: float = 10.0,
) -> HookResult:
    hook_id = hook["id"]
    command = hook.get("command")
    script = hook.get("script")

    if script:
        script_path = hooks_dir / script
        python = hook.get("python", "python3")
        cmd = [python, str(script_path)]
    elif command:
        cmd = command if isinstance(command, list) else command.split()
    else:
        return HookResult(hook_id=hook_id, allowed=True, reason="no command")

    payload_json = json.dumps(event_payload)
    start = time.monotonic()

    try:
        proc = subprocess.run(
            cmd,
            input=payload_json,
            capture_output=True,
            text=True,
            timeout=timeout,
            env={**os.environ, "RIVET_HOOK_ID": hook_id},
        )
        duration = (time.monotonic() - start) * 1000
        allowed = proc.returncode == 0
        reason = proc.stdout.strip() if not allowed else ""
        return HookResult(
            hook_id=hook_id,
            allowed=allowed,
            reason=reason,
            duration_ms=duration,
        )
    except subprocess.TimeoutExpired:
        duration = (time.monotonic() - start) * 1000
        return HookResult(
            hook_id=hook_id,
            allowed=False,
            reason=f"Hook timed out after {timeout}s",
            duration_ms=duration,
            timed_out=True,
        )
    except FileNotFoundError:
        return HookResult(
            hook_id=hook_id,
            allowed=False,
            reason=f"Hook script not found: {cmd}",
            duration_ms=0,
        )


def enforce(
    wiring: list[dict],
    event: str,
    tool_name: str,
    event_payload: dict,
    hooks_dir: Path,
    timeout: float = 10.0,
) -> EnforcementResult:
    matching = [h for h in wiring if _match_hook(h, event, tool_name)]
    if not matching:
        return EnforcementResult(allowed=True)

    results = []
    for hook in matching:
        hook_timeout = hook.get("timeout", timeout)
        result = run_hook(hook, event_payload, hooks_dir, hook_timeout)
        results.append(result)
        if not result.allowed:
            return EnforcementResult(
                allowed=False,
                results=results,
                blocked_by=result.hook_id,
            )

    return EnforcementResult(allowed=True, results=results)
