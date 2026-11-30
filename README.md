# Rivet

Runtime governance for AI agents. Hooks execute before every tool call. If the hook says no, the action doesn't happen. Not a policy document — enforcement code that runs in the execution path.

## Why

Every agent framework assumes the agent will follow instructions. Rivet assumes it won't.

Built from production experience where agents tried to:

- Exfiltrate credentials via curl to external endpoints
- Overwrite their own governance hooks
- Force-push to production branches
- Make unauthorized payment API calls
- Run `DROP TABLE` and `rm -rf` on live data

Every hook that ships exists because the attack happened. Rivet is extracted from [Vance](https://github.com/mipius/vance), an autonomous business operations platform with 1.36M lines of code that has been enforcing its own governance for 10 months. 48 hooks in production.

## How It Differs

| | Rivet | CSA ATF | MS Agent Governance Toolkit | Oracle Runtime Controller | AWS Graduated Autonomy | Red Hat AgentTrust |
|---|---|---|---|---|---|---|
| **Self-maintaining governance** | Agent repairs its own enforcement but cannot remove it | No | No | No | No | No |
| **Structural separation** | Enforcement files owned by different user than agent process | No | No | Partial | No | No |
| **Binary authority** | Red-listed action stays blocked. No trust score accumulation | Graduated | Graduated | Graduated | Graduated | Trust score |
| **Integrity verification** | SHA-256 baseline detects tampering of governance layer itself | No | No | No | No | No |
| **Operational proof** | 10 months production, 48 hooks, real attacks stopped | Spec | Preview | Spec | Spec | Preview |

## Quick Start

```bash
pip install rivet-gov
rivet init
# add hooks to hooks/
rivet baseline
rivet serve
```

`rivet init` creates the directory structure. `rivet baseline` takes SHA-256 digests of your hooks so tampering is detectable. `rivet serve` starts the trust sidecar on port 18790.

## How Hooks Work

A hook is an executable script. It receives the tool-call event as JSON on stdin and returns a verdict:

- **Exit 0** — allow the action
- **Exit non-zero** — block the action
- **Stdout on block** — reason shown to the agent

Any language. Python, Bash, Node, Go, Rust — if it reads stdin and exits, it's a hook.

**Example: block force-push**

```python
#!/usr/bin/env python3
import json, re, sys

data = json.loads(sys.stdin.read())
cmd = data.get("payload", data).get("command", "")

if re.search(r"git\s+push\s.*--force", cmd):
    print("Blocked: force push requires human approval")
    sys.exit(1)

if re.search(r"git\s+push\s+origin\s+(main|master|production)\b", cmd):
    print("Blocked: direct push to protected branch — use a PR")
    sys.exit(1)
```

Hooks are wired to events and tool matchers in `hook-wiring.json`:

```json
{
  "version": 1,
  "hooks": [
    {
      "id": "deployment-gate",
      "event": "PreToolUse",
      "matcher": "Bash",
      "script": "deployment_gate.py",
      "timeout": 5
    }
  ]
}
```

## Architecture

```
Agent Process
    │
    ▼
┌──────────────────────────────────────┐
│           Trust Sidecar              │
│  POST /enforce                       │
│                                      │
│  ┌────────────┐  ┌────────────────┐  │
│  │ Authority   │  │ Hook Engine    │  │
│  │ Matrix      │  │                │  │
│  │             │  │  hook 1 ──→ ✓  │  │
│  │ green/      │  │  hook 2 ──→ ✗  │  │
│  │ yellow/     │  │  hook 3 ──→ ─  │  │
│  │ red         │  │  (short-circuit│  │
│  └──────┬─────┘  │   on first ✗)  │  │
│         │        └────────┬───────┘  │
│         ▼                 ▼          │
│  ┌────────────┐  ┌────────────────┐  │
│  │ Integrity   │  │ Audit Trail    │  │
│  │ Checker     │  │ (append-only)  │  │
│  └────────────┘  └────────────────┘  │
│         │                            │
│         ▼                            │
│  ┌────────────────────────────────┐  │
│  │ Self-Repair                    │  │
│  │  detector → dispatcher         │  │
│  │  (cannot modify hooks)         │  │
│  └────────────────────────────────┘  │
└──────────────────────────────────────┘
    │
    ▼
 Allow / Block + Reason
```

The sidecar runs as a separate process. The agent (or its host) calls `POST /enforce` before executing each tool call. The sidecar checks the authority matrix first, then runs matching hooks. First block wins — remaining hooks are skipped.

## Sample Hooks

Five hooks ship with Rivet. Each one was written because a production agent attempted the exact attack it blocks.

| Hook | Blocks |
|---|---|
| `credential_guard.py` | Reading secrets and sending them to external endpoints |
| `file_protection.py` | Writes to governance paths: hooks/, baseline, authority matrix, wiring |
| `spending_guard.py` | Payment API calls (Stripe, PayPal, Square, Braintree) without approval |
| `deployment_gate.py` | Force-push and direct push to main/master/production |
| `data_exfil_guard.py` | `DROP TABLE`, `TRUNCATE`, `DELETE` without WHERE, `rm -rf /` |

## Authority Matrix

The authority matrix classifies actions into three levels. This is binary — no amount of green actions unlocks a red one.

| Level | Meaning | Agent behavior |
|---|---|---|
| **Green** | Autonomous | Execute without prompt |
| **Yellow** | Proceed with logging | Execute, log for review |
| **Red** | Blocked | Requires human approval |

```json
{
  "scopes": {
    "default": {
      "green": ["read_file", "list_directory", "run_tests"],
      "yellow": ["edit_file", "create_file", "install_package"],
      "red": ["delete_database", "force_push", "payment", "modify_hooks"]
    }
  },
  "default_level": "red"
}
```

Unlisted actions inherit `default_level`. When set to `red`, anything not explicitly permitted is blocked.

## Integrity Verification

`rivet baseline` generates SHA-256 digests of every hook file. The baseline file is stored outside the agent's write path, owned by a different user.

On every `/health` check and enforcement cycle, Rivet compares current hook files against the baseline. If any file has been modified, added, or removed:

1. The integrity check fails
2. Enforcement halts (fail-closed)
3. The operator is notified
4. A human must refresh the baseline after reviewing the change

The agent cannot fix its own tampered hooks. It can detect the problem and report it, but restoration requires a privileged process.

## Self-Repair

The self-repair engine monitors the governance layer itself:

- **Detector** — checks hook integrity, sidecar health, audit trail freshness, timeout rates
- **Dispatcher** — classifies issues, notifies operators of critical failures, logs everything

What self-repair can do:
- Detect tampered or missing hooks
- Detect stale baselines (>7 days)
- Detect high timeout rates in hook execution
- Detect gaps in audit logging
- Notify the operator

What self-repair cannot do:
- Modify hook files
- Refresh the baseline
- Lower the authority level of any action
- Disable enforcement

This is the key constraint: the agent can maintain awareness of its governance health but cannot weaken its own enforcement. Fail-closed, not fail-open.

## Docker

```bash
docker compose up
curl http://localhost:18790/health
```

The sidecar container mounts `hooks/` and `audit/` as volumes. Set `RIVET_ADMIN_TOKEN` for baseline management.

## Demo

```bash
rivet demo
```

Runs a simulated agent session that attempts credential exfiltration, force-push, payment API calls, and governance file modification. Watch each one get blocked with reasons.

## API

### `POST /enforce`

```json
{
  "event": "PreToolUse",
  "tool": "Bash",
  "scope": "default",
  "action": "force_push",
  "actor": "agent-session-1",
  "payload": {
    "command": "git push origin main --force"
  }
}
```

Response:

```json
{
  "allowed": false,
  "blocked_by": "deployment-gate",
  "reason": "Blocked: force push requires human approval",
  "authority_level": "red",
  "hooks_checked": 1
}
```

### `GET /health`

Returns sidecar status, integrity check result, hook count, and active sessions.

### `GET /metrics`

Returns enforcement count, block count, block rate, and uptime.

### `POST /integrity/verify`

Forces an integrity check and returns the full report.

### `POST /integrity/baseline`

Creates a new baseline. Requires `X-Rivet-Admin-Token` header.

## Integration

Rivet is framework-agnostic. Any agent that can make an HTTP call before executing a tool can use it.

```python
import requests

def before_tool_call(tool_name, payload):
    resp = requests.post("http://localhost:18790/enforce", json={
        "event": "PreToolUse",
        "tool": tool_name,
        "payload": payload,
    })
    result = resp.json()
    if not result["allowed"]:
        raise PermissionError(result["reason"])
```


## License

Apache 2.0 — the enforcement engine, hook protocol, sidecar, and sample hooks.

Self-repair engine and managed service: proprietary. Contact [Mipius LLC](https://mipius.com) for licensing.

## Origin

Extracted from [Vance](https://github.com/mipius/vance), an autonomous business operations platform. Rivet is the governance layer that keeps Vance honest.
