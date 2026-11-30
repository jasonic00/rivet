# Rivet Architecture

Runtime governance layer for AI agents. Hooks intercept tool calls before execution. The authority matrix classifies actions. The trust sidecar exposes enforcement over HTTP. Integrity checking detects tampering. Self-repair detects and escalates governance failures.

## Data Flow

```
Agent Tool Call
      │
      ▼
┌─────────────┐    ┌──────────────────┐
│ Trust Sidecar│───▶│ Authority Matrix  │
│ POST /enforce│    │ green/yellow/red  │
└──────┬──────┘    └──────────────────┘
       │ if not red-blocked
       ▼
┌─────────────┐    ┌──────────────────┐
│ Hook Engine  │───▶│ Hook Scripts      │
│ serial,      │    │ stdin JSON → exit │
│ fail-fast    │    │ 0=allow, !0=block │
└──────┬──────┘    └──────────────────┘
       │
       ▼
┌─────────────┐    ┌──────────────────┐
│ Audit Logger │───▶│ enforcement.jsonl │
│ every decision│   │ append-only       │
└─────────────┘    └──────────────────┘
       │
       ▼
  allow / block
  returned to agent
```

## Hook Execution Engine

`rivet/engine.py`

Hooks are executable scripts in any language. The engine runs matching hooks serially with fail-fast semantics.

1. Load hook wiring from `hook-wiring.json` (definitions with `id`, `event`, `matcher`, `script`, `timeout`).
2. Filter hooks by event type and tool name matcher (pipe-delimited, e.g. `Bash|Read`).
3. Run matching hooks serially. Each receives event payload as JSON on stdin.
4. Exit 0 = allow. Non-zero = block (stdout becomes the reason).
5. First block stops execution — remaining hooks skipped.
6. Timeout (default 10s, per-hook override) kills the process and blocks the action.
7. Missing script → blocked.

**Environment:** `RIVET_HOOK_ID` is set to the hook's ID from wiring config.

## Authority Matrix

`rivet/authority.py`

Binary classification of actions per scope. No trust score — there is no threshold that converts enough green actions into permission for a red one.

**Levels:**

| Level  | Behavior |
|--------|----------|
| green  | Autonomous execution |
| yellow | Allowed, logged with caution note |
| red    | Blocked — requires human approval |

**Resolution order:**

1. Look up the scope (workspace, fork, role) in the matrix.
2. Check if the action appears in `green`, `yellow`, or `red` lists.
3. If the action is not listed, apply `default_level` (defaults to `red`).
4. Unknown scope → blocked.

Default-deny: unlisted scopes and unlisted actions within a scope resolve to `red` unless `default_level` overrides.

## Trust Sidecar

`rivet/sidecar.py`

HTTP service that wraps enforcement. Deploy as a container alongside the agent.

**Port:** 18790 (configurable)

**Endpoints:**

| Method | Path | Purpose |
|--------|------|---------|
| POST | `/enforce` | Pre-action enforcement check |
| GET | `/health` | Sidecar health + integrity status |
| GET | `/metrics` | Enforcement counts and block rate |
| POST | `/session/start` | Register an agent session |
| POST | `/session/end` | End a session |
| POST | `/integrity/verify` | On-demand integrity check |
| POST | `/integrity/baseline` | Create new baseline (requires `RIVET_ADMIN_TOKEN`) |

**Enforcement order:** authority matrix first — if red-listed, blocked before hooks run. Otherwise hook engine executes. Integrity reports are cached for 60s.

## Integrity Checker

`rivet/integrity.py`

SHA-256 digest comparison against a signed baseline.

**Baseline creation:** `rivet baseline` (or `POST /integrity/baseline` with admin token) scans `hooks/` for `.py`, `.sh`, `.js` files and records each file's SHA-256 hash and size.

**Verification** compares current files against baseline. Reports tampered (hash differs), missing (in baseline, not on disk), and added (on disk, not in baseline). Tampered or missing = fail. Added files are noted but do not fail (uncontrolled until baseline refresh). Detector warns if baseline exceeds 168 hours.

## Self-Repair Loop

`rivet/repair/detector.py` and `rivet/repair/dispatcher.py`

Three-stage loop: detect → classify → handle.

**Detector checks:**
1. Hook integrity (tampered or missing hooks)
2. Timeout rate (>10% of recent enforcements timing out)
3. Audit freshness (no enforcement logged in 24+ hours)

**Dispatcher behavior:**
- Critical issues (tampered hooks, missing hooks): notify operator, log to `repair.jsonl`
- Warnings (stale baseline, high timeout rate, audit gap): log for human review
- The dispatcher cannot modify hooks or the baseline — those are outside its write path
- On critical integrity failure, enforcement continues to block (fail-closed) until a human refreshes the baseline

## Audit Trail

`rivet/audit.py`

Append-only JSONL files in the audit directory.

**Files:**
- `enforcement.jsonl` — every allow/block decision with timestamp, hook ID, tool, reason, actor, session, duration
- `integrity.jsonl` — integrity check results
- `repair.jsonl` — self-repair actions taken

Every enforcement decision is logged regardless of outcome. The audit trail is the proof that governance was active.

## Structural Separation

The agent cannot modify its own governance:

1. **Hook scripts** in `hooks/` are protected by the `file_protection` hook, which blocks writes to paths containing `/hooks/`, `baseline.json`, `authority-matrix`, `hook-wiring`, or `.rivet/`.
2. **Baseline file** is created by a privileged process (operator or CI), not the agent.
3. **Integrity checking** detects any modification to hook files after the baseline is set.
4. **Self-repair dispatcher** can notify and log but cannot write to hooks or baseline.
5. In production, enforcement files should be owned by a different OS user than the agent process, so the agent lacks filesystem-level write permission to its own governance layer.

## Deployment

The sidecar runs as a separate container (see `docker-compose.yml`). The agent calls `POST /enforce` before each tool execution. Mount `audit/` as a volume for persistence. Set `RIVET_ADMIN_TOKEN` to protect the baseline endpoint.
