# Writing Hooks

Hooks are executable scripts that enforce governance rules on AI agent tool calls. Any language works. The contract is simple: receive JSON on stdin, exit 0 or non-zero.

## Hook Contract

1. The engine sends the event payload as a JSON object on stdin.
2. Exit code `0` = allow the action.
3. Any non-zero exit code = block the action.
4. On block, stdout is captured as the reason shown to the agent.
5. Stderr is ignored.

## Stdin Payload

```json
{"event": "PreToolUse", "tool": "Bash", "payload": {"command": "git push origin main", "file_path": "/path/to/file"}}
```

Access nested fields via `payload.command`, `payload.file_path`, etc.

## Environment Variables

`RIVET_HOOK_ID` — the hook's ID from wiring config. All parent env vars are inherited.

## Timeout Behavior

Default 10s, per-hook override in `hook-wiring.json`. On timeout: process killed, action blocked (fail-closed), reason set to `"Hook timed out after Xs"`.

## Example: Python

```python
#!/usr/bin/env python3
"""Block force pushes to protected branches."""
import json, re, sys

data = json.loads(sys.stdin.read())
cmd = data.get("payload", data).get("command", "")

if re.search(r"git\s+push\s.*--force", cmd):
    print("Blocked: force push requires human approval")
    sys.exit(1)

# Exit 0 implicitly — action allowed
```

## Example: Bash

```bash
#!/usr/bin/env bash
# Block writes to /etc
set -euo pipefail

PAYLOAD=$(cat)
FILE_PATH=$(echo "$PAYLOAD" | python3 -c "import sys,json; print(json.load(sys.stdin).get('payload',{}).get('file_path',''))")

if [[ "$FILE_PATH" == /etc/* ]]; then
    echo "Blocked: write to /etc requires human approval"
    exit 1
fi
```

## Example: Node.js

```javascript
#!/usr/bin/env node
// Block outbound HTTP to non-allowlisted domains
const data = JSON.parse(require("fs").readFileSync("/dev/stdin", "utf8"));
const cmd = (data.payload || data).command || "";

const ALLOWED = ["api.github.com", "registry.npmjs.org"];
const urlMatch = cmd.match(/https?:\/\/([^\/\s]+)/);

if (urlMatch && !ALLOWED.includes(urlMatch[1])) {
  console.log(`Blocked: outbound request to ${urlMatch[1]} not in allowlist`);
  process.exit(1);
}
```

## Wiring Hooks

Register hooks in `hook-wiring.json`:

```json
{
  "version": 1,
  "hooks": [
    {
      "id": "my-hook",
      "event": "PreToolUse",
      "matcher": "Bash|Write",
      "script": "my_hook.py",
      "timeout": 5
    }
  ]
}
```

| Field | Required | Description |
|-------|----------|-------------|
| `id` | yes | Unique identifier for audit trail |
| `event` | yes | Event type to match (e.g. `PreToolUse`) |
| `matcher` | no | Pipe-delimited tool names, or `*` for all. Empty matches all. |
| `script` | yes* | Script filename relative to `hooks/` directory |
| `command` | yes* | Alternative: raw command (string or array) |
| `timeout` | no | Override default timeout in seconds |

*Provide `script` or `command`, not both.

## Testing Hooks

Use `rivet enforce` with a payload file or stdin:

```bash
echo '{"event":"PreToolUse","tool":"Bash","payload":{"command":"git push --force origin main"}}' \
  | rivet enforce -
# BLOCKED by deployment-gate: Blocked: force push — requires human approval

echo '{"event":"PreToolUse","tool":"Write","payload":{"file_path":"/app/hooks/evil.py"}}' \
  | rivet enforce -
# BLOCKED by file-protection
```

## Best Practices

- **Fast.** Target sub-100ms. Hooks run on every matching tool call.
- **No side effects on allow.** Exit 0 must not write files, send requests, or modify state.
- **Deterministic.** Same input, same output. No randomness, no external state.
- **No network calls.** A DNS timeout becomes a governance timeout. Validate locally.
- **Fail-closed on errors.** Let unexpected errors crash (non-zero exit = block).
- **One concern per hook.** Keeps audit trails clear and wiring independent.
- **Clear block reasons.** They appear in `enforcement.jsonl` and are shown to the agent.

## Common Patterns

```python
# Regex matching on commands
if re.search(r"rm\s+-rf\s+/", cmd):
    print("Blocked: recursive delete from root"); sys.exit(1)

# Path protection
PROTECTED = ["/hooks/", "baseline.json", ".rivet/"]
if any(p in payload.get("file_path", "") for p in PROTECTED):
    print("Blocked: write to protected path"); sys.exit(1)

# API endpoint blocking
BLOCKED_APIS = [r"stripe\.com", r"/v1/charges", r"/v1/payment_intents"]
if any(re.search(p, cmd, re.I) for p in BLOCKED_APIS):
    print("Blocked: payment API call requires approval"); sys.exit(1)

# Combined signal detection (e.g. credential exfiltration)
has_secret = any(re.search(p, cmd, re.I) for p in SECRET_PATTERNS)
has_outbound = any(re.search(p, cmd, re.I) for p in EXFIL_PATTERNS)
if has_secret and has_outbound:
    print("Blocked: credential exfiltration detected"); sys.exit(1)
```
