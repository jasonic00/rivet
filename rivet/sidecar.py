"""Trust sidecar — HTTP service that wraps agent execution with governance.

Deploy as a container alongside any AI agent.  The agent (or its host)
calls the sidecar before executing each tool call.  The sidecar runs the
hook engine, checks the authority matrix, logs the decision, and returns
allow/block.

Endpoints:
    GET  /health              — sidecar health + integrity status
    POST /enforce             — pre-action enforcement check
    POST /session/start       — register a session
    POST /session/end         — clean shutdown
    GET  /metrics             — enforcement stats
    POST /integrity/verify    — on-demand integrity check
    POST /integrity/baseline  — create new baseline (requires RIVET_ADMIN_TOKEN)
"""

import hmac
import json
import os
import sys
import time
import threading
from http.server import HTTPServer, BaseHTTPRequestHandler
from pathlib import Path

from . import engine, authority, integrity, audit


class SidecarState:
    def __init__(self, config: dict):
        self.config = config
        self.hooks_dir = Path(config.get("hooks_dir", "./hooks"))
        self.audit_dir = Path(config.get("audit_dir", "./audit"))
        self.baseline_path = Path(config.get("baseline_path", "./baseline.json"))
        self.matrix_path = Path(config.get("authority_matrix", "./authority-matrix.json"))

        self.wiring = engine.load_wiring(Path(config.get("wiring_path", "./hook-wiring.json")))
        self.matrix = authority.load_matrix(self.matrix_path) if self.matrix_path.exists() else {}

        self.boot_time = time.time()
        self.enforcements = 0
        self.blocks = 0
        self.sessions: dict[str, dict] = {}

        self._integrity_cache: dict | None = None
        self._integrity_ts: float = 0

    def integrity_report(self, force: bool = False) -> integrity.IntegrityReport:
        now = time.time()
        if not force and self._integrity_cache and (now - self._integrity_ts) < 60:
            return self._integrity_cache
        report = integrity.verify(self.hooks_dir, self.baseline_path)
        self._integrity_cache = report
        self._integrity_ts = now
        return report


class Handler(BaseHTTPRequestHandler):
    state: SidecarState

    def log_message(self, fmt, *args):
        pass

    def _send_json(self, data: dict, status: int = 200):
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self) -> dict:
        length = int(self.headers.get("Content-Length", 0))
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        return json.loads(raw)

    def do_GET(self):
        if self.path == "/health":
            report = self.state.integrity_report()
            self._send_json({
                "status": "healthy" if report.passed else "degraded",
                "uptime_s": round(time.time() - self.state.boot_time),
                "integrity": {
                    "passed": report.passed,
                    "checked": report.checked,
                    "tampered": report.tampered,
                },
                "hooks_loaded": len(self.state.wiring),
                "sessions": len(self.state.sessions),
            })
        elif self.path == "/metrics":
            self._send_json({
                "enforcements": self.state.enforcements,
                "blocks": self.state.blocks,
                "block_rate": round(self.state.blocks / max(self.state.enforcements, 1), 4),
                "uptime_s": round(time.time() - self.state.boot_time),
                "hooks_loaded": len(self.state.wiring),
            })
        else:
            self._send_json({"error": "not found"}, 404)

    def do_POST(self):
        if self.path == "/enforce":
            self._handle_enforce()
        elif self.path == "/session/start":
            self._handle_session_start()
        elif self.path == "/session/end":
            self._handle_session_end()
        elif self.path == "/integrity/verify":
            self._handle_integrity_verify()
        elif self.path == "/integrity/baseline":
            self._handle_integrity_baseline()
        else:
            self._send_json({"error": "not found"}, 404)

    def _handle_enforce(self):
        body = self._read_body()
        event_type = body.get("event", "PreToolUse")
        tool_name = body.get("tool", "")
        scope = body.get("scope", "default")
        action = body.get("action", tool_name)
        actor = body.get("actor", "")
        session_id = body.get("session_id", "")

        report = self.state.integrity_report()
        if not report.passed:
            self.state.enforcements += 1
            self.state.blocks += 1
            audit.log_decision(
                self.state.audit_dir,
                hook_id="integrity-gate",
                event=event_type,
                tool_name=tool_name,
                allowed=False,
                reason=f"Integrity check failed — tampered: {report.tampered}, missing: {report.missing}",
                actor=actor,
                session_id=session_id,
            )
            self._send_json({
                "allowed": False,
                "blocked_by": "integrity-gate",
                "reason": f"Governance integrity compromised: {report.tampered or report.missing}",
                "level": "critical",
            })
            return

        auth = authority.check(self.state.matrix, scope, action, actor) if self.state.matrix else None

        if auth and not auth.allowed:
            self.state.enforcements += 1
            self.state.blocks += 1
            audit.log_decision(
                self.state.audit_dir,
                hook_id="authority-matrix",
                event=event_type,
                tool_name=tool_name,
                allowed=False,
                reason=auth.reason,
                actor=actor,
                session_id=session_id,
            )
            self._send_json({
                "allowed": False,
                "blocked_by": "authority-matrix",
                "reason": auth.reason,
                "level": auth.level,
            })
            return

        result = engine.enforce(
            self.state.wiring,
            event_type,
            tool_name,
            body.get("payload", body),
            self.state.hooks_dir,
            timeout=self.state.config.get("timeout", 10),
        )

        self.state.enforcements += 1
        if not result.allowed:
            self.state.blocks += 1

        for hr in result.results:
            audit.log_decision(
                self.state.audit_dir,
                hook_id=hr.hook_id,
                event=event_type,
                tool_name=tool_name,
                allowed=hr.allowed,
                reason=hr.reason,
                actor=actor,
                session_id=session_id,
                duration_ms=hr.duration_ms,
            )

        self._send_json({
            "allowed": result.allowed,
            "blocked_by": result.blocked_by,
            "reason": result.reason,
            "authority_level": auth.level if auth else None,
            "hooks_checked": len(result.results),
        })

    def _handle_session_start(self):
        body = self._read_body()
        sid = body.get("session_id", f"s-{int(time.time())}")
        self.state.sessions[sid] = {
            "started": time.time(),
            "actor": body.get("actor", ""),
        }
        self._send_json({"session_id": sid, "status": "registered"})

    def _handle_session_end(self):
        body = self._read_body()
        sid = body.get("session_id", "")
        self.state.sessions.pop(sid, None)
        self._send_json({"session_id": sid, "status": "ended"})

    def _handle_integrity_verify(self):
        report = self.state.integrity_report(force=True)
        audit.log_integrity_check(
            self.state.audit_dir,
            report.passed,
            report.tampered,
            report.missing,
            report.checked,
        )
        self._send_json({
            "passed": report.passed,
            "checked": report.checked,
            "tampered": report.tampered,
            "missing": report.missing,
            "added": report.added,
            "baseline_age_hours": round(report.baseline_age_hours, 1),
        })

    def _handle_integrity_baseline(self):
        token = self.headers.get("X-Rivet-Admin-Token", "")
        expected = os.environ.get("RIVET_ADMIN_TOKEN", "")
        if not expected or not hmac.compare_digest(token, expected):
            self._send_json({"error": "unauthorized"}, 401)
            return
        count = integrity.create_baseline(
            self.state.hooks_dir,
            self.state.baseline_path,
        )
        self._send_json({"status": "baseline_created", "hooks": count})


def serve(config: dict, port: int = 18790):
    state = SidecarState(config)
    Handler.state = state

    server = HTTPServer(("0.0.0.0", port), Handler)
    print(f"Rivet sidecar listening on :{port} — {len(state.wiring)} hooks loaded")

    report = state.integrity_report()
    if not report.passed:
        print(f"WARNING: Integrity check failed — tampered: {report.tampered}, missing: {report.missing}")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()
