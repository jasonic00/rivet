"""Rivet sidecar health endpoint — Vercel serverless."""
import json
import sys
from http.server import BaseHTTPRequestHandler
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from rivet import integrity, engine


class handler(BaseHTTPRequestHandler):
    def do_GET(self):
        hooks_dir = Path(__file__).resolve().parent.parent / "hooks"
        baseline_path = Path(__file__).resolve().parent.parent / ".rivet" / "baseline.json"
        wiring_path = Path(__file__).resolve().parent.parent / "examples" / "hook-wiring.json"

        wiring = engine.load_wiring(wiring_path) if wiring_path.exists() else []

        if baseline_path.exists():
            report = integrity.verify(hooks_dir, baseline_path)
            integrity_status = {
                "passed": report.passed,
                "checked": report.checked,
                "tampered": report.tampered,
            }
        else:
            integrity_status = {"passed": True, "checked": 0, "note": "no baseline (serverless mode)"}

        body = json.dumps({
            "status": "healthy",
            "integrity": integrity_status,
            "hooks_loaded": len(wiring),
            "mode": "serverless",
        })

        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body.encode())
