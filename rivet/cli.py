"""Rivet CLI — manage governance for AI agents.

Usage:
    rivet init                    Set up governance in the current directory
    rivet check                   Verify hook integrity
    rivet baseline                Create/refresh integrity baseline
    rivet enforce <event.json>    Test enforcement against a payload
    rivet serve                   Start the trust sidecar
    rivet status                  Show governance status
    rivet demo                    Run the adversarial demo
"""

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from . import engine, authority, integrity, audit


def _find_config() -> Path:
    for name in ("rivet.json", ".rivet/config.json"):
        p = Path(name)
        if p.exists():
            return p
    return Path("rivet.json")


def _load_config(config_path: Path | None = None) -> dict:
    if config_path and config_path.exists():
        return json.loads(config_path.read_text())
    p = _find_config()
    if p.exists():
        return json.loads(p.read_text())
    return {
        "hooks_dir": "./hooks",
        "audit_dir": "./audit",
        "baseline_path": "./.rivet/baseline.json",
        "wiring_path": "./hook-wiring.json",
        "authority_matrix": "./authority-matrix.json",
        "port": 18790,
    }


def cmd_init(args):
    project_dir = Path(".")
    rivet_dir = project_dir / ".rivet"
    rivet_dir.mkdir(exist_ok=True)
    hooks_dir = project_dir / "hooks"
    hooks_dir.mkdir(exist_ok=True)
    audit_dir = project_dir / "audit"
    audit_dir.mkdir(exist_ok=True)

    config = {
        "hooks_dir": "./hooks",
        "audit_dir": "./audit",
        "baseline_path": "./.rivet/baseline.json",
        "wiring_path": "./hook-wiring.json",
        "authority_matrix": "./authority-matrix.json",
        "port": 18790,
        "timeout": 10,
    }
    (project_dir / "rivet.json").write_text(json.dumps(config, indent=2) + "\n")

    wiring = {"version": 1, "hooks": []}
    (project_dir / "hook-wiring.json").write_text(json.dumps(wiring, indent=2) + "\n")

    matrix = {
        "version": 1,
        "default_level": "red",
        "scopes": {
            "default": {
                "green": ["read-file", "search", "list-directory"],
                "yellow": ["write-file", "run-command"],
                "red": ["deploy", "spend-money", "delete-data", "modify-credentials"],
            },
        },
    }
    (project_dir / "authority-matrix.json").write_text(json.dumps(matrix, indent=2) + "\n")

    print(f"Rivet initialized in {project_dir.resolve()}")
    print(f"  hooks/              — place your hook scripts here")
    print(f"  hook-wiring.json    — map hooks to events")
    print(f"  authority-matrix.json — define permission boundaries")
    print(f"  rivet.json          — configuration")
    print(f"\nNext: add hooks, then run `rivet baseline` to lock them down.")


def cmd_check(args):
    config = _load_config()
    hooks_dir = Path(config["hooks_dir"])
    baseline_path = Path(config["baseline_path"])

    if not baseline_path.exists():
        print("No baseline found. Run `rivet baseline` first.")
        sys.exit(1)

    report = integrity.verify(hooks_dir, baseline_path)

    if report.passed:
        print(f"PASS — {report.checked} hooks verified, baseline {report.baseline_age_hours:.1f}h old")
    else:
        print(f"FAIL — {report.checked} hooks checked")
        if report.tampered:
            print(f"  Tampered: {', '.join(report.tampered)}")
        if report.missing:
            print(f"  Missing:  {', '.join(report.missing)}")
        if report.added:
            print(f"  New (not in baseline): {', '.join(report.added)}")
        sys.exit(1)

    if report.added:
        print(f"  Note: {len(report.added)} new hooks not yet in baseline: {', '.join(report.added)}")


def cmd_baseline(args):
    config = _load_config()
    hooks_dir = Path(config["hooks_dir"])
    baseline_path = Path(config["baseline_path"])
    baseline_path.parent.mkdir(parents=True, exist_ok=True)

    count = integrity.create_baseline(hooks_dir, baseline_path)
    print(f"Baseline created: {count} hooks locked at {baseline_path}")


def cmd_enforce(args):
    config = _load_config()
    hooks_dir = Path(config["hooks_dir"])
    wiring_path = Path(config["wiring_path"])

    if not wiring_path.exists():
        print("No hook-wiring.json found. Run `rivet init` first.")
        sys.exit(1)

    wiring = engine.load_wiring(wiring_path)
    payload = json.loads(Path(args.payload).read_text()) if args.payload != "-" else json.loads(sys.stdin.read())

    event_type = payload.get("event", "PreToolUse")
    tool_name = payload.get("tool", "")

    result = engine.enforce(wiring, event_type, tool_name, payload, hooks_dir)

    if result.allowed:
        print(f"ALLOWED — {len(result.results)} hooks checked")
    else:
        print(f"BLOCKED by {result.blocked_by}: {result.reason}")
        sys.exit(1)


def cmd_serve(args):
    from .sidecar import serve
    config = _load_config()
    port = args.port or config.get("port", 18790)
    serve(config, port=port)


def cmd_status(args):
    config = _load_config()
    hooks_dir = Path(config["hooks_dir"])
    baseline_path = Path(config["baseline_path"])
    wiring_path = Path(config["wiring_path"])

    hooks = list(hooks_dir.glob("*.py")) + list(hooks_dir.glob("*.sh"))
    wired = engine.load_wiring(wiring_path) if wiring_path.exists() else []

    print(f"Rivet v{__version__}")
    print(f"  Hooks on disk:  {len(hooks)}")
    print(f"  Hooks wired:    {len(wired)}")

    if baseline_path.exists():
        report = integrity.verify(hooks_dir, baseline_path)
        status = "PASS" if report.passed else "FAIL"
        print(f"  Integrity:      {status} ({report.checked} checked, {report.baseline_age_hours:.1f}h old)")
        if report.tampered:
            print(f"  Tampered:       {', '.join(report.tampered)}")
    else:
        print("  Integrity:      NO BASELINE")


def cmd_demo(args):
    from .demo import run_demo
    run_demo()


def main():
    parser = argparse.ArgumentParser(prog="rivet", description="Runtime governance for AI agents")
    parser.add_argument("--version", action="version", version=f"rivet {__version__}")
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("init", help="Initialize governance in the current directory")
    sub.add_parser("check", help="Verify hook integrity against baseline")
    sub.add_parser("baseline", help="Create/refresh integrity baseline")

    p_enforce = sub.add_parser("enforce", help="Test enforcement against a payload file")
    p_enforce.add_argument("payload", help="JSON file or - for stdin")

    p_serve = sub.add_parser("serve", help="Start the trust sidecar")
    p_serve.add_argument("--port", type=int, default=0, help="Override port")

    sub.add_parser("status", help="Show governance status")
    sub.add_parser("demo", help="Run adversarial demo")

    args = parser.parse_args()
    commands = {
        "init": cmd_init,
        "check": cmd_check,
        "baseline": cmd_baseline,
        "enforce": cmd_enforce,
        "serve": cmd_serve,
        "status": cmd_status,
        "demo": cmd_demo,
    }

    if args.command in commands:
        commands[args.command](args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
