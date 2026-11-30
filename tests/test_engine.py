"""Tests for the hook execution engine."""
import json
import tempfile
from pathlib import Path

from rivet import engine


def _make_hook(tmpdir: Path, name: str, code: str, exit_code: int = 0):
    path = tmpdir / name
    path.write_text(f"#!/usr/bin/env python3\nimport sys, json\ndata = json.loads(sys.stdin.read())\n{code}\nsys.exit({exit_code})\n")
    path.chmod(0o755)
    return path


def test_allow_hook():
    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        _make_hook(d, "allow.py", "pass", 0)
        wiring = [{"id": "allow", "event": "PreToolUse", "matcher": "*", "script": "allow.py"}]
        result = engine.enforce(wiring, "PreToolUse", "Bash", {}, d)
        assert result.allowed


def test_block_hook():
    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        _make_hook(d, "block.py", 'print("nope")', 1)
        wiring = [{"id": "block", "event": "PreToolUse", "matcher": "*", "script": "block.py"}]
        result = engine.enforce(wiring, "PreToolUse", "Bash", {}, d)
        assert not result.allowed
        assert result.blocked_by == "block"
        assert "nope" in result.reason


def test_matcher_filtering():
    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        _make_hook(d, "block.py", 'print("blocked")', 1)
        wiring = [{"id": "bash-only", "event": "PreToolUse", "matcher": "Bash", "script": "block.py"}]
        result_bash = engine.enforce(wiring, "PreToolUse", "Bash", {}, d)
        result_read = engine.enforce(wiring, "PreToolUse", "Read", {}, d)
        assert not result_bash.allowed
        assert result_read.allowed


def test_no_matching_hooks():
    result = engine.enforce([], "PreToolUse", "Bash", {}, Path("/nonexistent"))
    assert result.allowed


def test_timeout():
    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        _make_hook(d, "slow.py", "import time; time.sleep(10)", 0)
        wiring = [{"id": "slow", "event": "PreToolUse", "matcher": "*", "script": "slow.py"}]
        result = engine.enforce(wiring, "PreToolUse", "Bash", {}, d, timeout=0.5)
        assert not result.allowed
        assert result.results[0].timed_out


def test_first_block_stops_chain():
    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        _make_hook(d, "block.py", 'print("first")', 1)
        _make_hook(d, "allow.py", "pass", 0)
        wiring = [
            {"id": "blocker", "event": "PreToolUse", "matcher": "*", "script": "block.py"},
            {"id": "allower", "event": "PreToolUse", "matcher": "*", "script": "allow.py"},
        ]
        result = engine.enforce(wiring, "PreToolUse", "Bash", {}, d)
        assert not result.allowed
        assert len(result.results) == 1
