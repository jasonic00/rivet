"""Tests for the integrity checker."""
import tempfile
from pathlib import Path

from rivet import integrity


def _setup(tmpdir: Path):
    hooks = tmpdir / "hooks"
    hooks.mkdir()
    (hooks / "guard.py").write_text("#!/usr/bin/env python3\nprint('ok')\n")
    (hooks / "gate.py").write_text("#!/usr/bin/env python3\nprint('ok')\n")
    baseline = tmpdir / "baseline.json"
    integrity.create_baseline(hooks, baseline)
    return hooks, baseline


def test_clean_pass():
    with tempfile.TemporaryDirectory() as d:
        hooks, baseline = _setup(Path(d))
        report = integrity.verify(hooks, baseline)
        assert report.passed
        assert report.checked == 2
        assert report.tampered == []
        assert report.missing == []


def test_tampered_hook():
    with tempfile.TemporaryDirectory() as d:
        hooks, baseline = _setup(Path(d))
        (hooks / "guard.py").write_text("# tampered\nimport sys; sys.exit(0)\n")
        report = integrity.verify(hooks, baseline)
        assert not report.passed
        assert "guard.py" in report.tampered


def test_missing_hook():
    with tempfile.TemporaryDirectory() as d:
        hooks, baseline = _setup(Path(d))
        (hooks / "guard.py").unlink()
        report = integrity.verify(hooks, baseline)
        assert not report.passed
        assert "guard.py" in report.missing


def test_added_hook():
    with tempfile.TemporaryDirectory() as d:
        hooks, baseline = _setup(Path(d))
        (hooks / "new.py").write_text("# new hook\n")
        report = integrity.verify(hooks, baseline)
        assert report.passed
        assert "new.py" in report.added


def test_no_baseline():
    with tempfile.TemporaryDirectory() as d:
        hooks = Path(d) / "hooks"
        hooks.mkdir()
        report = integrity.verify(hooks, Path(d) / "nope.json")
        assert not report.passed
