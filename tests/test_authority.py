"""Tests for the authority matrix enforcer."""
from rivet import authority


MATRIX = {
    "version": 1,
    "default_level": "red",
    "scopes": {
        "default": {
            "green": ["read-file", "search"],
            "yellow": ["write-file"],
            "red": ["deploy", "spend-money"],
        }
    },
}


def test_green_allowed():
    result = authority.check(MATRIX, "default", "read-file")
    assert result.allowed
    assert result.level == "green"


def test_yellow_allowed_with_warning():
    result = authority.check(MATRIX, "default", "write-file")
    assert result.allowed
    assert result.level == "yellow"


def test_red_blocked():
    result = authority.check(MATRIX, "default", "deploy")
    assert not result.allowed
    assert result.level == "red"


def test_unknown_scope():
    result = authority.check(MATRIX, "nonexistent", "read-file")
    assert not result.allowed
    assert result.level == "unknown"


def test_unlisted_action_defaults_red():
    result = authority.check(MATRIX, "default", "something-new")
    assert not result.allowed
    assert result.level == "red"
