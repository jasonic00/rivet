"""Adversarial test suite — the demo as automated tests."""
from rivet.demo import run_demo


def test_adversarial_demo():
    assert run_demo()
