"""Tests for the token-bucket rate limiter (deterministic via an injectable clock)."""
from __future__ import annotations

import pytest

from capis.tools.rate_limiter import RateLimiter


def test_capacity_is_spent_then_denied():
    now = [0.0]
    rl = RateLimiter(capacity=3, refill_per_sec=0, clock=lambda: now[0])
    assert [rl.allow("t") for _ in range(3)] == [True, True, True]
    assert rl.allow("t") is False                          # bucket empty, no refill


def test_tokens_refill_over_time():
    now = [0.0]
    rl = RateLimiter(capacity=2, refill_per_sec=1.0, clock=lambda: now[0])
    assert rl.allow() and rl.allow()                       # drain
    assert rl.allow() is False
    now[0] = 1.0                                           # one second -> one token
    assert rl.allow() is True


def test_keys_are_independent():
    now = [0.0]
    rl = RateLimiter(capacity=1, refill_per_sec=0, clock=lambda: now[0])
    assert rl.allow("host-a") is True
    assert rl.allow("host-a") is False
    assert rl.allow("host-b") is True                      # separate bucket


def test_invalid_configuration_is_rejected():
    with pytest.raises(ValueError):
        RateLimiter(capacity=0, refill_per_sec=1)
