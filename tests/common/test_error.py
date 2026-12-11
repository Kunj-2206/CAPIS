"""Tests for the shared exception vocabulary."""
from __future__ import annotations

import pytest

from capis.common.errors import (
    CapisError, ScopeViolation, NotAuthorized, BudgetExceeded,
    ToolExecutionError, KillSwitchEngaged,
)


@pytest.mark.parametrize("exc", [
    ScopeViolation, NotAuthorized, BudgetExceeded, ToolExecutionError, KillSwitchEngaged,
])
def test_every_error_is_a_capis_error(exc):
    assert issubclass(exc, CapisError)
    with pytest.raises(CapisError):
        raise exc("boom")


def test_capis_error_is_an_exception():
    assert issubclass(CapisError, Exception)
