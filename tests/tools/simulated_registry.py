"""Inert test metadata. Do not enable disabled production definitions for tests."""
from capis.tools.artifact import ToolDefinition, SubprocessBackend
from capis.tools.registry import ToolRegistry


def simulated_registry():
    registry = ToolRegistry.default()
    registry.register(ToolDefinition(
        tool_id="offline_fixture", risk_class="exploit",
        backend=SubprocessBackend(binary="offline_fixture", argv_template=["{target_url}"]),
    ))
    return registry
