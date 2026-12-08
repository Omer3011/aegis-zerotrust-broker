"""Sentinel Sandbox contract adapter.

This package is the ONLY place that knows how the Sentinel Sandbox frames requests: where the agent token
lives, how a blocked/held call must be returned to the agent, how the step-up approver is called, and which
audit fields the sandbox expects. ``default.py`` implements a generic MCP-over-HTTP convention used by our
mock environment; ``sentinel.py`` will map the real contract once the Sandbox is available.
"""

from .default import DefaultAdapter

__all__ = ["DefaultAdapter"]
