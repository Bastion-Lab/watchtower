"""Watchtower: Zero-dependency Shadow AI, Model Weight & MCP Server Inventory Scanner."""

from watchtower._version import __version__
from watchtower.scanner import WatchtowerAsset, WatchtowerReport, WatchtowerScanner

__all__ = ["WatchtowerAsset", "WatchtowerReport", "WatchtowerScanner", "__version__"]
