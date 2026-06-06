"""Provider connectors: the deterministic layer the agents orchestrate.

Each connector turns a provider's API into normalized Assets/Relationships
(read, RO token) and applies Patches (write, REM token).
"""
from .base import Connector, REGISTRY, register, get_connector
from . import cloudflare  # noqa: F401  registers CloudflareConnector

__all__ = ["Connector", "REGISTRY", "register", "get_connector"]
