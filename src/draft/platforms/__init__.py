from __future__ import annotations

from ..config import Target
from .base import Platform, Source

__all__ = ["Platform", "Source", "platform_for"]


def platform_for(target: Target) -> Platform:
    """Each SIEM/EDR language is a pack in platforms/packs/<name>/pack.yaml."""
    from .pack import PackPlatform
    return PackPlatform(target)
